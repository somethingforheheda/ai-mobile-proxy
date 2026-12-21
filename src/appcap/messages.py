"""HTTP message transforms. Only sanitized snapshots leave this module for storage."""

import json
import math
import zlib
from http.client import responses
from urllib.parse import parse_qsl, urlencode

import brotli
from mitmproxy import http
from mitmproxy.net.encoding import zstd

from .config import Request, Response, Target
from .transforms import run_script
from .privacy import Redactor, protected, sensitive, sensitive_value

FORM = "application/x-www-form-urlencoded"
MAX_EDIT = 16 * 1024 * 1024


def media_type(msg):
    return msg.headers.get("content-type", "").partition(";")[0].strip().lower()


def decode(msg, limit=MAX_EDIT) -> bytes:
    raw = msg.raw_content or b""
    encoding = msg.headers.get("content-encoding", "identity").lower()
    if encoding in ("gzip", "deflate") and raw:
        try:
            decoder = zlib.decompressobj(47)
            try:
                data = decoder.decompress(raw, limit + 1)
            except zlib.error:
                if encoding != "deflate":
                    raise
                decoder = zlib.decompressobj(-15)
                data = decoder.decompress(raw, limit + 1)
            if len(data) <= limit and (not decoder.eof or decoder.unused_data):
                raise ValueError("invalid compression stream")
        except zlib.error as exc:
            raise ValueError("invalid compression") from exc
    elif encoding in ("", "identity"):
        data = raw
    elif encoding == "br":
        try:
            decoder = brotli.Decompressor()
            data = decoder.process(raw, limit + 1)
            if len(data) <= limit and not decoder.is_finished():
                raise ValueError("incomplete br stream")
        except brotli.error as exc:
            raise ValueError("invalid br stream") from exc
    elif encoding == "zstd":
        try:
            decoder = zstd.ZstdDecompressor()
            data = decoder.decompress(raw, limit + 1)
            if len(data) <= limit and (not decoder.eof or decoder.unused_data):
                raise ValueError("incomplete zstd stream")
        except zstd.ZstdError as exc:
            raise ValueError("invalid zstd stream") from exc
    else:
        raise ValueError("unsupported content encoding")
    if len(data) > limit:
        raise OverflowError("body too large")
    return data


def _finite(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def parse_json(data):
    return json.loads(data, parse_float=_finite, parse_constant=_finite)


def snapshot(msg, profile, redactor: Redactor) -> dict:
    result = {
        "http_version": msg.http_version,
        "headers": redactor.pairs(msg.headers.items(multi=True)),
        "bytes": len(msg.raw_content or b""),
    }
    if isinstance(msg, http.Request):
        result.update(
            method=msg.method,
            scheme=msg.scheme,
            host=msg.host,
            port=msg.port,
            path=redactor.clean(msg.path.partition("?")[0]),
            query=redactor.pairs(msg.query.items(multi=True)),
        )
    else:
        result["status"] = msg.status_code
    if not msg.raw_content:
        result["kind"] = "empty" if msg.raw_content is not None else "unavailable"
        return result

    mime = media_type(msg)
    try:
        body = decode(msg, profile.capture_bytes)
        if mime == FORM:
            values = parse_qsl(body.decode("utf-8"), keep_blank_values=True)
            result.update(kind="form", body=redactor.pairs(values))
        elif mime.endswith("json") or body.lstrip()[:1] in (b"{", b"["):
            result.update(kind="json", body=redactor.clean(parse_json(body)))
        elif profile.capture_text and mime.startswith("text/"):
            result.update(kind="text", body=redactor.clean(body.decode("utf-8")))
        else:
            result["kind"] = "omitted"
    except OverflowError:
        result["kind"] = "too_large"
    except (ValueError, RecursionError):
        result["kind"] = "invalid_or_unsupported"
    return result


def merge(original, patch):
    """JSON Merge Patch (RFC 7396). Lists replace rather than append."""
    if not isinstance(patch, dict):
        return patch
    result = dict(original) if isinstance(original, dict) else {}
    for key, value in patch.items():
        if value is None:
            result.pop(key, None)
        else:
            result[key] = merge(result.get(key), value)
    return result


def update_fields(fields, edits):
    for key, value in edits.items():
        if value is None:
            fields.pop(key, None)
        else:
            fields[key] = value


def replace_body(msg, data, content_type):
    for key in (
        "etag",
        "content-md5",
        "digest",
        "content-digest",
        "content-encoding",
        "content-range",
        "last-modified",
        "transfer-encoding",
        "trailer",
    ):
        msg.headers.pop(key, None)
    msg.trailers = None
    msg.headers["content-type"] = content_type
    msg.content = data


def apply_changes(msg, edits):
    if edits.has_json or edits.json_merge is not None:
        data = edits.json_body
        if edits.json_merge is not None:
            data = merge(parse_json(decode(msg)), edits.json_merge)
        encoded = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        replace_body(msg, encoded.encode(), "application/json; charset=utf-8")
    update_fields(msg.headers, edits.headers)


def edit_request(req: http.Request, edits: Request):
    if edits.method:
        req.method = edits.method
    if edits.path:
        _, separator, query = req.path.partition("?")
        req.path = edits.path + separator + query
    update_fields(req.query, edits.query)
    if edits.form is not None:
        if media_type(req) != FORM:
            raise ValueError("expected form data")
        pairs = parse_qsl(decode(req).decode("utf-8"), keep_blank_values=True)
        pairs = [(k, v) for k, v in pairs if k not in edits.form]
        pairs.extend((k, v) for k, v in edits.form.items() if v is not None)
        replace_body(req, urlencode(pairs).encode(), FORM)
    apply_changes(req, edits)


def route_request(
    req: http.Request, target: Target, redactor: Redactor | None = None, forward_params=()
):
    # Never relay ambient session credentials to a different machine.
    hidden = redactor.hidden if redactor else sensitive
    unsafe = redactor.unsafe if redactor else sensitive_value
    flat = {name for name in forward_params if "." not in name}

    def blocked(key):
        return hidden(key) and key not in flat

    if (
        req.trailers
        or unsafe(req.path)
        or any(blocked(k) or unsafe(v) for k, v in req.query.items(multi=True))
    ):
        raise ValueError("unsafe query or trailers")
    if req.raw_content:
        body = decode(req)
        if media_type(req) == FORM:
            pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True)
            if any(blocked(k) or unsafe(v) for k, v in pairs):
                raise ValueError("protected form")
        else:
            payload = parse_json(body)
            # Only exempt an integer/nullable filter at its exact JSON path.
            # Inspect a parsed copy without changing the transmitted bytes.
            for name in forward_params:
                if "." not in name:
                    continue
                *parents, leaf = name.split(".")
                node = payload
                for key in parents:
                    node = node.get(key) if isinstance(node, dict) else None
                if isinstance(node, dict) and type(node.get(leaf)) in (int, type(None)):
                    node.pop(leaf, None)
            if protected(payload, blocked, unsafe):
                raise ValueError("protected JSON")
    for k, v in list(req.headers.items(multi=True)):
        if hidden(k) or unsafe(v):
            req.headers.pop(k, None)
    host_header = req.host_header or req.host
    req.scheme, req.host, req.port = target.scheme, target.ip, target.port
    req.host_header = host_header if target.preserve_host else f"{target.ip}:{target.port}"


def edit_response(resp: http.Response, edits: Response, head=False):
    if edits.status:
        resp.status_code = edits.status
        resp.reason = responses.get(edits.status, "")
    if resp.status_code in (204, 205, 304) or head:
        resp.content = b""
        resp.headers.pop("transfer-encoding", None)
        if resp.status_code != 205:
            resp.headers.pop("content-length", None)
        update_fields(resp.headers, edits.headers)
    elif edits.script:
        obj = parse_json(decode(resp))
        if run_script(obj, edits.script):
            encoded = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            replace_body(resp, encoded.encode(), "application/json; charset=utf-8")
        update_fields(resp.headers, edits.headers)
    else:
        apply_changes(resp, edits)
