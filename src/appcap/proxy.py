"""Regular (explicit) proxy for named test devices and origins."""

import asyncio
import json
import mimetypes
import signal
import sqlite3
import sys
import time
import uuid
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path

from mitmproxy import certs, ctx, http, options
from mitmproxy.tools.dump import DumpMaster

from .config import MARKER, SSE, Profile, RuleFile, endpoint
from .curl_copy import CurlCopies
from .messages import edit_request, edit_response, media_type, route_request, snapshot
from .privacy import Redactor
from .sse import EventStream
from .transforms import trace
from .store import Store


def event(name, **fields):
    print(json.dumps({"event": name, **fields}, ensure_ascii=False), file=sys.stderr, flush=True)


def ca_info(state: Path):
    directory = state / "ca"
    directory.mkdir(mode=0o700, exist_ok=True)
    if not (directory / "mitmproxy-ca.pem").exists():
        certs.CertStore.create_store(directory, "mitmproxy", 2048, "AppCap", "AppCap Debug CA")
    store = certs.CertStore.from_store(directory, "mitmproxy", 2048)
    return {
        "pem": str(directory / "mitmproxy-ca-cert.pem"),
        "cer": str(directory / "mitmproxy-ca-cert.cer"),
        "sha256": store.default_ca.fingerprint().hex(),
    }


def problem(status, code):
    return http.Response.make(
        status,
        json.dumps({"appcap_error": code}).encode(),
        {
            "content-type": "application/json",
            "cache-control": "no-store",
        },
    )


class Capture:
    def __init__(self, rules: RuleFile, store: Store, devices, ready):
        self.rules, self.store, self.devices = rules, store, devices
        self.profile: Profile = rules.profile
        fields = set(self.profile.redact)
        for target in self.profile.targets.values():
            fields.update(name.split(".")[-1] for name in target.allowed_params)
            if target.test_account:
                fields.update(target.test_account.headers)
        self.redactor = Redactor(fields, self.profile.secret_names)
        fields.update(["query", "device_id", *self.profile.snapshot_fields])
        self.snapshot_redactor = Redactor(fields, self.profile.secret_names)
        self.streams = {}
        self.curl_copies = None
        self.before_curl = {}
        self.session = uuid.uuid4().hex[:12]
        self.ready = ready
        self.selective = self.profile.unmatched == "passthrough"
        self.origins = {endpoint(o): o for o in self.profile.origins}
        self.targets = {
            (t.scheme, t.ip, t.port): endpoint(t.origin)[1] for t in self.profile.targets.values()
        }

    def running(self):
        self.ready["port"] = ctx.master.addons.get("proxyserver").listen_addrs()[0][1]
        print(json.dumps({"event": "ready", "session": self.session, **self.ready}), flush=True)

    def client_connected(self, client):
        if client.peername[0] not in self.devices:
            client.error = "client not allowed"
            event("device_denied")

    def http_connect(self, flow):
        req = flow.request
        if not self.selective and ("https", req.host.lower(), req.port) not in self.origins:
            flow.response = problem(403, "origin_denied")

    def tls_clienthello(self, data):
        # Don't decrypt a second, unrelated TLS name inside an allowed CONNECT.
        addr = data.context.server.address
        sni = data.client_hello.sni
        if self.selective and addr and ("https", addr[0].lower(), addr[1]) not in self.origins:
            # The client negotiates TLS directly with the original server.
            data.ignore_connection = True
        elif not addr or (sni and sni.lower() != addr[0].lower()):
            data.context.server.error = "SNI outside capture scope"
            data.ignore_connection = True

    def tls_failed_client(self, data):
        event("client_tls_failed", hint="请检查调试包是否信任当前项目的 CA")

    def tls_failed_server(self, data):
        event("upstream_tls_failed", hint="请检查上游证书链、域名和服务端口")

    def server_connect(self, data):
        server = data.server
        if server.error or not server.address:
            return
        host, port = server.address
        key = ("https" if server.tls else "http", host.lower(), port)
        if key in self.targets:
            # Connect to the IP, but verify the certificate for the original DNS name.
            if server.tls:
                server.sni = self.targets[key]
        elif not self.selective and (key not in self.origins or self.profile.unmatched != "forward"):
            server.error = "upstream outside capture scope"

    def _snapshot(self, msg):
        return snapshot(msg, self.profile, self.snapshot_redactor)

    def _origin(self, req):
        host = req.host.lower()
        key = (req.scheme, host, req.port)
        accepted = {f"{host}:{req.port}"}
        if req.port == (443 if req.scheme == "https" else 80):
            accepted.add(host)
        if (req.host_header or "").lower() not in accepted:
            return None
        if any(v.lower() not in accepted for v in req.headers.get_all("host")):
            return None
        if self.selective and req.scheme == "http" and key not in self.origins:
            return ""  # Valid plain HTTP outside the capture scope.
        return self.origins.get(key)

    def requestheaders(self, flow):
        # Decide before reading the body. Keep the same rule until this request completes.
        req = flow.request
        device = self.devices.get(flow.client_conn.peername[0])
        origin = self._origin(req)
        if origin is None or device is None:
            flow.response = problem(403, "origin_denied")
            return
        tag = req.headers.get_all(MARKER)
        req.headers.pop(MARKER, None)
        req.headers.pop("proxy-authorization", None)
        rule = None
        if origin:
            try:
                rules = self.rules.current()
            except (ValueError, OSError, RecursionError):
                flow.response = problem(503, "invalid_rules")
                event("invalid_rules", hint="运行 appcap validate 查看配置错误")
                return
            rule = next(
                (r for r in rules.rules if r.enabled and r.match.matches(origin, req, device)), None
            )
        if self.selective and rule is None:
            flow.metadata["passthrough"] = True
            req.stream = True
            return
        if self.profile.app_tag and tag != [self.profile.app_tag]:
            flow.response = problem(403, "app_marker_required")
            event("app_marker_required")
            return
        flow.metadata.update(origin=origin, selected_rule=rule)

    def request(self, flow):
        meta = flow.metadata
        if flow.response or meta.get("passthrough"):
            return
        # A hook exception should never turn an offline mock into a real request.
        flow.response = problem(502, "request_failed")
        if "selected_rule" not in meta:
            return
        req = flow.request
        try:
            rule = meta.pop("selected_rule")
            original = self._snapshot(req)
            meta["input"] = original
            meta["action"] = "blocked"
            if not rule and self.profile.unmatched == "block":
                meta["error"] = "no_rule"
                flow.response = problem(403, "no_rule")
                return
            if rule:
                meta["rule"] = rule.name
                if self.curl_copies is not None and (rule.request or rule.route or rule.sse):
                    self.before_curl[flow.id] = req.copy()
                if rule.request:
                    edit_request(req, rule.request)
                if rule.map_local:
                    try:
                        body = self.rules.local_body(rule.map_local)
                    except (OSError, ValueError, RecursionError):
                        meta["error"] = "local_file_unavailable"
                        flow.response = problem(503, meta["error"])
                        return
                    mime = ("text/event-stream" if rule.map_local.endswith(".sse")
                            else mimetypes.guess_type(rule.map_local)[0])
                    meta.update(action="mock", local_file=rule.map_local)
                    flow.response = http.Response.make(200, b"" if req.method == "HEAD" else body,
                        {"content-type": mime, "cache-control": "no-store"})
                    return
                if rule.mock:
                    resp = http.Response.make(200, b"", {"cache-control": "no-store"})
                    edit_response(resp, rule.mock, original["method"] == "HEAD")
                    meta["action"], meta["delay"] = "mock", rule.mock.delay_ms
                    flow.response = resp
                    return
                if rule.route:
                    target = self.profile.targets[rule.route]
                    route_request(req, target, self.redactor, rule.forward_params)
                    if rule.use_test_account:
                        account = target.test_account
                        if any(req.query.get_all(k) != [v] for k, v in account.query.items()):
                            raise ValueError("ambiguous account scope")
                        for name, value in account.headers.items():
                            req.headers[name] = value
                        meta["test_account"] = True
                        # Freeze the matching rule's selection before a possible hot reload.
                        names = account.curl_headers if rule.curl_headers is None else rule.curl_headers
                        meta["curl_headers"] = [name.lower() for name in names]
                    meta["target"] = rule.route
                if rule.sse:
                    if rule.sse.script:
                        meta["script"] = rule.sse.script
                    meta["sse_options"] = rule.sse
                    req.headers["accept-encoding"] = "identity"
                if rule.response:
                    if rule.response.script:
                        meta["script"] = rule.response.script
                    meta["edits"] = rule.response
                    meta["delay"] = rule.response.delay_ms
            if "target" in meta:
                meta["action"] = "route"
            elif rule and (rule.request or rule.response or (rule.sse and (rule.sse.replace or rule.sse.script))):
                meta["action"] = "edit"
            else:
                meta["action"] = "forward"
            flow.response = None
        except (ValueError, TypeError, OverflowError, RecursionError, KeyError) as exc:
            flow.metadata["error"] = "request_edit_failed"
            flow.response = problem(422, "request_edit_failed")
            event("request_edit_failed", reason=type(exc).__name__)

    def responseheaders(self, flow):
        meta = flow.metadata
        resp = flow.response
        if meta.get("passthrough"):
            resp.stream = True
            return
        if "input" not in meta:
            return
        if "target" in meta:
            resp.headers.pop("set-cookie", None)
        if media_type(resp) != "text/event-stream" or "edits" in meta or meta["action"] == "mock":
            return
        options = meta.get("sse_options") or SSE()
        stream = EventStream(
            options,
            flow.request.timestamp_start,
            self.snapshot_redactor,
            self.profile.sse_capture_bytes,
            resp.headers.get("content-encoding", "identity").lower(),
            footer=self.profile.sse_footers.get(options.end_marker),
            auto_footers=self.profile.sse_footers if "sse_options" not in meta else None,
        )
        if stream.modify:
            for key in ("content-length", "etag", "digest", "content-md5", "content-digest"):
                resp.headers.pop(key, None)
            if resp.http_version == "HTTP/1.1":
                resp.headers["transfer-encoding"] = "chunked"
        self.streams[flow.id] = stream
        resp.stream = stream

    async def response(self, flow):
        meta = flow.metadata
        if "input" not in meta:
            return
        if meta.get("delay"):
            await asyncio.sleep(meta["delay"] / 1000)
        try:
            if "edits" in meta:
                meta["upstream"] = self._snapshot(flow.response)
                edit_response(flow.response, meta["edits"], meta["input"]["method"] == "HEAD")
        except (ValueError, TypeError, OverflowError, RecursionError, KeyError) as exc:
            meta["error"] = "response_edit_failed"
            flow.response = problem(502, "response_edit_failed")
            event("response_edit_failed", reason=type(exc).__name__)
        self._finish(flow)

    def error(self, flow):
        if "input" in flow.metadata:
            flow.metadata["error"] = "transport_error"
            self._finish(flow)

    def _finish(self, flow):
        meta = flow.metadata
        before = self.before_curl.pop(flow.id, None)
        stream = self.streams.pop(flow.id, None)
        original = meta["input"]
        started = flow.request.timestamp_start
        summary = {
            "session": self.session,
            "device": self.devices[flow.client_conn.peername[0]],
            "host": original["host"],
            "method": original["method"],
            "path": original["path"],
            "started": datetime.fromtimestamp(started, UTC).isoformat(timespec="milliseconds"),
            "duration_ms": max(0, round((time.time() - started) * 1000)),
            "status": flow.response.status_code if flow.response else None,
            "rule": meta.get("rule"),
            "action": meta["action"],
            "error": meta.get("error"),
        }
        try:
            data = {
                "origin": meta["origin"],
                "target": meta.get("target"),
                "request": self._snapshot(flow.request),
                "response": self._snapshot(flow.response) if flow.response else None,
            }
            if meta.get("test_account"):
                data["test_account"] = True
            if self.profile.error_fields:
                data["error_fields"] = self.profile.error_fields
            if stream:
                stream.info["total_ms"] = summary["duration_ms"]
                data["sse"] = stream.info
                if data["response"]:
                    data["response"].update(kind="sse", bytes=stream.size)
            if original != data["request"]:
                data["before_request"] = original
            if "upstream" in meta:
                data["before_response"] = meta["upstream"]
            if summary["action"] not in ("mock", "blocked") and flow.server_conn.peername:
                data["peer"] = list(flow.server_conn.peername[:2])
            if summary["rule"]:
                data["effects"] = trace(meta, data, self.snapshot_redactor)
            current = flow.request
            size = None
            if summary["action"] == "blocked":
                data["curl_status"] = "blocked"
            elif self.curl_copies is None:
                data["curl_status"] = "disabled"
            else:
                if meta.get("test_account"):
                    current = current.copy()
                    account = self.profile.targets[meta["target"]].test_account
                    allowed = set(meta["curl_headers"])
                    for name, value in account.headers.items():
                        # Never copy a replacement value supplied by another addon.
                        if name.lower() not in allowed or current.headers.get_all(name) != [value]:
                            current.headers.pop(name, None)
                    data["curl_test_headers"] = sum(name in current.headers for name in account.headers)
                size = self.curl_copies.entry_size(before, current)
                data["curl_status"] = "cached" if size is not None else "oversize"
            row = self.store.save(summary, data)
            if size is not None:
                self.curl_copies.remember(row, before, current, size=size)
        except (ValueError, TypeError, RecursionError, OSError, sqlite3.Error) as exc:
            event("storage_failed", reason=type(exc).__name__)


async def serve(args, devices, rules):
    cert = ca_info(args.state)
    opts = options.Options(
        confdir=str(args.state / "ca"),
        listen_host=args.listen,
        listen_port=args.port,
        mode=["regular"],
        upstream_cert=False,
        rawtcp=False,
        http3=False,
        ssl_verify_upstream_trusted_ca=str(args.upstream_ca) if args.upstream_ca else None,
    )
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    opts.update(connection_strategy="lazy", onboarding=False, body_size_limit="16m")
    master.addons.get("errorcheck").repeat_errors_on_stderr = True
    store = Store(args.state, rules.profile.max_flows)
    ready = {"listen": args.listen, "port": args.port, "devices": devices, "ca": cert}
    capture = Capture(rules, store, devices, ready)
    master.addons.add(capture)
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, master.shutdown)
    try:
        listener = nullcontext()
        if args.local_curl:
            capture.curl_copies = CurlCopies(rules.profile.max_flows)
            listener = capture.curl_copies.listen(args.state, capture.session)
        async with listener:
            await master.run()
    finally:
        store.close()
