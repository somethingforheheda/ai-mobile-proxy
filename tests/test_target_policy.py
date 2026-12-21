import gzip
import json
import threading
import time
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from mitmproxy import http

from appcap.config import Footer, SSE, Profile, Rules
from appcap.demo import client, local_proxy
from appcap.messages import route_request
from appcap.privacy import Redactor
from appcap.queries import one, pointer
from appcap.report import render
from appcap.sse import EventStream
from appcap.store import Store

FIELDS = dict(complete="finished", code="result", message="detail", trace="operation")
ORIGIN = "https://search.demo.test"
PATH = "/api/catalog"
PARAMS = ["device_id", "request_tag", "query", "install_ref"]
SEARCH = (
    PATH
    + "?channel=demo&query=hidden_word&device_id=hidden_device&install_ref=hidden_dev&request_tag=hidden_log&version=old"
)
FIRST = b'event: message\r\nid: 5\r\ndata: {"facets":{"items":[\r\n\r\n'
SECOND = b':ping\r\n\r\nevent: message\r\ndata: {"title":"before"}]},"query":"hidden_word","token":"hidden_session"}\r\n\r\n'
END = b"event: message\r\ndata: batch_done\r\n\r\n"
LAST = b'data: {"finished":true}\n\ndata: batch_done\n\n'
FOOTER = b'{"result":0,"detail":"","operation":42,"server_time":123}'
BODY = FIRST + SECOND + END + LAST
TITLE = "/facets/items/0/title"


class DemoBackend(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.server.got.append(
            (self.path, self.headers, self.rfile.read(int(self.headers["content-length"])))
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=UTF-8")
        self.send_header("Set-Cookie", "hidden_session")
        self.send_header("Content-Length", str(len(BODY + FOOTER)))
        self.end_headers()
        self.wfile.write(FIRST)
        self.wfile.flush()
        self.server.released_in_time = self.server.release.wait(6)
        self.wfile.write(SECOND + END + LAST + FOOTER)


class TargetPolicyTest(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir="."))
        self.root = Path(tmp).resolve()
        self.state = self.root / "state"
        self.server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), DemoBackend))
        self.server.release = threading.Event()
        self.server.got = []
        self.scope = dict(device="tablet", method="POST", path=PATH)
        self.target = dict(
            origin=ORIGIN,
            ip="127.0.0.1",
            port=self.server.server_port,
            scheme="http",
            preserve_host=False,
            allowed_params=PARAMS.copy(),
            test_account=dict(headers={"X-Test-Actor":"synthetic-agent","X-Test-Mode":"1"},
                              query={"channel":"demo"}, **self.scope),
        )
        self.profile = dict(origins=[ORIGIN], targets={"qa": self.target},
                            sse_footers={"batch_done":FIELDS}, error_fields=["result"])
        self.rule = dict(
            name="test",
            match=dict(origin=ORIGIN, query={"channel": "demo"}, **self.scope),
            request={"query": {"version": "1.2.0"}},
            route="qa",
            forward_params=PARAMS.copy(),
            use_test_account=True,
            sse={"end_marker": "batch_done"},
        )

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.release.set)
        profile, rules = self.root / "profile", self.root / "rules"
        profile.write_text(json.dumps(self.profile))
        rules.write_text(json.dumps({"rules": [self.rule]}))
        return self.enterContext(
            local_proxy(self.state, profile, rules, "--device", "127.0.0.1=tablet")
        )

    def last(self):
        with closing(Store(self.state)) as db:
            return one(db, {"action": "route"})

    def test_real_stream_before_server_finishes(self):
        with closing(client(self.start())) as c:
            c.request(
                "POST",
                SEARCH,
                b"{}",
                {
                    "Content-Type": "application/json",
                    "Cookie": "hidden_login",
                    "X-Test-Actor": "hidden_actor",
                    "X-Test-Mode": "0",
                    "Authorization": "hidden_auth",
                },
            )
            r = c.getresponse()
            self.assertEqual(r.status, 200)
            self.assertIsNone(r.getheader("set-cookie"))
            self.assertEqual(r.read(len(FIRST)), FIRST)
            self.assertFalse(self.server.release.is_set())
            time.sleep(0.12)
            self.server.release.set()
            self.assertEqual(r.read(), SECOND + END + LAST + FOOTER)
            self.assertTrue(self.server.released_in_time)
        path, headers, body = self.server.got[0]
        self.assertEqual(headers["Host"], f"127.0.0.1:{self.server.server_port}")
        self.assertEqual(headers.get_all("X-Test-Actor"), ["synthetic-agent"])
        self.assertEqual(headers.get_all("X-Test-Mode"), ["1"])
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Cookie", headers)
        self.assertEqual(body, b"{}")
        query = parse_qs(urlsplit(path).query)
        self.assertEqual(query["version"], ["1.2.0"])
        for key in PARAMS:
            self.assertEqual(query[key], parse_qs(urlsplit(SEARCH).query)[key])
        row = self.last()
        self.assertTrue(row["test_account"])
        self.assertEqual(row["error_fields"], ["result"])
        self.assertEqual(row["sse"]["footer"]["result"], 0)
        self.assertFalse(row["sse"].get("incomplete"))
        report = render(row)
        self.assertIn("/sse/frames/0/data/facets", report)
        self.assertNotIn("hidden_", report)
        self.assertNotIn("hidden", json.dumps(row))
        self.assertNotIn("synthetic-agent", json.dumps(row))
        self.assertEqual(dict(row["request"]["headers"])["X-Test-Actor"], "[REDACTED]")
        self.assertEqual(row["sse"]["frames"][0]["parts"], 2)
        self.assertEqual(pointer(row, "/sse/frames/0/data" + TITLE), "before")
        self.assertTrue(pointer(row, "/sse/frames/1/data/finished"))
        self.assertLess(row["sse"]["first_event_ms"], 5000)
        self.assertGreaterEqual(row["sse"]["first_frame_ms"] - row["sse"]["first_event_ms"], 100)
        self.assertEqual(row["sse"]["total_ms"], row["duration_ms"])

    def test_real_frame_edit(self):
        self.rule["sse"]["replace"] = {TITLE: "新标题"}
        self.server.release.set()
        with closing(client(self.start())) as c:
            c.request("POST", SEARCH, b"")
            r = c.getresponse()
            data = r.read()
            self.assertNotIn(b"before", data)
            self.assertEqual(data.count(b"data:"), BODY.count(b"data:"))
            self.assertIn(b":ping\r\n\r\n", data)
            self.assertIn(b"id: 5", data)
            self.assertTrue(data.endswith(END + LAST + FOOTER))
            self.assertIsNone(r.getheader("content-length"))
        stream = EventStream(SSE(end_marker="batch_done"), time.time(), Redactor(), 4096, footer=Footer(**FIELDS))
        stream(data)
        self.assertEqual(pointer(stream.info, "/frames/0/data" + TITLE), "新标题")
        self.assertEqual(self.last()["sse"]["frames"][0]["changed"], [TITLE])

    def test_route_isolation(self):
        with closing(client(self.start())) as c:
            for path, status in [
                (SEARCH + "&token=secret", 422),
                (SEARCH + "&channel=11", 422),
                (SEARCH.replace("demo", "110"), 403),
                ("/other", 403),
            ]:
                c.request("POST", path, b"")
                r = c.getresponse()
                self.assertEqual(r.status, status)
                r.read()
        self.assertFalse(self.server.got)
        profile = Profile.model_validate(self.profile)
        self.rule["match"]["device"] = "other"
        with self.assertRaises(ValueError):
            Rules.model_validate({"rules": [self.rule]}).validate_scope(profile)
        self.rule["match"]["device"] = "tablet"
        self.rule["forward_params"].append("extra")
        with self.assertRaises(ValueError):
            Rules.model_validate({"rules": [self.rule]}).validate_scope(profile)
        with self.assertRaises(ValueError):
            Profile.model_validate({**self.profile, "targets":{"qa":{**self.target,"allowed_params":["token"]}}})

    def test_permissions(self):
        for changes in ({"ip":"8.8.8.8","scheme":"https"}, {"allowed_params":["credential"]},
                        {"allowed_params":["filters.cookie"]}, {"allowed_params":["location"]}):
            with self.assertRaises(ValueError):
                Profile.model_validate({**self.profile, "targets":{"qa":{**self.target,**changes}}})
        profile = Profile.model_validate(self.profile)
        self.assertNotIn("synthetic-agent", profile.model_dump_json())
        for change in ({"method":"GET"}, {"path":"/other"}, {"query":{}}, {"query":{"channel":"other"}}):
            rule = {**self.rule, "match":{**self.rule["match"], **change}}
            with self.assertRaises(ValueError):
                Rules.model_validate({"rules":[rule]}).validate_scope(profile)
        with self.assertRaises(ValueError):
            Profile.model_validate({**self.profile,"secret_names":["install_ref"]})
        with self.assertRaises(ValueError):
            Rules.model_validate({"rules":[{**self.rule,"match":{"origin":ORIGIN,"path_regex":".*"}}]})
        scrub = Redactor([], ["PrivateTag"])
        self.assertTrue(scrub.hidden("X-PrivateTag"))
        self.assertEqual(scrub.clean("privatetag=sample"), "[REDACTED]")

    def test_form_and_json(self):
        target = Profile.model_validate(self.profile).targets["qa"]
        for mime, body in [
            ("application/json", b'{"query":"abc","device_id":"test"}'),
            ("application/x-www-form-urlencoded", b"device_id=123&query=abc"),
        ]:
            req = http.Request.make("POST", ORIGIN + SEARCH, body, {"Content-Type": mime})
            with self.assertRaises(ValueError):
                route_request(req, target, Redactor(PARAMS))
            route_request(req, target, Redactor(PARAMS), PARAMS)
            self.assertEqual(req.raw_content, body)

    def test_dotted_integer_filter_is_not_a_general_exception(self):
        target = Profile.model_validate(self.profile).targets["qa"]
        approved = PARAMS + ["filters.region.location"]

        def route(payload):
            body = json.dumps(payload).encode()
            req = http.Request.make("POST", ORIGIN + SEARCH, body, {"Content-Type": "application/json"})
            route_request(req, target, Redactor(PARAMS), approved)
            self.assertEqual(req.raw_content, body)

        route({"filters": {"region": {"location": 1}}})
        with self.assertRaises(ValueError):
            route({"location": 1})
        with self.assertRaises(ValueError):
            route({"filters": {"region": {"location": "private"}}})
        with self.assertRaises(ValueError):
            route({"filters": {"query": {"token": "secret"}}})

    def test_custom_footer(self):
        footer = FOOTER[:-1] + b',"token":"hidden_token"}'
        for suffix in [b"", b"\n", b"\r\n"]:
            with self.subTest(suffix=suffix):
                stream = EventStream(SSE(end_marker="batch_done"), time.time(), Redactor(), 4096, footer=Footer(**FIELDS))
                raw = BODY + footer + suffix
                self.assertEqual(b"".join(stream(bytes([b])) for b in raw) + stream(b""), raw)
                self.assertFalse(stream.info.get("incomplete"))
                self.assertEqual(stream.info["footer"]["result"], 0)
                self.assertNotIn("hidden_token", json.dumps(stream.info))
                self.assertEqual(len(stream.info["frames"]), 2)
                self.assertEqual(len(stream.info["events"]), 5)

    def test_footer_does_not_hide_truncation(self):
        for raw in [
            FOOTER, FIRST + SECOND + END + FOOTER, BODY + FOOTER[:-1],
            BODY + b'{"unrelated":true}', BODY + b"data: " + FOOTER,
            BODY + b"data: partial\n\n" + FOOTER,
            BODY.replace(b'"finished":true', b'"finished":true,"operation":43') + FOOTER,
        ]:
            with self.subTest(size=len(raw)):
                stream = EventStream(SSE(end_marker="batch_done"), time.time(), Redactor(), 4096, footer=Footer(**FIELDS))
                stream(raw)
                stream(b"")
                self.assertTrue(stream.info.get("incomplete"))
                self.assertNotIn("footer", stream.info)

    def test_chunk_splits_and_gzip(self):
        for encoding in ["identity", "gzip"]:
            stream = EventStream(
                SSE(end_marker="done"), time.time(), Redactor(["query"]), 4096, encoding
            )
            raw = BODY.replace(b"batch_done", b"done").replace(b"before", "中文".encode())
            if encoding == "gzip":
                raw = gzip.compress(raw)
            self.assertEqual(b"".join(stream(bytes([b])) for b in raw), raw)
            self.assertEqual(stream(b""), b"")
            self.assertEqual(pointer(stream.info, "/frames/0/data" + TITLE), "中文")
            self.assertNotIn("hidden", json.dumps(stream.info))
            self.assertEqual(len(stream.info["events"]), 5)

    def test_invalid_truncated_and_over_limit(self):
        for raw, limit in [(b"data: not-json\n\n" + END, 512), (FIRST + b"dat", 512), (BODY, 80)]:
            stream = EventStream(
                SSE(end_marker="batch_done", replace={TITLE: "x"}), time.time(), Redactor(), limit
            )
            pieces = []
            for chunk in [raw[: len(FIRST)], raw[len(FIRST) :], b""]:
                out = stream(chunk)
                pieces.extend([out] if isinstance(out, bytes) else out)
            self.assertEqual(b"".join(pieces), raw)
            self.assertNotIn("not-json", json.dumps(stream.info))
