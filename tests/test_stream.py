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

from appcap.config import SSE, Profile
from appcap.demo import client, local_proxy
from appcap.messages import route_request
from appcap.privacy import Redactor
from appcap.queries import one, pointer
from appcap.report import render
from appcap.sse import EventStream
from appcap.store import Store

ORIGIN = "https://search.demo.test"
PATH = "/api/catalog"
SEARCH = PATH + "?channel=demo&version=old"
FIRST = b'event: message\r\nid: 5\r\ndata: {"catalog":{"products":[\r\n\r\n'
SECOND = b':ping\r\n\r\nevent: message\r\ndata: {"title":"before"}]},"query":"hidden_word","token":"hidden_session"}\r\n\r\n'
END = b"event: message\r\ndata: frame_done\r\n\r\n"
LAST = b'data: {"complete":true}\n\ndata: frame_done\n\n'
FOOTER = b'{"error_code":0,"message":"","newno":"","trace_id":42,"server_time":123}'
BODY = FIRST + SECOND + END + LAST
TITLE = "/catalog/products/0/title"


class SearchBackend(BaseHTTPRequestHandler):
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


class SearchTest(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir="."))
        self.root = Path(tmp).resolve()
        self.state = self.root / "state"
        self.server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), SearchBackend))
        self.server.release = threading.Event()
        self.server.got = []
        self.scope = dict(device="harmony", method="POST", path=PATH)
        self.target = dict(
            origin=ORIGIN,
            ip="127.0.0.1",
            port=self.server.server_port,
            scheme="http",
            preserve_host=False,
        )
        self.profile = dict(origins=[ORIGIN], targets={"qa": self.target}, redact=["query"])
        self.rule = dict(
            name="test",
            match=dict(origin=ORIGIN, query={"channel": "demo"}, **self.scope),
            request={"query": {"version": "1.2.0"}},
            route="qa",
            sse={"end_marker": "frame_done"},
        )

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.release.set)
        profile, rules = self.root / "profile", self.root / "rules"
        profile.write_text(json.dumps(self.profile))
        rules.write_text(json.dumps({"rules": [self.rule]}))
        return self.enterContext(
            local_proxy(self.state, profile, rules, "--device", "127.0.0.1=harmony")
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
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Cookie", headers)
        self.assertEqual(body, b"{}")
        query = parse_qs(urlsplit(path).query)
        self.assertEqual(query["version"], ["1.2.0"])
        row = self.last()
        self.assertEqual(row["sse"]["footer"]["error_code"], 0)
        self.assertFalse(row["sse"].get("incomplete"))
        report = render(row)
        self.assertIn("/sse/frames/0/data/catalog", report)
        self.assertNotIn("hidden_", report)
        self.assertNotIn("hidden", json.dumps(row))
        self.assertEqual(row["sse"]["frames"][0]["parts"], 2)
        self.assertEqual(pointer(row, "/sse/frames/0/data" + TITLE), "before")
        self.assertTrue(pointer(row, "/sse/frames/1/data/complete"))
        self.assertLess(row["sse"]["first_event_ms"], 5000)
        self.assertGreaterEqual(row["sse"]["first_frame_ms"] - row["sse"]["first_event_ms"], 100)
        self.assertEqual(row["sse"]["total_ms"], row["duration_ms"])

    def test_real_frame_edit(self):
        self.rule["sse"]["replace"] = {TITLE: "新头像"}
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
        stream = EventStream(SSE(end_marker="frame_done"), time.time(), Redactor(), 4096)
        stream(data)
        self.assertEqual(pointer(stream.info, "/frames/0/data" + TITLE), "新头像")
        self.assertEqual(self.last()["sse"]["frames"][0]["changed"], [TITLE])

    def test_route_isolation(self):
        with closing(client(self.start())) as c:
            for path, status in [
                (SEARCH + "&token=secret", 422),
                (SEARCH.replace("demo", "110"), 403),
                ("/other", 403),
            ]:
                c.request("POST", path, b"")
                r = c.getresponse()
                self.assertEqual(r.status, status)
                r.read()
        self.assertFalse(self.server.got)
    def test_form_and_json(self):
        target = Profile.model_validate(self.profile).targets["qa"]
        for mime, body in [
            ("application/json", b'{"query":"abc","color":"test"}'),
            ("application/x-www-form-urlencoded", b"color=123&query=abc"),
        ]:
            req = http.Request.make("POST", ORIGIN + SEARCH, body, {"Content-Type": mime})
            with self.assertRaises(ValueError):
                route_request(req, target, Redactor(["query"]))
            route_request(req, target)
            self.assertEqual(req.raw_content, body)

    def test_plain_rule_detects_framing_before_server_finishes(self):
        del self.rule["sse"]
        with closing(client(self.start())) as c:
            c.request("POST", SEARCH, b"{}")
            r = c.getresponse()
            self.assertEqual(r.read(len(FIRST)), FIRST)
            self.assertFalse(self.server.release.is_set())
            self.server.release.set()
            self.assertEqual(r.read(), SECOND + END + LAST + FOOTER)
        s = self.last()["sse"]
        self.assertTrue(s["auto_framed"])
        self.assertEqual([f["parts"] for f in s["frames"]], [2, 1])
        self.assertEqual([f["event_start"] for f in s["frames"]], [0, 3])
        self.assertEqual([e["end"] for e in s["events"]], [False, False, True, False, True])
        self.assertEqual(s["first_frame_ms"], s["events"][2]["at_ms"])
        self.assertEqual(s["footer"]["error_code"], 0)
        self.assertNotIn("hidden", json.dumps(s))

    def test_large_auto_stream_and_explicit_limit(self):
        defaults = Profile(origins=[ORIGIN])
        self.assertEqual(defaults.capture_bytes, 1_048_576)
        self.assertEqual(defaults.sse_capture_bytes, 4_194_304)
        capped = Profile(origins=[ORIGIN], capture_bytes=1_048_576)
        self.assertEqual(capped.sse_capture_bytes, 1_048_576)
        body = json.dumps({"items": ["x" * 570650], "token": "hidden"}).encode()
        messages = [b"data: " + body[i:i+51900] + b"\n\n" for i in range(0, len(body), 51900)]
        raw = b"".join(messages + [END]) * 2
        for profile in (defaults, capped):
            s = EventStream(SSE(), time.time(), Redactor(), profile.sse_capture_bytes, auto_footers={})
            chunks = [raw[i:i+8192] for i in range(0, len(raw), 8192)]
            self.assertEqual(b"".join(s(chunk) for chunk in chunks) + s(b""), raw)
            self.assertNotIn("hidden", json.dumps(s.info))
            if profile is capped:
                self.assertEqual(s.info["capture_stopped"], "capture_bytes")
            else:
                self.assertNotIn("capture_stopped", s.info)
                self.assertEqual(len(s.info["events"]), 24)
                self.assertEqual([f["parts"] for f in s.info["frames"]], [11, 11])
                self.assertTrue(all("data" in f for f in s.info["frames"]))

    def test_auto_detection_is_conservative(self):
        for raw in (b'data: {"n":1}\n\ndata: {"n":2}\n\n',
                    b'data: {"n":1}\n\ndata: {"n":2}\n\n' + END,
                    FIRST + END, FIRST + SECOND, FIRST + SECOND + b"data: [DONE]\n\n"):
            s = EventStream(SSE(), time.time(), Redactor(), 4096, auto_footers={})
            self.assertEqual(s(raw) + s(b""), raw)
            self.assertNotIn("auto_framed", s.info)
            self.assertEqual(len(s.info["events"]), len(s.info["frames"]))
        s = EventStream(SSE(end_marker="custom"), time.time(), Redactor(), 4096, auto_footers={})
        s(BODY)
        s(b"")
        self.assertNotIn("auto_framed", s.info)
        self.assertTrue(s.info["incomplete"])

    def test_auto_footer_and_truncation(self):
        body = BODY.replace(b'complete', b'stream_end').replace(b'frame_done', b'batch_end')
        footer = b'{"status_code":0,"job_id":42,"token":"hidden"}'
        for raw, ok in [(body + footer, True), (body + footer[:-1], False),
                        (body + b'{"unrelated":true}', False), (body + FIRST, False),
                        (body.replace(b'true', b'false') + footer, False),
                        (body.replace(b'true', b'true,"job_id":41') + footer, False)]:
            s = EventStream(SSE(), time.time(), Redactor(["query"]), 4096, auto_footers={})
            encoded = gzip.compress(raw)
            gz = EventStream(SSE(), time.time(), Redactor(["query"]), 4096, "gzip", auto_footers={})
            for stream, payload in [(s, raw), (gz, encoded)]:
                self.assertEqual(b"".join(stream(bytes([b])) for b in payload) + stream(b""), payload)
                self.assertEqual("footer" in stream.info, ok)
                self.assertEqual(bool(stream.info.get("incomplete")), not ok)
                self.assertNotIn("hidden", json.dumps(stream.info))

    def test_search_footer(self):
        footer = FOOTER[:-1] + b',"token":"hidden_token"}'
        for suffix in [b"", b"\n", b"\r\n"]:
            with self.subTest(suffix=suffix):
                stream = EventStream(SSE(end_marker="frame_done"), time.time(), Redactor(), 4096)
                raw = BODY + footer + suffix
                self.assertEqual(b"".join(stream(bytes([b])) for b in raw) + stream(b""), raw)
                self.assertFalse(stream.info.get("incomplete"))
                self.assertEqual(stream.info["footer"]["error_code"], 0)
                self.assertNotIn("hidden_token", json.dumps(stream.info))
                self.assertEqual(len(stream.info["frames"]), 2)
                self.assertEqual(len(stream.info["events"]), 5)

    def test_footer_does_not_hide_truncation(self):
        for raw in [
            FOOTER, FIRST + SECOND + END + FOOTER, BODY + FOOTER[:-1],
            BODY + b'{"unrelated":true}', BODY + b"data: " + FOOTER,
            BODY + b"data: partial\n\n" + FOOTER,
            BODY.replace(b'"complete":true', b'"complete":true,"trace_id":43') + FOOTER,
        ]:
            with self.subTest(size=len(raw)):
                stream = EventStream(SSE(end_marker="frame_done"), time.time(), Redactor(), 4096)
                stream(raw)
                stream(b"")
                self.assertTrue(stream.info.get("incomplete"))
                self.assertNotIn("footer", stream.info)

    def test_chunk_splits_and_gzip(self):
        for encoding in ["identity", "gzip"]:
            stream = EventStream(
                SSE(end_marker="done"), time.time(), Redactor(["query"]), 4096, encoding
            )
            raw = BODY.replace(b"frame_done", b"done").replace(b"before", "中文".encode())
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
                SSE(end_marker="frame_done", replace={TITLE: "x"}), time.time(), Redactor(), limit
            )
            pieces = []
            for chunk in [raw[: len(FIRST)], raw[len(FIRST) :], b""]:
                out = stream(chunk)
                pieces.extend([out] if isinstance(out, bytes) else out)
            self.assertEqual(b"".join(pieces), raw)
            self.assertNotIn("not-json", json.dumps(stream.info))
