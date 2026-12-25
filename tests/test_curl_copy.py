import asyncio
import json
from http.client import HTTPConnection
import shlex
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock, patch

from mitmproxy import http
from mitmproxy.test.tflow import tflow

from appcap.config import Profile, RuleFile, Rules
from appcap.curl_copy import CurlCopies, command
from appcap.proxy import Capture
from appcap.web import LocalViewer


class CopyTests(unittest.IsolatedAsyncioTestCase):
    def test_request(self):
        body = """{"q":"a ' $(echo example) 示例"}"""
        req = http.Request.make("POST", "https://example.test/s?q=a&q=b%20c", body.encode(),
                                {"Accept": "text/event-stream", "Cookie": "demo=example"})
        req.headers.add("X-Tag", "a")
        req.headers.add("X-Tag", "b")
        parts = shlex.split(command(req).replace("\\\n", ""))
        self.assertEqual(parts[parts.index("--url")+1], req.url)
        self.assertEqual(parts[parts.index("--data-raw")+1], body)
        self.assertIn("Cookie: demo=example", parts)
        self.assertIn("X-Tag: a", parts)
        self.assertIn("X-Tag: b", parts)
        self.assertIn("--no-buffer", parts)
        self.assertNotIn("content-length", command(req).lower())
        req.raw_content = b"\x00\xff"
        self.assertIn("--data-binary @-", command(req))

    origin = "https://search.demo.test"
    scope = dict(device="test", method="POST", path="/api/catalog")
    headers = {"X-Test-Actor": "sample-reader", "X-Test-Mode": "0", "X-Test-Secret": "private-test"}

    def profile(self, headers=None, secrets=None, **options):
        account = dict(**self.scope, headers=headers or self.headers, **options)
        target = dict(origin=self.origin, scheme="http", ip="127.0.0.1", port=9001, test_account=account)
        return Profile(origins=[self.origin], targets={"qa": target}, secret_names=secrets or [])

    def rule(self, **options):
        return dict(name="qa", match=dict(origin=self.origin, **self.scope),
                    route="qa", use_test_account=True, **options)

    def test_copy_scope(self):
        for names in (["X-Unknown"], ["X-Test-Actor", "x-test-actor"], ["*"], ["X-Test-Secret"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.profile(curl_headers=names)
        for name, value in [("Authorization", "abc"), ("X-API-Key", "abc"), ("X-Test", "Bearer abc"),
                            ("X-Internal", "abc"), ("X-Test", "internal=abc")]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.profile({name: value}, secrets=["internal"], curl_headers=[name])
        profile = self.profile(curl_headers=["X-Test-Actor"])
        for names in (["X-Test-Mode"], ["x-test-actor", "X-Test-Actor"]):
            with self.assertRaises(ValueError):
                Rules(rules=[self.rule(curl_headers=names)]).validate_scope(profile)
        with self.assertRaises(ValueError):
            Rules(rules=[dict(self.rule(), use_test_account=False, curl_headers=["X-Test-Actor"])])

    def capture(self, profile, **options):
        source = Mock(profile=profile)
        source.current.return_value = Rules(rules=[self.rule(**options)])
        source.current.return_value.validate_scope(profile)
        store = Mock()
        store.save.return_value = 1
        return Capture(source, store, {"127.0.0.1": "test"}, {})

    def start_request(self, capture):
        request = http.Request.make("POST", self.origin + self.scope["path"], b"{}", {
            "Host": "search.demo.test", "Content-Type": "application/json", "Cookie": "private-cookie",
            "Authorization": "private-auth", "X-Test-Actor": "original-id",
        })
        flow = tflow(req=request)
        capture.requestheaders(flow)
        capture.request(flow)
        self.assertEqual(flow.request.headers["X-Test-Secret"], "private-test")
        return flow

    async def test_routed_test_identity(self):
        names = ["x-test-actor", "X-Test-Mode"]
        for profile_options, rule_options, expected in [
            ({}, {}, []),
            ({"curl_headers": names}, {}, ["X-Test-Actor", "X-Test-Mode"]),
            ({"curl_headers": names}, {"curl_headers": ["x-test-mode"]}, ["X-Test-Mode"]),
            ({"curl_headers": names}, {"curl_headers": []}, []),
        ]:
            for success in (True, False):
                capture = self.capture(self.profile(**profile_options), **rule_options)
                capture.curl_copies = CurlCopies(1)
                flow = self.start_request(capture)
                if success:
                    flow.response = http.Response.make(200, b"{}")
                    await capture.response(flow)
                else:
                    capture.error(flow)
                _, _, before, current = capture.curl_copies.rows[1]
                self.assertIn("original-id", command(before))
                self.assertNotIn("original-id", command(current))
                self.assertNotIn("private-", command(current))
                for name, value in self.headers.items():
                    self.assertEqual(name + ": " + value in command(current), name in expected)
                saved = capture.store.save.call_args.args[1]
                self.assertEqual(saved["curl_status"], "cached")
                self.assertEqual(saved["curl_test_headers"], len(expected))
                for name in self.headers:
                    self.assertEqual(dict(saved["request"]["headers"])[name], "[REDACTED]")
                self.assertNotIn("private-", str(saved))
                self.assertNotIn("sample-reader", str(saved))
                capture.curl_copies.discard(1)

    async def test_hot_reload_does_not_change_inflight_copy(self):
        profile = self.profile(curl_headers=["X-Test-Actor"])
        folder = Path(self.enterContext(TemporaryDirectory()))
        path = folder / "rules.json"
        path.write_text(json.dumps({"rules": [self.rule()]}))
        store = Mock()
        store.save.side_effect = [1, 2, 3]
        capture = Capture(RuleFile(path, profile), store, {"127.0.0.1": "test"}, {})
        cache = capture.curl_copies = CurlCopies(3)
        first = self.start_request(capture)
        second = self.start_request(capture)
        second.request.headers["X-Test-Actor"] = "unexpected"
        path.write_text(json.dumps({"rules": [self.rule(curl_headers=[])]}))
        for flow in (first, second, self.start_request(capture)):
            capture.error(flow)
        self.assertIn("X-Test-Actor", cache.rows[1][3].headers)
        self.assertNotIn("X-Test-Actor", cache.rows[2][3].headers)
        self.assertNotIn("X-Test-Actor", cache.rows[3][3].headers)

    async def test_unavailable_reasons(self):
        capture = self.capture(self.profile())
        capture.error(self.start_request(capture))
        self.assertEqual(capture.store.save.call_args.args[1]["curl_status"], "disabled")
        capture.curl_copies = CurlCopies(1)
        with patch("appcap.curl_copy.MAX_BYTES", 1):
            capture.error(self.start_request(capture))
        self.assertEqual(capture.store.save.call_args.args[1]["curl_status"], "oversize")
        self.assertFalse(capture.curl_copies.rows)
        flow = self.start_request(capture)
        flow.metadata["action"] = "blocked"
        capture.error(flow)
        self.assertEqual(capture.store.save.call_args.args[1]["curl_status"], "blocked")
        self.assertFalse(capture.curl_copies.rows)

    async def test_click(self):
        # Keep the Unix socket path short even in deeply nested macOS checkouts.
        root = Path(self.enterContext(TemporaryDirectory(dir="."))).relative_to(Path.cwd())
        session = "0123456789ab"
        cache = CurlCopies(1)
        await self.enterAsyncContext(cache.listen(root, session))
        viewer = self.enterContext(LocalViewer(root, 0))
        worker = threading.Thread(target=viewer.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(viewer.shutdown)
        headers = {"Origin": "http://" + viewer.authority, "Sec-Fetch-Site": "same-origin",
                   "X-AppCap-View": "1"}

        def post(variant, h=headers):
            client = HTTPConnection(*viewer.server_address, timeout=4)
            try:
                client.request("POST", f"/api/copy-curl/{session}/1/{variant}", headers=h)
                response = client.getresponse()
                return response.status, response.read()
            finally:
                client.close()

        before = http.Request.make("GET", "https://example.test/?q=a")
        current = http.Request.make("GET", "http://127.0.0.1:9081/?q=a", headers={"X-User-Id": "demo"})
        cache.remember(1, before, current)
        proc = AsyncMock()
        proc.returncode = 0
        with patch("appcap.curl_copy.asyncio.create_subprocess_exec", return_value=proc) as launch:
            for key in headers:
                self.assertEqual(await asyncio.to_thread(post, "original", {**headers, key:"bad"}), (403,b""))
            launch.assert_not_called()
            for variant, req in [("original", before), ("current", current)]:
                self.assertEqual(await asyncio.to_thread(post, variant), (204,b""))
                self.assertEqual(launch.call_args.args, ("/usr/bin/pbcopy",))
                self.assertEqual(proc.communicate.await_args.args, (command(req).encode(),))
            cache.remember(2, None, current)
            self.assertEqual(await asyncio.to_thread(post, "current"), (410,b""))
            self.assertEqual(launch.await_count, 2)
            session = "abcdef123456"
            self.assertEqual(await asyncio.to_thread(post, "current"), (409, b""))
            self.assertEqual(launch.await_count, 2)
