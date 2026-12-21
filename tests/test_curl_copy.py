import asyncio
from http.client import HTTPConnection
import shlex
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, patch

from mitmproxy import http

from appcap.curl_copy import CurlCopies, command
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
