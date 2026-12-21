"""Local inspector reads only committed, sanitized records without changing capture state."""

import http.client
import json
import threading
import unittest
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from appcap.store import Store
from appcap.web import LocalViewer


class WebTest(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(TemporaryDirectory(dir="."))).resolve()
        self.web = self.enterContext(LocalViewer(self.state, 0))
        self.addr = self.web.server_address
        worker = threading.Thread(target=self.web.serve_forever, args=(0.03,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(self.web.shutdown)

    def get(self, path, headers=None, method="GET"):
        with closing(http.client.HTTPConnection(*self.addr, timeout=4)) as client:
            client.request(
                method, path, headers=headers if headers is not None else {"X-AppCap-View": "1"}
            )
            response = client.getresponse()
            return response.status, response.headers, response.read()

    def save(self, db, data):
        return db.save(
            {
                "session": "test",
                "device": "local",
                "method": "POST",
                "host": "search.demo.test",
                "path": "/api/catalog",
                "rule": None,
                "status": 200,
                "action": "forward",
                "started": "2026-12-21T06:00:00Z",
                "duration_ms": 301,
                "error": None,
            },
            data,
        )

    def test_workspace_and_footer_outside_filter_toolbar(self):
        class Layout(HTMLParser):
            depth = 0

            def handle_starttag(self, tag, attrs):
                if tag == "div":
                    self.depth += 1
                if tag in ("main", "footer"):
                    depths[tag] = self.depth

            def handle_endtag(self, tag):
                if tag == "div":
                    self.depth -= 1

        depths = {}
        parser = Layout()
        parser.feed(self.get("/")[2].decode())
        parser.close()
        self.assertEqual(depths, {"main": 0, "footer": 0})

    def test_local_only_assets_and_origin(self):
        self.assertEqual(self.addr[0], "127.0.0.1")
        for path, mime in [
            ("/", "text/html"),
            ("/live.css", "text/css"),
            ("/live.js", "text/javascript"),
        ]:
            status, headers, body = self.get(path, {})
            self.assertEqual(status, 200)
            self.assertTrue(body)
            self.assertTrue(headers["Content-Type"].startswith(mime))
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertNotIn("Access-Control-Allow-Origin", headers)
        for hdr in [
            {"Host": "example.org"},
            {"Origin": "https://example.org"},
            {"Sec-Fetch-Site": "cross-site"},
        ]:
            self.assertEqual(self.get("/api/flows?after=0", {"X-AppCap-View": "1", **hdr})[0], 403)
        self.assertEqual(self.get("/api/flows?after=0", {})[0], 403)
        self.assertEqual(self.get("/api/flows?after=0", method="POST")[0], 501)
        for path in [
            "/../local.profile.json",
            "/ca/mitmproxy-ca.pem",
            "/api/flows?after=-1",
            "/api/flows?after=1&path=/api",
            "/api/flows?after=0&tail=-1",
            "/api/flows?after=9999999999999999999999",
        ]:
            self.assertEqual(self.get(path)[0], 404)

    def test_incremental_and_retention(self):
        path = "/api/flows?after="
        self.assertEqual(self.get(path + "0")[0], 503)
        self.assertFalse((self.state / "flows.sqlite3").exists())
        with closing(Store(self.state, 2)) as db:
            self.assertEqual(json.loads(self.get(path + "0")[2])["flows"], [])
            first = self.save(db, {"response": {"body": {"trace_id": 999999999999999999}}})
            frame = {"sse": {"frames": [{"data": {"text": "</script>"}}], "footer": {"error_code": 0}}}
            second = self.save(db, frame)
            data = json.loads(self.get(path + "0")[2])
            self.assertEqual([r["id"] for r in data["flows"]], [first, second])
            self.assertEqual(json.loads(data["flows"][1]["data"]), frame)
            self.assertIn("999999999999999999", data["flows"][0]["data"])
            self.assertEqual(json.loads(self.get(path + str(second))[2])["flows"], [])
            third = self.save(db, {"response": {"body": {"value": "中文" * 10000}}})
            delta = json.loads(self.get(path + str(second))[2])
            self.assertEqual((delta["oldest"], delta["latest"]), (second, third))
            self.assertEqual(len(delta["flows"]), 1)
            self.assertEqual(
                json.loads(delta["flows"][0]["data"])["response"]["body"]["value"], "中文" * 10000
            )
            self.assertEqual(db.latest(), third)

    def test_recent_window_and_clear_cursor_leave_storage_untouched(self):
        with closing(Store(self.state, 100)) as db:
            for i in range(60):
                self.save(db, {"response": {"body": i}})
            recent = json.loads(self.get("/api/flows?after=0&tail=40")[2])
            self.assertEqual([r["id"] for r in recent["flows"]], list(range(21, 61)))
            marker = json.loads(self.get("/api/flows?after=30&tail=0")[2])
            self.assertEqual(marker, {"oldest": 1, "latest": 60, "flows": []})
            self.save(db, {"response": {"body": "new"}})
            delta = json.loads(self.get("/api/flows?after=60&tail=40")[2])
            self.assertEqual([r["id"] for r in delta["flows"]], [61])
            self.assertEqual(len(list(db.select({}, limit=100))), 61)
            self.assertEqual(len(json.loads(self.get("/api/flows?after=0")[2])["flows"]), 61)

    def test_batch_boundary_keeps_whole_response(self):
        with closing(Store(self.state, 10)) as db, patch("appcap.web.BATCH_BYTES", 120):
            for i in range(3):
                self.save(db, {"response": {"body": {"value": "a" * 300, "sequence": i}}})
            for cursor in range(3):
                delta = json.loads(self.get("/api/flows?after=" + str(cursor))[2])
                self.assertEqual(delta["latest"], 3)
                self.assertEqual(len(delta["flows"]), 1)
                item = json.loads(delta["flows"][0]["data"])
                self.assertEqual(item["response"]["body"]["sequence"], cursor)
                self.assertEqual(item["response"]["body"]["value"], "a" * 300)
