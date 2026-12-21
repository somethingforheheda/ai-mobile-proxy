import json
import unittest
from pathlib import Path

from mitmproxy import http

from appcap.cli import devices_for, parser
from appcap.config import Match, Profile, Request, Response, RuleFile, Rules, load
from appcap.messages import edit_request, edit_response, route_request, snapshot
from appcap.privacy import MASK, Redactor
from appcap.queries import pointer
from appcap.report import render

ORIGIN = "https://search.demo.test"


class MessagesTest(unittest.TestCase):
    def setUp(self):
        self.profile = load(Path("examples/profile.json"), Profile)
        self.rules = RuleFile(Path("examples/rules.json"), self.profile).current()
        self.scrub = Redactor(self.profile.redact)

    def test_device_scope(self):
        for opts in (
            [],
            ["--authorized", "--listen", "0.0.0.0"],
            ["--authorized", "--listen", "192.168.1.25"],
        ):
            with self.assertRaises(ValueError):
                devices_for(parser().parse_args(["start", *opts]))
        args = parser().parse_args(
            [
                "start",
                "--authorized",
                "--listen",
                "192.168.1.25",
                "--device",
                "192.168.1.2=ios",
                "--device",
                "192.168.1.3=harmony",
            ]
        )
        self.assertEqual(devices_for(args)["192.168.1.3"], "harmony")
        match = Match(origin=ORIGIN, device="harmony", path="/api")
        req = http.Request.make("GET", ORIGIN + "/api")
        self.assertTrue(match.matches(ORIGIN, req, "harmony"))
        self.assertFalse(match.matches(ORIGIN, req, "ios"))

    def test_scope_and_validation(self):
        for origin in ["https://*.test", "https://site.test/", "https://a@b.test", "file://host"]:
            with self.assertRaises(ValueError):
                Profile(origins=[origin])
        for edits in [
            {"headers": {"X-Session": "1"}},
            {"headers": {"X-User-Id": "fake"}},
            {"headers": {"Authorization": "abc"}},
            {"headers": {"Host": "x"}},
            {"headers": {"X-Test": "y\r\nz"}},
            {"headers": {"Content-Length": "4"}},
            {"json_merge": {"data": [{"access_token": "value"}]}},
            {"form": {"password": "1234"}},
            {"extra_field": True},
        ]:
            with self.assertRaises(ValueError):
                Request.model_validate(edits)
        with self.assertRaises(ValueError):
            self.rules.validate_scope(Profile(origins=["https://other.test"]))
        with self.assertRaises(ValueError):
            Rules.model_validate(
                {
                    "rules": [
                        {
                            "name": "bad",
                            "route": "x",
                            "mock": {},
                            "match": {"origin": ORIGIN, "path": "/"},
                        }
                    ]
                }
            )

    def test_match_and_query(self):
        rule = self.rules.rules[1]
        req = http.Request.make("POST", ORIGIN + "/api/catalog?tag=a&channel=demo&tag=b")
        self.assertTrue(rule.match.matches(ORIGIN, req))
        self.assertTrue(self.rules.rules[2].match.matches(ORIGIN, req))
        edit_request(req, rule.request)
        self.assertEqual(req.query.get_all("tag"), ["a", "b"])
        self.assertEqual(req.query["version"], "1.2.0")
        req.query["channel"] = "demo0"
        self.assertFalse(rule.match.matches(ORIGIN, req))
        req.path = "/api/catalog/extra?channel=demo"
        self.assertFalse(rule.match.matches(ORIGIN, req))
        self.assertTrue(
            Match(origin=ORIGIN, path_regex="/api/.+", headers={"x-debug-scene": "catalog-demo"}).matches(
                ORIGIN, req
            )
        )

    def test_form_and_removal(self):
        req = http.Request.make(
            "POST",
            ORIGIN + "/a?k=1&rm=yes",
            b"tag=1&x=y&tag=2",
            {"Content-Type": "application/x-www-form-urlencoded", "X-Old": "yes"},
        )
        edit_request(
            req,
            Request(
                path="/b",
                method="PUT",
                query={"rm": None},
                form={"x": None, "a": "新"},
                headers={"X-Old": None},
            ),
        )
        self.assertEqual((req.method, req.path), ("PUT", "/b?k=1"))
        self.assertEqual(req.urlencoded_form.get_all("tag"), ["1", "2"])
        self.assertEqual(req.urlencoded_form["a"], "新")
        self.assertNotIn("X-Old", req.headers)
        self.assertNotIn("x", req.urlencoded_form)

    def test_redaction_and_compression(self):
        payload = {"email": "hidden1", "data": [{"phone_number": "hidden2", "ok": 1}]}
        for encoding in ["gzip", "deflate", "br", "zstd"]:
            with self.subTest(encoding=encoding):
                resp = http.Response.make(
                    200,
                    json.dumps(payload).encode(),
                    {
                        "Content-Type": "application/json",
                        "Content-Encoding": encoding,
                        "Set-Cookie": "hidden3",
                        "ETag": "abc",
                    },
                )
                view = snapshot(resp, self.profile, self.scrub)
                self.assertNotIn("hidden", json.dumps(view))
                self.assertEqual(view["body"]["data"][0]["phone_number"], MASK)
                edit_response(resp, Response(status=201, json_merge={"data": [1], "new": True}))
                self.assertEqual(json.loads(resp.content), {"email": "hidden1", "data": [1], "new": True})
                self.assertNotIn("etag", resp.headers)
                self.assertEqual(int(resp.headers["content-length"]), len(resp.raw_content))

    def test_capture_limits(self):
        profile = Profile(origins=[ORIGIN], capture_bytes=512)
        for body, kind in [
            (b"[" + b"1," * 300 + b"1]", "too_large"),
            (b'{"token":"private"', "invalid_or_unsupported"),
            (b"\xff", "omitted"),
        ]:
            msg = http.Response.make(200, body, {"Content-Encoding": "gzip"})
            view = snapshot(msg, profile, self.scrub)
            self.assertEqual(view["kind"], kind)
            self.assertNotIn("body", view)

    def test_route_rejects_sensitive_and_binary(self):
        for path, data in [("/?token=private", b""), ("/", b'{"password":"a"}'), ("/", b"\xff")]:
            with self.assertRaises(ValueError):
                route_request(
                    http.Request.make("POST", ORIGIN + path, data), self.profile.targets["local-search"]
                )

    def test_html_and_pointer(self):
        value = {"a/b": [{"~": '</script><img src=x onerror="bad()">'}], "id": 999999999999999999}
        row = {
            "method": "GET",
            "host": "a.test",
            "path": "/<svg>",
            "status": 200,
            "duration_ms": 1,
            "id": 42,
            "started": "",
            "device": "local",
            "action": "mock",
            "rule": None,
            "error": None,
            "request": {},
            "response": {"body": value},
        }
        html = render(row)
        self.assertNotIn("<img", html)
        self.assertNotIn("<svg>", html)
        self.assertIn("999999999999999999", html)
        key = "/response/body/a~1b/0/~0"
        self.assertIn(f'data-ptr="{key}"', html)
        self.assertEqual(pointer(row, key), value["a/b"][0]["~"])
        with self.assertRaises(ValueError):
            pointer(row, "/response/body/a~1b/-1")
