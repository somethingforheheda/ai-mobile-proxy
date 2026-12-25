"""Local clients, CA, proxy and backend. No Internet or phone required."""

import asyncio
import gzip
import http.client
import json
import ssl
import subprocess
import sys
import threading
import unittest
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded
from mitmproxy import certs

from appcap.demo import client, local_proxy
from appcap.queries import one
from appcap.store import Store

TAG = {"X-Appcap-App": "search-debug"}
SEARCH = "/api/catalog?channel=demo&tag=a&tag=b"


class Backend(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.path, self.headers, json.loads(body)))
        response = gzip.compress(b'{"data":{"was":"here","has_more":true},"token":"hidden-result"}')
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Set-Cookie", "hidden-cookie")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


@contextmanager
def backend(tmp, name=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), Backend) as server:
        server.requests = []
        server.sni = []
        if name:
            store = certs.CertStore.from_store(tmp / "upstream", "unit", 2048)
            cert = store.get_cert(name, [x509.DNSName(name)])
            leaf = tmp / "upstream" / "leaf.pem"
            leaf.write_bytes(cert.cert.to_pem())
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(leaf, tmp / "upstream" / "unit-ca.pem")
            context.set_servername_callback(lambda _conn, sni, _ctx: server.sni.append(sni))
            server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join(3)


def call(conn, path=SEARCH, headers=TAG, body=b'{"q":"ocean"}'):
    conn.request("POST", path, body, {"Content-Type": "application/json", **headers})
    resp = conn.getresponse()
    return resp.status, resp.read(), resp.headers


def h2_post(sock, h2):
    stream = h2.get_next_available_stream_id()
    h2.send_headers(
        stream,
        [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "search.demo.test"),
            (":path", SEARCH),
            ("x-appcap-app", "search-debug"),
            ("content-type", "application/json"),
        ],
    )
    h2.send_data(stream, b"{}", end_stream=True)
    status, body = None, bytearray()
    while True:
        sock.sendall(h2.data_to_send())
        packet = sock.recv(65536)
        if not packet:
            raise EOFError("HTTP/2 connection closed")
        for item in h2.receive_data(packet):
            if isinstance(item, ResponseReceived):
                status = int(dict(item.headers)[b":status"])
            elif isinstance(item, DataReceived):
                body.extend(item.data)
                h2.acknowledge_received_data(item.flow_controlled_length, stream)
            elif isinstance(item, StreamEnded):
                return status, json.loads(body)


class ProxyTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.state = self.root / "state"
        self.profile = json.loads(Path("examples/profile.json").read_text())
        self.rules = json.loads(Path("examples/rules.json").read_text())
        self.profile_path = self.root / "profile.json"
        self.rules_path = self.root / "rules.json"

    def start(self, *args):
        self.profile_path.write_text(json.dumps(self.profile))
        self.rules_path.write_text(json.dumps(self.rules))
        return self.enterContext(local_proxy(self.state, self.profile_path, self.rules_path, *args))

    def cli(self, *args):
        return subprocess.check_output(
            [sys.executable, "-m", "appcap", "--state", str(self.state), *args],
            text=True,
            timeout=10,
        )

    def test_local_file_and_rule_controls(self):
        root = self.root / "mocks"
        root.mkdir()
        file = root / "offline.json"
        file.write_text('{"local":1}')
        rule = self.rules["rules"][1]
        del rule["mock"]
        rule["map_local"] = file.name
        with closing(client(self.start())) as conn:
            self.assertEqual(json.loads(call(conn)[1]), {"local": 1})
            with closing(Store(self.state)) as db:
                row = one(db, {})
            self.assertEqual(row["effects"]["file"], "mocks/offline.json")
            self.assertFalse(row["effects"]["upstream"])
            self.assertNotIn("peer", row)
            file.write_text('{"local":2}')
            self.assertEqual(json.loads(call(conn)[1]), {"local": 2})
            opts = ("--profile", str(self.profile_path), "--rules", str(self.rules_path))
            self.cli("rules", "disable", *opts, "--name", rule["name"], "--dry-run")
            self.assertEqual(call(conn)[0], 200)
            self.cli("rules", "disable", *opts, "--name", rule["name"])
            self.assertEqual(call(conn)[0], 403)
            self.cli("rules", "restore", *opts)
            self.assertEqual(call(conn)[0], 200)
            file.unlink()
            self.assertEqual(call(conn)[0], 503)

    def test_script_on_remote(self):
        self.rules["rules"][2]["response"] = {"script": [
            {"each": "/data", "when": {"was": "here"}, "key": "title", "value": "示例"},
            {"each": "/data", "key": "has_more", "op": "delete"},
        ]}
        server, ready = self.route()
        with closing(client(ready)) as c:
            self.assertEqual(json.loads(call(c)[1])["data"], {"was": "here", "title": "示例"})
        self.assertEqual(len(server.requests), 1)
        with closing(Store(self.state)) as db:
            row = one(db, {})
        self.assertNotIn("hidden", json.dumps(row))
        self.assertIn({"path": "/body/data/title", "after": "示例"}, row["effects"]["response"])
        self.assertIn({"path": "/body/data/has_more", "before": True}, row["effects"]["response"])
        self.assertEqual(row["effects"]["remote"], "local-search")

    def test_mock_and_read_cli(self):
        ready = self.start()
        with closing(client(ready)) as c:
            status, body, _ = call(c, headers={**TAG, "Cookie": "hidden-cookie"})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["errno"], 0)
        row = json.loads(self.cli("list", "--device", "local", "--full"))
        self.assertNotIn("hidden", json.dumps(row))
        self.assertEqual(row["action"], "mock")
        self.assertNotIn("peer", row)
        self.assertNotIn("version", dict(row["before_request"]["query"]))
        self.assertEqual(dict(row["request"]["query"])["version"], "1.2.0")
        self.assertEqual(json.loads(self.cli("show", "--pointer", "/response/body/data/items/0/id")), 101)
        self.assertEqual(json.loads(self.cli("endpoints"))["hits"], 1)
        self.assertEqual(json.loads(self.cli("watch", "--after", "0", "--limit", "1"))["id"], 1)
        dest = self.root / "record.html"
        self.cli("html", "--path", "/api/catalog", "--out", str(dest))
        self.assertIn("海边日落", dest.read_text())
        self.assertNotIn("hidden-cookie", dest.read_text())

    def test_only_path_init(self):
        cmd = [sys.executable, "-m", "appcap", "init", "--origin", "https://api.example.test",
               "--only-path", "/api/catalog", "--only-path", "/api/info"]
        subprocess.run(cmd, cwd=self.root, check=True, capture_output=True)
        profile = json.loads((self.root / "local.profile.json").read_text())
        rules = json.loads((self.root / "local.rules.json").read_text())
        self.assertEqual(profile["unmatched"], "passthrough")
        self.assertNotIn("capture_bytes", profile)
        self.assertEqual([r["match"]["path"] for r in rules["rules"]], ["/api/catalog", "/api/info"])
        self.assertTrue(all("sse" not in r for r in rules["rules"]))
        self.cli("validate", "--profile", str(self.root / "local.profile.json"),
                 "--rules", str(self.root / "local.rules.json"))

    def test_init_fragmented_stream(self):
        cmd = [sys.executable, "-m", "appcap", "init", "--origin", "https://api.example.test",
               "--sse-end-marker", "frame_done"]
        path = ["--only-path", "/api/catalog"]
        for extra in ([], path + ["--only-path", "/other"], path + ["--capture-bytes", "16777217"]):
            result = subprocess.run(cmd + extra, cwd=self.root, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((self.root / "local.profile.json").exists())
            self.assertFalse((self.root / "local.rules.json").exists())
        subprocess.run(cmd + path + ["--capture-bytes", "4194304"], cwd=self.root,
                       capture_output=True, check=True)
        profile = json.loads((self.root / "local.profile.json").read_text())
        rules = json.loads((self.root / "local.rules.json").read_text())["rules"]
        self.assertEqual(profile["capture_bytes"], 4194304)
        self.assertEqual(profile["unmatched"], "passthrough")
        self.assertEqual(rules[0]["sse"], {"end_marker": "frame_done"})
        self.cli("validate", "--profile", str(self.root / "local.profile.json"),
                 "--rules", str(self.root / "local.rules.json"))

    def test_init_keeps_explicit_one_mib_cap(self):
        cmd = [sys.executable, "-m", "appcap", "init", "--origin", "https://api.example.test",
               "--only-path", "/api/catalog", "--capture-bytes", "1048576"]
        subprocess.run(cmd, cwd=self.root, check=True, capture_output=True)
        profile = json.loads((self.root / "local.profile.json").read_text())
        self.assertEqual(profile["capture_bytes"], 1048576)

    def test_selective_http(self):
        server = self.enterContext(backend(self.root))
        origin = f"http://127.0.0.1:{server.server_port}"
        self.profile.update(origins=[origin], targets={}, unmatched="passthrough")
        self.rules = {"rules": [dict(name="only", match=dict(origin=origin, path="/catalog", method="POST"),
                                     mock={"json": {"mocked": True}})]}
        ready = self.start()
        with closing(http.client.HTTPConnection("127.0.0.1", ready["port"], timeout=5)) as c:
            status, body, _ = call(c, path=origin + "/catalog?page=1")
            self.assertEqual(json.loads(body), {"mocked": True})
            for path in ["/catalog/other", "/catalogue", "/other"]:
                status, body, _ = call(c, path=origin + path, headers={"X-Demo": "untouched"})
                self.assertEqual(status, 200)
                self.assertTrue(json.loads(gzip.decompress(body))["data"]["has_more"])
            status, _, _ = call(c, path=origin + "/catalog", headers={})
            self.assertEqual(status, 403)
        self.assertEqual(len(server.requests), 3)
        for _, headers, payload in server.requests:
            self.assertEqual(headers.get("X-Demo"), "untouched")
            self.assertEqual(payload, {"q": "ocean"})
        with closing(Store(self.state)) as db:
            self.assertEqual(db.latest(), 1)
            self.assertEqual(one(db, {})["rule"], "only")

    def test_selective_same_origin_https(self):
        server = self.enterContext(backend(self.root, "localhost"))
        origin = f"https://localhost:{server.server_port}"
        self.profile.update(origins=[origin], targets={}, unmatched="passthrough")
        self.rules = {"rules": [dict(name="only", match=dict(
            origin=origin, path="/catalog", method="POST", query={"channel": "demo"}
        ))]}
        ready = self.start("--upstream-ca", str(self.root / "upstream" / "unit-ca-cert.pem"))
        paths = ["/catalog?channel=other", "/static", "/catalog?channel=demo"]
        for path in paths:
            with closing(client(ready, "localhost", server.server_port)) as c:
                status, body, headers = call(c, path=path, headers=TAG if path == paths[-1] else {})
                self.assertEqual(status, 200)
                self.assertEqual(headers["Set-Cookie"], "hidden-cookie")
                self.assertTrue(json.loads(gzip.decompress(body))["data"]["has_more"])
        with closing(client(ready, "localhost", server.server_port)) as c:
            c.request("GET", paths[-1])
            with c.getresponse() as response:
                self.assertEqual(response.status, 501)  # The test backend only implements POST.
        self.assertEqual([item[0] for item in server.requests], paths)
        with closing(Store(self.state)) as db:
            self.assertEqual(db.latest(), 1)
            row = one(db, {})
            self.assertEqual(row["action"], "forward")
            self.assertEqual(row["rule"], "only")

    def test_selective_tls(self):
        # The client trusts only the backend CA for this origin, not the proxy CA.
        server = self.enterContext(backend(self.root, "localhost"))
        self.profile["unmatched"] = "passthrough"
        ready = self.start()
        ca = self.root / "upstream" / "unit-ca-cert.pem"
        ctx = ssl.create_default_context(cafile=str(ca))
        with closing(http.client.HTTPSConnection("127.0.0.1", ready["port"], timeout=5, context=ctx)) as c:
            c.set_tunnel("localhost", server.server_port)
            self.assertEqual(call(c, path="/static", headers={})[0], 200)
        self.assertEqual(server.sni, ["localhost"])
        with closing(Store(self.state)) as db:
            self.assertEqual(db.latest(), 0)
        with closing(client(ready)) as c:
            self.assertEqual(json.loads(call(c)[1])["errno"], 0)
        with closing(Store(self.state)) as db:
            self.assertEqual(db.latest(), 1)

    def test_scope(self):
        ready = self.start()
        with closing(http.client.HTTPConnection("127.0.0.1", ready["port"], timeout=4)) as conn:
            conn.request("GET", "http://unrelated.test/ping", headers=TAG)
            r = conn.getresponse()
            self.assertEqual(r.status, 403)
            r.read()
            conn.request("GET", "http://search.demo.test/ping", headers=TAG)
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            r.read()
        with closing(client(ready, "unrelated.test")) as conn, self.assertRaises(OSError):
            conn.connect()
        with closing(client(ready)) as conn:
            self.assertEqual(call(conn, headers={})[0], 403)
            self.assertEqual(call(conn, headers={**TAG, "Host": "other.test"})[0], 403)
        with closing(Store(self.state)) as db:
            self.assertEqual(db.latest(), 1)
            self.assertEqual(one(db, {})["path"], "/ping")

    def test_http2_and_device_rule(self):
        self.rules["rules"][1]["match"]["device"] = "harmony"
        ready = self.start("--device", "127.0.0.1=harmony")
        context = ssl.create_default_context(cafile=ready["ca"]["pem"])
        context.set_alpn_protocols(["h2", "http/1.1"])
        with closing(
            http.client.HTTPSConnection("127.0.0.1", ready["port"], timeout=6, context=context)
        ) as c:
            c.set_tunnel("search.demo.test", 443)
            c.connect()
            self.assertEqual(c.sock.selected_alpn_protocol(), "h2")
            h2 = H2Connection()
            h2.initiate_connection()
            status, body = h2_post(c.sock, h2)
            self.assertEqual(status, 200)
            self.assertEqual(body["errno"], 0)
            self.rules["rules"][1]["match"]["device"] = "ios"
            self.rules_path.write_text(json.dumps(self.rules))
            self.assertEqual(h2_post(c.sock, h2)[0], 403)
        with closing(Store(self.state)) as db:
            self.assertEqual(one(db, {"rule": "search-mock"})["device"], "harmony")

    def test_init(self):
        command = [
            sys.executable,
            "-m",
            "appcap",
            "init",
            "--origin",
            "https://one.test",
            "--origin",
            "https://two.test",
            "--app-tag",
            "debug",
        ]
        subprocess.run(command, cwd=self.root, check=True, capture_output=True)
        profile = json.loads((self.root / "local.profile.json").read_text())
        self.assertEqual(profile["unmatched"], "forward")
        self.assertEqual(profile["app_tag"], "debug")
        self.assertEqual(len(profile["origins"]), 2)
        self.assertNotEqual(
            subprocess.run(command, cwd=self.root, capture_output=True, check=False).returncode, 0
        )

    def test_reload_retention_and_fail_closed(self):
        self.profile["max_flows"] = 2
        with closing(client(self.start())) as conn:
            self.assertEqual(call(conn)[0], 200)
            self.rules_path.write_text("{")
            self.assertEqual(call(conn)[0], 503)
            self.rules["rules"][1]["mock"]["status"] = 429
            self.rules_path.write_text(json.dumps(self.rules))
            self.assertEqual(call(conn)[0], 429)
            self.assertEqual(call(conn, path="/api/catalog?channel=demo0")[0], 403)
        with closing(Store(self.state)) as db:
            self.assertEqual([r["status"] for r in db.select({})], [403, 429])

    def route(self, name=None):
        server = self.enterContext(backend(self.root, name))
        self.profile["targets"]["local-search"].update(
            port=server.server_port, scheme="https" if name else "http"
        )
        self.rules["rules"][1]["enabled"] = False
        self.rules["rules"][2]["enabled"] = True
        extra = ["--upstream-ca", str(self.root / "upstream" / "unit-ca-cert.pem")] if name else []
        return server, self.start(*extra)

    def test_route_and_patch(self):
        server, ready = self.route()
        with closing(client(ready)) as c:
            status, body, headers = call(
                c, headers={**TAG, "Authorization": "hidden-auth", "Cookie": "hidden-cookie"}
            )
            self.assertEqual(status, 200)
            self.assertNotIn("set-cookie", headers)
            self.assertNotIn("content-encoding", headers)
            self.assertEqual(headers["X-Debug-Patch"], "yes")
            self.assertEqual(json.loads(body)["data"], {"was": "here", "has_more": False, "debug": True})
            self.assertEqual(call(c, path="/other")[0], 403)
            self.assertEqual(call(c, body=b"bad json")[0], 422)
        self.assertEqual(len(server.requests), 1)
        path, sent_headers, data = server.requests[0]
        self.assertIn("version=1.2.0", path)
        self.assertIn("tag=a&tag=b", path)
        self.assertEqual(sent_headers["Host"], "search.demo.test")
        self.assertEqual(sent_headers["X-Debug-Scene"], "catalog-demo")
        for key in ("Authorization", "Cookie", "X-Appcap-App"):
            self.assertNotIn(key, sent_headers)
        self.assertEqual(data, {"page_size": 20, "q": "ocean"})
        with closing(Store(self.state)) as db:
            row = one(db, {"action": "route"})
            self.assertTrue(row["before_response"]["body"]["data"]["has_more"])
            self.assertFalse(row["response"]["body"]["data"]["has_more"])
            self.assertNotIn("hidden", json.dumps(row))
            self.assertEqual(row["peer"], ["127.0.0.1", server.server_port])

    def test_tls_route_sni(self):
        server, ready = self.route("search.demo.test")
        with closing(client(ready)) as c:
            self.assertEqual(call(c)[0], 200)
        self.assertEqual(server.sni, ["search.demo.test"])

    def test_tls_rejects_wrong_cert(self):
        server, ready = self.route("other.demo.test")
        with closing(client(ready)) as c:
            self.assertEqual(call(c)[0], 502)
        self.assertEqual(server.requests, [])
        with closing(Store(self.state)) as db:
            self.assertEqual(one(db, {})["error"], "transport_error")

    def test_unmatched_forward(self):
        server = self.enterContext(backend(self.root))
        origin = f"http://127.0.0.1:{server.server_port}"
        self.profile.update(origins=[origin], targets={}, unmatched="forward")
        self.rules = {"rules": []}
        ready = self.start()
        with closing(http.client.HTTPConnection("127.0.0.1", ready["port"], timeout=4)) as c:
            self.assertEqual(call(c, path=origin + "/catalog")[0], 200)
        with closing(Store(self.state)) as db:
            row = one(db, {})
            self.assertEqual(row["action"], "forward")
            self.assertTrue(row["response"]["body"]["data"]["has_more"])
        self.assertNotIn("X-Appcap-App", server.requests[0][1])

    @unittest.skipUnless(find_spec("mcp"), "optional MCP extra")
    def test_mcp_read(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        with closing(client(self.start())) as c:
            self.assertEqual(call(c)[0], 200)

        async def read():
            params = StdioServerParameters(
                command=sys.executable, args=["-m", "appcap", "--state", str(self.state), "mcp"]
            )
            async with stdio_client(params) as pipes, ClientSession(*pipes) as session:
                await session.initialize()
                for tool in ["list_flows", "list_endpoints"]:
                    result = await session.call_tool(tool, {"device": "local"})
                    self.assertFalse(result.isError)
                    self.assertIn("/api/catalog", result.content[0].text)
                result = await session.call_tool(
                    "get_flow", {"flow_id": 1, "json_pointer": "/response/body/errno"}
                )
                self.assertEqual(json.loads(result.content[0].text), {"id": 1, "value": 0})

        asyncio.run(read())
