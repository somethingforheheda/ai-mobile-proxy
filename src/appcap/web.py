"""Local inspector for sanitized records. No access to raw network traffic or profile files."""

import json
import re
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .curl_copy import copy_status
from .store import Store

ASSETS = {
    "/": ("live.html", "text/html"),
    "/live.css": ("live.css", "text/css"),
    "/live.js": ("live.js", "text/javascript"),
}
BATCH_BYTES = 2 * 1024 * 1024


def changes(state, after, tail=None):
    """Read changes within the most recent rows. A zero tail returns only the cursor."""
    with closing(Store(state)) as db:
        db.db.execute("PRAGMA query_only=ON")
        db.db.execute("BEGIN")
        first = db.db.execute("SELECT min(id) FROM flows").fetchone()[0]
        last = db.latest()
        if tail is not None and after < last:
            cutoff = db.db.execute(
                "SELECT id FROM flows ORDER BY id DESC LIMIT 1 OFFSET ?", (tail,)
            ).fetchone()
            if cutoff:
                after = max(after, cutoff[0])
        records = []
        size = 0
        for row in db.db.execute("SELECT * FROM flows WHERE id > ? ORDER BY id LIMIT 200", (after,)):
            records.append(dict(row))
            size += len(row["data"])
            if size >= BATCH_BYTES:
                break
        return {"oldest": first or 0, "latest": last or 0, "flows": records}


class LocalViewer(ThreadingHTTPServer):
    def __init__(self, state: Path, port: int):
        if not 0 <= port <= 65535:
            raise ValueError("端口必须在 0 至 65535 之间")
        self.state = state
        self.assets = {
            path: (Path(__file__).with_name(name).read_bytes(), mime)
            for path, (name, mime) in ASSETS.items()
        }
        super().__init__(("127.0.0.1", port), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    server: LocalViewer

    def log_message(self, *_):
        pass  # Never persist browser URLs or captured data in access logs.

    def reply(self, body=b"", mime="text/plain", status=200):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        match = re.fullmatch(r"/api/copy-curl/([0-9a-f]{12})/([0-9]{1,18})/(original|current)", self.path)
        if not match:
            return self.reply(status=501)
        host = self.server.authority
        if (self.headers.get("Host") != host or self.headers.get("Origin") != "http://" + host
                or self.headers.get("Sec-Fetch-Site") != "same-origin"
                or self.headers.get("X-AppCap-View") != "1"):
            return self.reply(status=403)
        self.reply(status=copy_status(self.server.state, *match.groups()))

    def do_GET(self):
        try:
            self.read_only()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def read_only(self):
        host = self.server.authority
        if self.headers.get("Host") != host or self.headers.get("Origin") not in (
            None,
            "http://" + host,
        ):
            return self.reply(status=403)
        if self.path in self.server.assets:
            return self.reply(*self.server.assets[self.path])
        if self.path == "/health":
            return self.reply(b"appcap-live-v1")
        if self.headers.get("X-AppCap-View") != "1" or self.headers.get("Sec-Fetch-Site") not in (
            None,
            "same-origin",
        ):
            return self.reply(status=403)
        match = re.fullmatch(r"/api/flows\?after=([0-9]{1,18})(?:&tail=([0-9]{1,3}))?", self.path)
        if not match:
            return self.reply(status=404)
        try:
            result = changes(self.server.state, int(match[1]), int(match[2]) if match[2] else None)
        except (sqlite3.Error, ValueError):
            return self.reply(b'{"error":"store_unavailable"}', "application/json", 503)
        body = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        self.reply(body.encode("utf-8", "backslashreplace"), "application/json")


def serve(state, port):
    with LocalViewer(state, port) as server:
        print(json.dumps({"event": "web_ready", "url": f"http://{server.authority}/"}), flush=True)
        server.serve_forever()
