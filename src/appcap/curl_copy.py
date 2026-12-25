"""Single-request cURL copy on macOS. The viewer only receives a status code."""

import asyncio
import base64
import re
import shlex
import socket
from collections import OrderedDict
from contextlib import asynccontextmanager

from mitmproxy import http

# Recomputed by curl or only meaningful on the original proxy connection.
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
    "te", "trailer", "transfer-encoding", "upgrade", "content-length",
}
MAX_BYTES = 16 * 1024 * 1024
TTL = 600


def command(req: http.Request) -> str:
    """Represent the captured HTTP request as a quoted bash/zsh command. Never run it."""
    if req.scheme not in ("http", "https") or req.raw_content is None:
        raise ValueError("Unavailable request")
    args = ["curl -q --globoff --path-as-is", "--request " + shlex.quote(req.method),
            "--url " + shlex.quote(req.url)]
    if "text/event-stream" in req.headers.get("accept", ""):
        args.append("--no-buffer")
    if req.headers.get("accept-encoding", "").lower() not in ("", "identity"):
        args.append("--compressed")
    for name, value in req.headers.items(multi=True):
        if name.lower() in HOP or name.startswith(":"):
            continue
        header = name + (": " + value if value else ";")
        args.append("--header " + shlex.quote(header))
    if any(re.search(r"[\x00-\x1f\x7f]", part) for part in args):
        raise ValueError("Unsupported control character")
    prefix = ""
    if req.raw_content:
        if "content-type" not in req.headers:
            args.append("--header 'Content-Type:'")
        try:
            text = req.raw_content.decode("utf-8")
        except UnicodeDecodeError:
            text = ""
        if text and not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
            args.append("--data-raw " + shlex.quote(text))
        else:
            payload = base64.b64encode(req.raw_content).decode("ascii")
            prefix = "printf %s " + shlex.quote(payload) + " | base64 -D | "
            args.append("--data-binary @-")
    return prefix + " \\\n  ".join(args)


class CurlCopies:
    """Keep short-lived request copies outside the serialized flow and SQLite."""

    def __init__(self, limit):
        self.limit = min(limit, 100)
        self.rows = OrderedDict()
        self.size = 0

    def discard(self, row):
        if row in self.rows:
            size, timer, *_ = self.rows.pop(row)
            timer.cancel()
            self.size -= size

    @staticmethod
    def entry_size(before, current):
        size = sum(len(r.raw_content or b"") + len(bytes(r.headers)) + len(r.url)
                   for r in (before, current) if r is not None)
        return size if size <= MAX_BYTES else None

    def remember(self, row, before, current, *, size=None):
        if size is None:
            size = self.entry_size(before, current)
        if size is None:
            return
        while self.rows and (len(self.rows) >= self.limit or self.size + size > MAX_BYTES):
            self.discard(next(iter(self.rows)))
        timer = asyncio.get_running_loop().call_later(TTL, self.discard, row)
        self.rows[row] = size, timer, before, current.copy()
        self.size += size

    async def copy(self, reader, writer):
        status = b"410"
        try:
            line = await asyncio.wait_for(reader.readline(), 2)
            match = re.fullmatch(rb"([0-9]{1,18}) (original|current)\n", line)
            entry = self.rows.get(int(match[1])) if match else None
            if entry:
                _, _, before, current = entry
                req = before if match[2] == b"original" and before is not None else current
                text = command(req).encode()
                proc = await asyncio.create_subprocess_exec(
                    "/usr/bin/pbcopy", stdin=asyncio.subprocess.PIPE,
                    env={"LC_CTYPE": "en_US.UTF-8"},
                )
                await proc.communicate(text)
                status = b"204" if proc.returncode == 0 else b"503"
        except (ValueError, OSError):
            status = b"503"
        finally:
            writer.write(status)
            writer.close()

    @asynccontextmanager
    async def listen(self, state, session):
        path = state / (session + ".sock")
        server = await asyncio.start_unix_server(self.copy, path=path, limit=64)
        try:
            async with server:
                yield
        finally:
            path.unlink(missing_ok=True)
            for row in list(self.rows):
                self.discard(row)


def copy_status(state, session, row, variant):
    # Only the selected record number and the variant cross the private socket.
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        try:
            client.connect(str(state / (session + ".sock")))
            client.sendall(f"{row} {variant}\n".encode())
            reply = client.makefile("rb").read(3)
        except (FileNotFoundError, ConnectionRefusedError):
            # The socket belongs to one proxy session. Its cache cannot survive a restart.
            return 409
        except OSError:
            return 503
    return {b"204": 204, b"410": 410}.get(reply, 503)
