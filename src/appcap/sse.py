"""SSE byte relay with bounded, redacted event and business-frame capture."""

import json
from copy import deepcopy
import re
import time
import zlib

from .config import Footer
from .messages import parse_json
from .transforms import differences, run_script
from .queries import pointer

# A CR at the end of a network read may still be followed by LF.
LINE = re.compile(rb"\r\n|\n|\r(?!\n|\Z)")


def replace_fields(value, edits):
    changed = []
    for path, replacement in edits.items():
        parent, _, key = path.rpartition("/")
        try:
            pointer(value, path)
            obj = pointer(value, parent)
        except ValueError:
            continue
        key = key.replace("~1", "/").replace("~0", "~")
        obj[int(key) if isinstance(obj, list) else key] = deepcopy(replacement)
        changed.append(path)
    return changed


class EventStream:
    """Observe without delaying any bytes. Only an explicit edit waits for a frame."""

    def __init__(self, options, started, redactor, limit, encoding="identity", *, footer=None):
        self.footer = footer or Footer()
        self.options = options
        self.started = started
        self.redactor = redactor
        self.remaining = limit
        self.info = {"events": [], "frames": [], "first_event_ms": None, "first_frame_ms": None}
        self.size = 0
        self.line = bytearray()
        self.event = bytearray()
        self.parts = []
        self.pending = []
        self.slots = {}
        self.event_start = None
        self.decoder = None
        self.modify = bool(options.replace or options.script)
        if encoding not in ("", "identity"):
            if self.modify:
                self.info["edit_skipped"] = "encoded"
                self.modify = False
            if encoding in ("gzip", "deflate"):
                self.decoder = zlib.decompressobj(47)
            else:
                self.info["capture_stopped"] = "unsupported_encoding"

    def __call__(self, chunk):
        self.size += len(chunk)
        if "capture_stopped" in self.info:
            return chunk
        if not chunk:
            if self.parts or ((self.line or self.event) and not self._capture_footer()):
                self.info["incomplete"] = True
            if self.modify:
                return b"".join(self.pending) + self.event + self.line
            return b""
        try:
            data = self.decoder.decompress(chunk, self.remaining + 1) if self.decoder else chunk
        except zlib.error:
            self.info["capture_stopped"] = "compression"
            return chunk
        self.remaining -= len(data)
        if self.remaining < 0:
            self.info["capture_stopped"] = "capture_bytes"
            if self.modify:
                return b"".join(self.pending) + self.event + self.line + chunk
            return chunk
        ms = max(0, round((time.time() - self.started) * 1000))
        self.line.extend(data)
        pos = 0
        output = []
        for match in LINE.finditer(self.line):
            self.event.extend(self.line[pos : match.end()])
            blank = pos == match.start()
            pos = match.end()
            if blank:
                self._event(bytes(self.event), ms, output)
                self.event.clear()
        del self.line[:pos]
        return output if self.modify else chunk

    def _capture_footer(self):
        # Some streams append a JSON status object after the final frame.
        frames = self.info["frames"]
        if not self.options.end_marker or not frames:
            return False
        last = frames[-1].get("data")
        if not isinstance(last, dict) or last.get(self.footer.complete) is not True:
            return False
        try:
            footer = parse_json((self.event + self.line).decode("utf-8"))
            required = {self.footer.code, self.footer.message, self.footer.trace}
            if not isinstance(footer, dict) or not required.issubset(footer):
                return False
            if self.footer.trace in last and last[self.footer.trace] != footer[self.footer.trace]:
                return False
            json.dumps(footer, ensure_ascii=False).encode()
            self.info["footer"] = self.redactor.clean(footer)
            return True
        except (ValueError, RecursionError):
            return False

    def _event(self, raw, ms, output):
        kind = b"message"
        values = []
        slots = []
        for i, line in enumerate(raw.removeprefix(b"\xef\xbb\xbf").splitlines()):
            field, _, value = line.partition(b":")
            if field == b"event":
                kind = value.removeprefix(b" ") or b"message"
            if field == b"data":
                slots.append(i)
                values.append(value.removeprefix(b" "))
        if not values or kind != b"message":
            if self.modify:
                (self.pending if self.parts else output).append(raw)
            return
        body = b"\n".join(values)
        marker = self.options.end_marker
        end = bool(marker and body == marker.encode())
        events = self.info["events"]
        if not events:
            self.info["first_event_ms"] = ms
        events.append({"at_ms": ms, "bytes": len(body), "end": end})
        if not end:
            if not self.parts:
                self.event_start = len(events) - 1
            self.parts.append(body)
            if self.modify:
                self.slots[len(self.pending)] = slots
                self.pending.append(raw)
            if marker:
                return
        if self.parts:
            self._frame(ms, output)
            self.parts.clear()
            self.pending.clear()
            self.slots.clear()
        if self.modify and end:
            output.append(raw)

    def _frame(self, ms, output):
        if not self.info["frames"]:
            self.info["first_frame_ms"] = ms
        record = {"at_ms": ms, "event_start": self.event_start, "parts": len(self.parts)}
        self.info["frames"].append(record)
        try:
            obj = parse_json(b"".join(self.parts).decode("utf-8"))
            # Reject lone surrogates before serializing a replacement or storing text.
            json.dumps(obj, ensure_ascii=False).encode()
            if self.modify:
                before = self.redactor.clean(obj)
                changed = replace_fields(obj, self.options.replace)
                changed.extend(run_script(obj, self.options.script))
                if changed:
                    encoded = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
                    record["changed"] = changed
                    record["changes"] = differences(before, self.redactor.clean(obj))
                    self._emit_replacement(encoded, output)
                else:
                    output.extend(self.pending)
            record["data"] = self.redactor.clean(obj)
        except (ValueError, RecursionError):
            record["error"] = "invalid_json"
            if self.modify:
                output.extend(self.pending)

    def _emit_replacement(self, text, output):
        # Split only at Unicode boundaries. Keep comments, id/event fields and delimiters.
        index = 0
        for event_id, raw in enumerate(self.pending):
            slots = self.slots.get(event_id)
            if not slots:
                output.append(raw)
                continue
            lines = raw.splitlines(keepends=True)
            remaining = len(self.parts) - index
            n = (len(text) + remaining - 1) // remaining
            value, text = text[:n], text[n:]
            i = slots[0]
            line = lines[i]
            bom = b"\xef\xbb\xbf" if line.startswith(b"\xef\xbb\xbf") else b""
            lines[i] = bom + b"data: " + value.encode() + line[len(line.rstrip(b"\r\n")) :]
            for i in reversed(slots[1:]):
                del lines[i]
            index += 1
            output.append(b"".join(lines))
