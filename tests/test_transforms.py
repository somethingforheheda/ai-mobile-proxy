import json
import time
import unittest

from appcap.config import Rule, SSE, Step
from appcap.privacy import Redactor
from appcap.sse import EventStream
from appcap.transforms import run_script


class TransformTest(unittest.TestCase):
    def test_frame_and_no_match(self):
        options = SSE(script=[dict(each="/rows/*/items/*", when={"kind": "person"},
                                   key="title", value="示例")])
        stream = EventStream(options, time.time(), Redactor(), 4096)
        payload = {"rows": [{"items": [{"kind": "person"}, {"kind": "other"}]}]}
        wire = b"data: " + json.dumps(payload).encode() + b"\n\n"
        unchanged = b'data: {"rows":[]}\n\n'
        output = b"".join(stream(wire[:9]) + stream(wire[9:]) + stream(unchanged)) + stream(b"")
        self.assertEqual(output.count("示例".encode()), 1)
        self.assertTrue(output.endswith(unchanged))
        first, second = stream.info["frames"]
        self.assertEqual(first["changes"], [{"path": "/rows/0/items/0/title", "after": "示例"}])
        self.assertNotIn("changes", second)

    def test_scope(self):
        match = {"origin":"https://example.test","path":"/demo"}
        for name in ("../a.json", "/tmp/a.json", "script.py"):
            with self.assertRaises(ValueError):
                Rule(name="a", match=match, map_local=name)
        with self.assertRaises(ValueError):
            Rule(name="a", match=match, map_local="a.json", route="test")
        with self.assertRaises(ValueError):
            Step(key="cookie", value="invalid")
        self.assertEqual(run_script({"x":1}, [Step(when={"x":True},key="a",value=2)]), [])
