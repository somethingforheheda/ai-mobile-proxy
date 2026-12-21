"""Exercise real CONNECT, certificate validation, mock and storage on loopback."""

import http.client
import json
import selectors
import ssl
import subprocess
import sys
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from .queries import one
from .store import Store


@contextmanager
def local_proxy(state, profile, rules, *extra):
    command = [
        sys.executable,
        "-m",
        "appcap",
        "--state",
        str(state),
        "start",
        "--profile",
        str(profile),
        "--rules",
        str(rules),
        "--port",
        "0",
        "--authorized",
        *extra,
    ]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as child:
        try:
            with selectors.DefaultSelector() as reader:
                reader.register(child.stdout, selectors.EVENT_READ)
                if not reader.select(timeout=15):
                    raise RuntimeError("代理启动超时")
                line = child.stdout.readline()
                if not line:
                    raise RuntimeError("代理未能启动")
                yield json.loads(line)
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    child.kill()


def client(ready, host="search.demo.test", port=443):
    context = ssl.create_default_context(cafile=ready["ca"]["pem"])
    conn = http.client.HTTPSConnection("127.0.0.1", ready["port"], timeout=8, context=context)
    conn.set_tunnel(host, port)
    return conn


def demo(out):
    from .report import export

    examples = Path("examples")
    if not (examples / "rules.json").is_file():
        raise ValueError("请在项目根目录运行 demo")
    with TemporaryDirectory(dir=".") as tmp:
        state = Path(tmp)
        # Never inherit an edited example's upstream routing or real environment.
        sample = json.loads((examples / "rules.json").read_text("utf-8"))
        mock = next((r for r in sample["rules"] if r["name"] == "search-mock" and r.get("mock")), None)
        if mock is None:
            raise ValueError("示例缺少 search-mock")
        profile, rules = state / "profile.json", state / "rules.json"
        profile.write_text(
            json.dumps({"origins": ["https://search.demo.test"], "app_tag": "search-debug"})
        )
        rules.write_text(json.dumps({"rules": [mock]}))
        with local_proxy(state, profile, rules) as ready:
            with closing(client(ready)) as conn:
                conn.request(
                    "POST",
                    "/api/catalog?from=app&channel=demo",
                    json.dumps({"q": "海边", "page": 1}).encode(),
                    {"X-Appcap-App": "search-debug", "Content-Type": "application/json"},
                )
                result = conn.getresponse()
                data = json.loads(result.read())
                if result.status != 200 or data.get("errno") != 0:
                    raise RuntimeError("自测未命中 search-mock，请检查 examples 配置")
            with closing(Store(state)) as db:
                row = one(db, {"rule": "search-mock"})
                if row["response"]["body"] != data:
                    raise RuntimeError("自测：客户端数据与记录不一致")
        return {
            "ok": True,
            "tls": "verified",
            "rule": row["rule"],
            "status": row["status"],
            **export(row, out),
        }
