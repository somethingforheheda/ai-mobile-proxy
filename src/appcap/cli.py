"""AI-friendly CLI: JSON objects on stdout, diagnostics on stderr."""

import argparse
import asyncio
import json
import os
import re
import sqlite3
import sys
import time
from contextlib import closing
from ipaddress import IPv4Address
from pathlib import Path

from .config import SSE, Match, Profile, Rule, RuleFile, Rules, load
from .queries import mcp_server, one, pointer
from .store import FIELDS, Store


def emit(value, stream=sys.stdout):
    line = json.dumps(value, ensure_ascii=False, allow_nan=False)
    print(line.encode("utf-8", "backslashreplace").decode(), file=stream, flush=True)


def parser():
    cli = argparse.ArgumentParser(
        prog="appcap", description="授权调试包 HTTP(S) 代理 · JSON / JSONL 输出"
    )
    cli.add_argument("--state", type=Path, default=Path(".amp"), help="证书和脱敏记录目录")
    commands = cli.add_subparsers(dest="cmd", required=True)
    init = commands.add_parser("init", help="为已授权 App 生成直通抓包配置，不覆盖已有文件")
    init.add_argument("--origin", action="append", required=True, help="精确测试源，可重复")
    init.add_argument("--only-path", action="append", metavar="/PATH",
                      help="仅抓取指定路径，可重复；其他请求透传")
    init.add_argument("--sse-end-marker", help="单个源和路径的 SSE 业务帧结束标记，仅填 data 的值")
    init.add_argument("--capture-bytes", type=int,
                      help="单次正文记录上限，默认普通正文 1 MiB、SSE 4 MiB，最大 16 MiB")
    init.add_argument("--app-tag", help="调试包的 X-Appcap-App 值；独立代理可省略")
    commands.add_parser("ca", help="生成或查看本项目的 CA 公钥证书和指纹")
    web = commands.add_parser("web", help="本机只读实时抓包页面，独立于代理进程")
    web.add_argument("--port", type=int, default=8765, help="本机端口，0 表示自动选择")
    commands.add_parser("mcp", help="启动只读 stdio MCP 服务")
    commands.add_parser("schema", help="输出配置的 JSON Schema").add_argument(
        "kind", choices=["profile", "rules"]
    )
    demo = commands.add_parser("demo", help="运行独立的本地 HTTPS 自测，生成 HTML")
    demo.add_argument("--out", type=Path)
    ctl = commands.add_parser("rules", help="AI 规则管理，校验后原子更新并保留备份")
    ctl.add_argument("operation", choices=["list", "apply", "enable", "disable", "restore"])
    ctl.add_argument("--profile", type=Path, required=True)
    ctl.add_argument("--rules", type=Path, required=True)
    ctl.add_argument("--candidate", type=Path, help="apply 使用的完整候选规则文件")
    ctl.add_argument("--name", help="要启停的规则名")
    ctl.add_argument("--dry-run", action="store_true", help="仅校验并列出结果")
    for cmd in ("start", "validate"):
        p = commands.add_parser(cmd, help="前台启动代理" if cmd == "start" else "校验配置和规则")
        p.add_argument("--profile", type=Path, default=Path("examples/profile.json"))
        p.add_argument("--rules", type=Path, default=Path("examples/rules.json"))
        if cmd == "start":
            p.add_argument("--listen", default="127.0.0.1", help="本机回环或具体局域网 IPv4")
            p.add_argument("--port", type=int, default=8080, help="0 表示自动选择")
            p.add_argument(
                "--device",
                action="append",
                default=[],
                metavar="IP=LABEL",
                help="允许的设备，可重复，例如 192.168.1.52=harmony",
            )
            p.add_argument("--upstream-ca", type=Path, help="上游测试服务的可信 CA bundle (PEM)")
            p.add_argument("--local-curl", action="store_true", help="允许在本机网页复制完整 cURL（macOS，短时内存缓存）")
            p.add_argument("--authorized", action="store_true", help="确认具备设备、App 和环境的联调授权")
    for cmd, help_text in [
        ("list", "以 JSONL 查最近记录"),
        ("endpoints", "按接口聚合统计"),
        ("watch", "等待并输出新的记录"),
        ("show", "单条详情或 JSON Pointer"),
        ("html", "生成单条记录的离线 JSON 树"),
    ]:
        p = commands.add_parser(cmd, help=help_text)
        for key in FIELDS:
            p.add_argument("--" + key, type=int if key == "status" else str)
        if cmd in ("show", "html"):
            p.add_argument("id", nargs="?", type=int, help="不传 ID 时取最新一条")
            if cmd == "html":
                p.add_argument("--out", type=Path)
            else:
                p.add_argument("--pointer", default="", help="例如 /response/body/data/items/0")
        else:
            p.add_argument("--limit", type=int, default=200 if cmd == "endpoints" else 20)
            p.add_argument("--after", type=int, help="只取大于此 ID 的记录")
            if cmd != "endpoints":
                p.add_argument("--full", action="store_true")
            if cmd == "watch":
                p.add_argument("--seconds", type=int, default=30)
    return cli


def local_ip(value):
    ip = IPv4Address(value)
    if (
        not ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or ip.packed[0] == 0
    ):
        raise ValueError("请使用具体的本机回环或局域网 IPv4，不可对公网或所有网卡监听")
    return str(ip)


def devices_for(args):
    listen = local_ip(args.listen)
    if args.local_curl and sys.platform != "darwin":
        raise ValueError("--local-curl 仅支持 macOS")
    if not args.authorized:
        raise ValueError("只可用于已授权的调试设备、App 和测试环境；确认后添加 --authorized")
    if not 0 <= args.port <= 65535:
        raise ValueError("监听端口应为 0 至 65535")
    if args.upstream_ca and not args.upstream_ca.is_file():
        raise ValueError("未找到上游 CA bundle")
    if not args.device:
        if not IPv4Address(listen).is_loopback:
            raise ValueError("局域网监听必须显式指定 --device IP=LABEL")
        return {"127.0.0.1": "local"}
    devices = {}
    for spec in args.device:
        ip, _, name = spec.partition("=")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", name):
            raise ValueError("--device 格式为 IP=LABEL")
        if ip in devices or name in devices.values():
            raise ValueError("请为每台设备指定不同的 IP 和名称")
        devices[local_ip(ip)] = name
    return devices


def watch(store, args, filters):
    cursor = store.latest() if args.after is None else args.after
    remaining = args.limit
    deadline = time.monotonic() + args.seconds
    while remaining:
        for item in store.select(filters, limit=remaining, after=cursor, full=args.full, ascending=True):
            cursor = item["id"]
            remaining -= 1
            emit(item)
        if not remaining or time.monotonic() >= deadline:
            return
        time.sleep(0.2)


def read_records(args):
    filters = {k: getattr(args, k) for k in FIELDS}
    with closing(Store(args.state)) as db:
        if args.cmd in ("show", "html"):
            row = one(db, filters, args.id)
            if args.cmd == "show":
                emit(pointer(row, args.pointer))
            else:
                from .report import export

                emit(export(row, args.out))
        elif not 1 <= args.limit <= 100_000:
            raise ValueError("limit 应在 1 至 100000 之间")
        elif args.cmd == "watch":
            watch(db, args, filters)
        else:
            for row in db.select(
                filters,
                limit=args.limit,
                after=args.after or 0,
                full=getattr(args, "full", False),
                group=args.cmd == "endpoints",
            ):
                emit(row)


def run(args):
    args.state = args.state.absolute()
    if args.cmd == "init":
        mode = "passthrough" if args.only_path else "forward"
        budget = {} if args.capture_bytes is None else {"capture_bytes": args.capture_bytes}
        profile = Profile(origins=args.origin, unmatched=mode, app_tag=args.app_tag, **budget)
        sse = None
        if args.sse_end_marker is not None:
            if len(args.origin) != 1 or len(args.only_path or []) != 1:
                raise ValueError("--sse-end-marker 需指定一个 --origin 和一个 --only-path")
            sse = SSE(end_marker=args.sse_end_marker)
        rules = Rules(rules=[])
        for origin in profile.origins:
            for path in dict.fromkeys(args.only_path or []):
                match = Match(origin=origin, path=path)
                rules.rules.append(Rule(name=f"capture-{len(rules.rules) + 1}", match=match, sse=sse))
        files = {Path("local.profile.json"): profile, Path("local.rules.json"): rules}
        if any(p.exists() or p.is_symlink() for p in files):
            raise ValueError("local.profile.json 或 local.rules.json 已存在，未覆盖")
        for path, config in files.items():
            with path.open("x", encoding="utf-8") as file:
                # Preserve even an explicit 1 MiB cap, which also limits SSE.
                file.write(config.model_dump_json(exclude_none=True, exclude_unset=True, indent=2) + "\n")
        emit({"ok": True, "profile": "local.profile.json", "rules": "local.rules.json"})
    elif args.cmd == "schema":
        emit((Profile if args.kind == "profile" else Rules).model_json_schema())
    elif args.cmd == "rules":
        from .rule_control import manage

        emit(manage(args))
    elif args.cmd == "validate":
        rules = RuleFile(args.rules, load(args.profile, Profile))
        emit({"ok": True, "enabled": [r.name for r in rules.current().rules if r.enabled]})
    elif args.cmd in ("start", "ca"):
        from .proxy import ca_info, serve

        if args.cmd == "start":
            devices = devices_for(args)
            rules = RuleFile(args.rules, load(args.profile, Profile))
        args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        if args.state.is_symlink() or args.state.stat().st_mode & 0o077:
            raise ValueError("--state 必须是仅当前用户可访问的独立目录（权限 700）")
        if args.cmd == "ca":
            emit(ca_info(args.state))
        else:
            asyncio.run(serve(args, devices, rules))
    elif args.cmd == "web":
        from .web import serve

        serve(args.state, args.port)
    elif args.cmd == "mcp":
        mcp_server(args.state)
    elif args.cmd == "demo":
        from .demo import demo

        emit(demo(args.out))
    else:
        read_records(args)


def main():
    os.umask(0o077)
    try:
        run(parser().parse_args())
    except (ValueError, OSError, sqlite3.Error, RecursionError, RuntimeError) as exc:
        emit({"error": str(exc)}, sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
