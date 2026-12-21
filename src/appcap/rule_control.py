"""File-based controls for a local AI. No write API on the viewer."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .config import Profile, RuleFile, Rules, load


def manage(args):
    path = args.rules
    backup = path.with_name(path.name + ".bak")
    if path.is_symlink() or not path.is_file():
        raise ValueError("必须指定已有规则文件")
    source = path
    if args.operation == "apply":
        if not args.candidate:
            raise ValueError("apply 需要 --candidate")
        source = args.candidate
    elif args.operation == "restore":
        source = backup
    rules = load(source, Rules)
    if args.operation in ("enable", "disable"):
        rule = next((r for r in rules.rules if r.name == args.name), None)
        if rule is None:
            raise ValueError("未找到 --name 对应的规则")
        rule.enabled = args.operation == "enable"

    profile = load(args.profile, Profile)
    rules.validate_scope(profile)
    result = {"rules": [{"name": r.name, "enabled": r.enabled, "path": r.match.path or r.match.path_regex,
                         "route": r.route, "file": r.map_local, "mock": bool(r.mock),
                         "response": bool(r.response), "sse": bool(r.sse),
                         "script": bool((r.sse or r.response) and (r.sse or r.response).script)}
                        for r in rules.rules], "written": False}
    if args.operation == "list":
        RuleFile(path, profile)
        return result
    with NamedTemporaryFile(dir=path.parent, delete=False) as candidate:
        temp = Path(candidate.name)
        candidate.write(rules.model_dump_json(by_alias=True, exclude_unset=True, indent=2).encode())
    try:
        RuleFile(temp, profile)
        if not args.dry_run:
            with NamedTemporaryFile(dir=path.parent, delete=False) as previous:
                previous.write(path.read_bytes())
            os.replace(previous.name, backup)
            os.replace(temp, path)
            result.update(written=True, backup=str(backup))
    finally:
        temp.unlink(missing_ok=True)
    return result
