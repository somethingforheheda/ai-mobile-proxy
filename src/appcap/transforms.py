"""Data-only response scripts and an audit view built from sanitized snapshots."""

from copy import deepcopy

from .queries import pointer


def run_script(obj, steps):
    changed = []
    for step in steps:
        nodes = [("", obj)]
        for token in step.each.split("/")[1:]:
            children = []
            for path, node in nodes:
                if token == "*" and isinstance(node, list):
                    children.extend((f"{path}/{i}", item) for i, item in enumerate(node))
                elif token != "*":
                    try:
                        children.append((path + "/" + token, pointer(node, "/" + token)))
                    except ValueError:
                        continue
            nodes = children
        for path, node in nodes:
            if not isinstance(node, dict) or not all(
                key in node and type(node[key]) is type(value) and node[key] == value
                for key, value in step.when.items()
            ):
                continue
            if step.op == "delete":
                if step.key not in node:
                    continue
                del node[step.key]
            else:
                if step.key in node and node[step.key] == step.value and type(node[step.key]) is type(step.value):
                    continue
                node[step.key] = deepcopy(step.value)
            changed.append(path + "/" + step.key.replace("~", "~0").replace("/", "~1"))
    return changed


def differences(before, after):
    """Compare snapshots, never raw headers or raw payloads."""
    out = []
    absent = object()

    def visit(a, b, path):
        if len(out) >= 100:
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for k in dict.fromkeys([*a, *b]):
                visit(a.get(k, absent), b.get(k, absent), path + "/" + k.replace("~", "~0").replace("/", "~1"))
        elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
            for i, (x, y) in enumerate(zip(a, b)):
                visit(x, y, f"{path}/{i}")
        elif type(a) != type(b) or a != b:
            item = {"path": path or "/"}
            if a is not absent:
                item["before"] = a
            if b is not absent:
                item["after"] = b
            out.append(item)

    visit(before, after, "")
    return out


def named(snapshot):
    # Don't report every following header as changed after one removal.
    result = dict(snapshot)
    for key in ("headers", "query"):
        if key in snapshot:
            pairs = {}
            for name, value in snapshot[key]:
                pairs.setdefault(name, []).append(value)
            result[key] = pairs
    return result


def trace(meta, data, redactor):
    effects = {"rule": meta["rule"], "action": meta["action"]}
    if data["target"]:
        effects["remote"] = data["target"]
        effects["destination"] = data.get("peer")
    if meta.get("local_file"):
        effects["file"] = "mocks/" + meta["local_file"]
    if meta["action"] == "mock":
        effects["upstream"] = False
    if meta.get("delay"):
        effects["delay_ms"] = meta["delay"]
    if meta.get("script"):
        effects["script"] = []
        for step in meta["script"]:
            action = step.model_dump(exclude_unset=True)
            action["op"] = step.op
            if "value" in action and any(redactor.hidden(k) for k in [step.key, *step.each.split("/")]):
                action["value"] = "[REDACTED]"
            effects["script"].append(redactor.clean(action))
    for field in ("request", "response"):
        old = data.get("before_" + field)
        if old is not None:
            effects[field] = differences(named(old), named(data[field]))
    stream = data.get("sse", {})
    options = meta.get("sse_options")
    if options and (options.replace or options.script):
        effects["frames"] = [
            {"frame": i, "changes": frame["changes"]}
            for i, frame in enumerate(stream.get("frames", [])) if frame.get("changes")
        ]
        effects["replace"] = list(options.replace)
        if not effects["frames"]:
            effects["skipped"] = stream.get("edit_skipped") or "未产生字段变化"
    if meta.get("script") and not options and not effects.get("response"):
        effects["skipped"] = "未产生字段变化"
    if meta.get("error"):
        effects["error"] = meta["error"]
    return effects
