"""Self-contained offline reports. Never interpret captured strings as markup."""

import json
from datetime import datetime
from html import escape
from pathlib import Path
from string import Template


def text(value):
    return escape(str(value), quote=True)


def tree(value, path, key="$", depth=0, budget=None):
    if budget is None:
        budget = [20_000]
    budget[0] -= 1
    if budget[0] < 0:
        raise OverflowError
    label = f'<span class="key">{text(key)}</span>'
    copy = f'<button class="ptr" data-ptr="{text(path)}" title="复制 JSON Pointer">↗</button>'
    if not isinstance(value, (dict, list)):
        encoded = text(json.dumps(value, ensure_ascii=False))
        return (
            f'<div class="leaf"><span class="line">{label}: '
            f'<span class="{type(value).__name__}">{encoded}</span></span>{copy}</div>'
        )
    array = isinstance(value, list)
    pairs = enumerate(value) if array else value.items()
    items = []
    for k, v in pairs:
        token = str(k).replace("~", "~0").replace("/", "~1")
        items.append(tree(v, path + "/" + token, k, depth + 1, budget))
    hint = f"[{len(value)}]" if array else f"{{{len(value)}}}"
    opened = " open" if depth < 4 and len(value) < 100 else ""
    return (
        f'<details{opened}><summary><span class="line">{label} '
        f"<small>{hint}</small></span>{copy}</summary><section>{''.join(items)}</section></details>"
    )


def render(row):
    tabs = []
    panes = []
    response = row.get("response") or {}
    parts = []
    if "sse" in row:
        parts.append(("SSE 业务帧与耗时", "/sse", row["sse"]))
    if "body" in response:
        parts.append(("响应正文", "/response/body", response["body"]))
    for field, title in (
        ("effects", "映射与改写明细"),
        ("response", "完整响应"),
        ("before_response", "上游原始响应"),
        ("request", "请求"),
        ("before_request", "改写前请求"),
    ):
        if row.get(field) is not None:
            parts.append((title, "/" + field, row[field]))
    for i, (title, root, obj) in enumerate(parts):
        tabs.append(f'<button data-index="{i}" aria-pressed="{str(i == 0).lower()}">{title}</button>')
        raw = text(json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False))
        try:
            content = tree(obj, root)
        except OverflowError:
            content = "<p>节点超过 20,000，已改用文本模式。</p>"
        panes.append(f"<article{' hidden' if i else ''}>{content}<pre hidden>{raw}</pre></article>")
    template = Template(Path(__file__).with_name("viewer.html").read_text("utf-8"))
    return template.substitute(
        method=text(row["method"]),
        endpoint=text(row["host"] + row["path"]),
        status=text(row["status"] or "ERR"),
        code="bad" if (row["status"] or 500) >= 400 else "",
        duration=row["duration_ms"],
        device=text(row["device"]),
        number=row["id"],
        action=text(row["action"]),
        rule=text(row.get("rule") or "—"),
        timestamp=text(row["started"]),
        error=text(row["error"] or ""),
        tabs="".join(tabs),
        panes="".join(panes),
    )


def export(row, out=None):
    name = f"report-{row['id']}-{datetime.now():%Y%m%d-%H%M%S-%f}.html"
    path = (out or Path(name)).absolute()
    if path.suffix.lower() != ".html":
        raise ValueError("请指定 .html 输出文件")
    content = render(row)
    with path.open("x", encoding="utf-8", errors="backslashreplace") as f:
        f.write(content)
    return {"id": row["id"], "html": str(path)}
