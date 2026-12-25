"""Policy is fixed at startup; only the validated rule file is reloaded."""

import json
import re
from collections.abc import Iterable
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationError,
    model_validator,
)

from .privacy import Redactor, normalize, protected, sensitive

Method = Literal["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]
Name = Annotated[str, Field(min_length=1, max_length=96)]
Port = Annotated[int, Field(ge=1, le=65535)]
MARKER = "X-Appcap-App"
_RESERVED = {
    "connection",
    "upgrade",
    "host",
    "transfer-encoding",
    "content-length",
    "content-encoding",
    "te",
    "trailer",
    "proxy-connection",
    "expect",
    MARKER.lower(),
}


def endpoint(origin: str) -> tuple[str, str, int]:
    url = urlsplit(origin)
    host = url.hostname or ""
    port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
    if (
        url.scheme not in ("http", "https")
        or not 1 <= port <= 65535
        or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host)
        or host.endswith(".")
        or ".." in host
        or origin not in {f"{url.scheme}://{host}", f"{url.scheme}://{host}:{port}"}
    ):
        raise ValueError("origin 应为小写 http(s)://域名[:端口]，不含路径、参数和结尾斜线")
    return url.scheme, host, port


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


def check_curl_headers(names: list[str], allowed: Iterable[str]) -> None:
    check_headers(dict.fromkeys(names))
    keys = {name.lower() for name in names}
    if len(keys) != len(names) or not keys.issubset(name.lower() for name in allowed):
        raise ValueError("curl_headers 含重复或未授权的测试头")


class TestAccount(Model):
    device: Name
    method: Method
    path: Name
    query: dict[Name, str] = {}
    headers: dict[Name, str] = Field(min_length=1, repr=False, exclude=True)
    curl_headers: list[Name] = []

    @model_validator(mode="after")
    def check(self) -> Self:
        check_path(self.path)
        check_headers(self.headers)
        check_curl_headers(self.curl_headers, self.headers)
        if protected(self.query) or any(
            not value or normalize(name) in {"cookie", "proxyauthorization"}
            for name, value in self.headers.items()
        ):
            raise ValueError("测试身份应使用独立的测试服务请求头")
        return self


class Footer(Model):
    complete: Name = "complete"
    code: Name = "error_code"
    message: Name = "message"
    trace: Name = "trace_id"


class Target(Model):
    origin: str
    ip: str
    scheme: Literal["http", "https"]
    port: Port
    preserve_host: bool = True
    test_account: TestAccount | None = None
    allowed_params: list[Name] = []

    @model_validator(mode="after")
    def check(self) -> Self:
        ip = IPv4Address(self.ip)
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
            raise ValueError("目标必须是明确的联调机器 IPv4")
        if (self.test_account or self.allowed_params) and not ip.is_private:
            raise ValueError("测试身份和参数放行仅限私网或回环目标")
        for name in self.allowed_params:
            parts = name.split(".")
            if len(parts) == 1 and normalize(name) in {"deviceid", "deviceuuid", "clientid"}:
                continue
            if len(parts) > 1 and parts[-1] == "location":
                parts.pop()
            if any(not part or sensitive(part) for part in parts):
                raise ValueError("不可放行凭据或保留字段")
        if self.scheme == "http" and not ip.is_private:
            raise ValueError("明文联调只允许私网或本机")
        return self


class Profile(Model):
    origins: list[str] = Field(min_length=1)
    targets: dict[Name, Target] = {}
    unmatched: Literal["block", "forward", "passthrough"] = "block"
    app_tag: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9._-]{1,96}$")
    redact: list[Name] = []
    snapshot_fields: list[Name] = []
    secret_names: list[Name] = []
    error_fields: list[Name] = []
    sse_footers: dict[Name, Footer] = {}
    capture_text: bool = False
    capture_bytes: int = Field(default=1_048_576, ge=512, le=16_777_216)
    max_flows: int = Field(default=2000, ge=1, le=100_000)

    @property
    def sse_capture_bytes(self) -> int:
        return self.capture_bytes if "capture_bytes" in self.model_fields_set else 4_194_304

    @model_validator(mode="after")
    def check(self) -> Self:
        addresses = {endpoint(x) for x in self.origins}
        if len(addresses) != len(self.origins):
            raise ValueError("origin 重复")
        secrets = {normalize(k) for k in self.secret_names}
        if "" in secrets:
            raise ValueError("保密字段名不能为空")
        redactor = Redactor(secrets=self.secret_names)
        for target in self.targets.values():
            account = target.test_account
            if account and account.curl_headers:
                allowed = {name.lower() for name in account.curl_headers}
                for name, value in account.headers.items():
                    if name.lower() in allowed and (redactor.credential(name) or redactor.unsafe(value)):
                        raise ValueError("curl_headers 不可包含凭据或保密字段")
            if target.origin not in self.origins:
                raise ValueError("target.origin 不在 origins 中")
            if any(secret in normalize(k) for name in target.allowed_params
                   for k in name.split(".") for secret in secrets):
                raise ValueError("保密字段不可加入放行列表")
            addr = (target.scheme, target.ip, target.port)
            if addr in addresses:
                raise ValueError("联调目标地址重复，无法唯一确定原域名")
            addresses.add(addr)
        return self


def check_path(value: str) -> None:
    if not re.fullmatch(r"/[^\s?#\\]*", value) or not value.isascii() or value.startswith("//"):
        raise ValueError("path 必须是 / 开头、无 Query 的已编码路径")


def check_headers(headers: dict) -> None:
    for key, value in headers.items():
        if (
            not re.fullmatch(r"[a-zA-Z0-9_.-]+", key)
            or key.lower() in _RESERVED
            or value is not None
            and not re.fullmatch(r"[\x20-\x7e]*", value)
        ):
            raise ValueError("Header 名称/值非法，或属于保留传输字段")
    if len({k.lower() for k in headers}) != len(headers):
        raise ValueError("Header 重复")


class Match(Model):
    origin: str
    device: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    method: Method | None = None
    path: str | None = None
    path_regex: str | None = Field(default=None, max_length=512)
    query: dict[str, str] = {}
    headers: dict[str, str] = {}

    @model_validator(mode="after")
    def check(self) -> Self:
        if (self.path is None) == (self.path_regex is None):
            raise ValueError("path 与 path_regex 必须选一个")
        if self.path is not None:
            check_path(self.path)
        else:
            try:
                re.compile(self.path_regex)
            except re.error as exc:
                raise ValueError("无效的路径正则") from exc
        check_headers(self.headers)
        if protected(self.headers) or protected(self.query):
            raise ValueError("不能以身份或凭据字段匹配请求")
        return self

    def matches(self, origin, req, device=None) -> bool:
        path = req.path.partition("?")[0]
        return (
            origin == self.origin
            and (not self.device or self.device == device)
            and (not self.method or self.method == req.method)
            and (self.path == path if self.path is not None else re.fullmatch(self.path_regex, path))
            and all(v in req.query.get_all(k) for k, v in self.query.items())
            and all(v in req.headers.get_all(k) for k, v in self.headers.items())
        )


class Changes(Model):
    headers: dict[str, str | None] = {}
    json_merge: dict[str, JsonValue] | None = None
    json_body: JsonValue = Field(default=None, alias="json")

    @property
    def has_json(self):
        return "json_body" in self.model_fields_set

    @model_validator(mode="after")
    def check(self) -> Self:
        check_headers(self.headers)
        if self.has_json and self.json_merge is not None:
            raise ValueError("json 与 json_merge 互斥")
        if protected(self.headers) or protected(self.json_merge) or protected(self.json_body):
            raise ValueError("不能写入身份、登录状态或凭据字段")
        return self


class Request(Changes):
    method: Method | None = None
    path: str | None = None
    query: dict[str, str | None] = {}
    form: dict[str, str | None] | None = None

    @model_validator(mode="after")
    def request_check(self) -> Self:
        if self.path is not None:
            check_path(self.path)
        if self.form is not None and (self.has_json or self.json_merge is not None):
            raise ValueError("form 与 JSON 操作互斥")
        if protected(self.form) or protected(self.query):
            raise ValueError("不能写入身份、登录状态或凭据字段")
        return self


class Step(Model):
    """Apply one operation to matching objects, with * selecting array elements."""

    each: str = ""
    when: dict[str, JsonValue] = {}
    op: Literal["set", "delete"] = "set"
    key: Name
    value: JsonValue = None

    @model_validator(mode="after")
    def check(self) -> Self:
        if self.each and (not self.each.startswith("/") or re.search(r"~(?![01])", self.each)):
            raise ValueError("each 应为 JSON Pointer，可用 * 遍历数组")
        if (self.op == "set") != ("value" in self.model_fields_set):
            raise ValueError("set 必须指定 value，delete 不能指定 value")
        if protected(self.when) or protected({self.key: self.value}) or protected(
            dict.fromkeys(self.each.split("/"))
        ):
            raise ValueError("脚本不能读写身份或凭据字段")
        return self


class Response(Changes):
    script: list[Step] = Field(default_factory=list, max_length=64)
    status: int | None = Field(default=None, ge=200, le=599)
    delay_ms: int = Field(default=0, ge=0, le=30_000)

    @model_validator(mode="after")
    def response_check(self) -> Self:
        if self.script and (self.has_json or self.json_merge is not None or self.status in (204, 205, 304)):
            raise ValueError("响应脚本要求 JSON 上游，不能与整包改写或无正文状态码同用")
        if self.status in (204, 205, 304) and (self.has_json or self.json_merge is not None):
            raise ValueError("无正文状态码不可配 JSON")
        return self


class SSE(Model):
    script: list[Step] = Field(default_factory=list, max_length=64)
    end_marker: Name | None = None
    replace: dict[str, JsonValue] = {}

    @model_validator(mode="after")
    def check(self) -> Self:
        if self.end_marker and re.search(r"[\r\n]", self.end_marker):
            raise ValueError("SSE 结束标记必须是单行")
        for path, value in self.replace.items():
            if not path.startswith("/") or re.search(r"~(?![01])", path):
                raise ValueError("SSE replace 使用 JSON Pointer")
            if protected(value) or protected(dict.fromkeys(path.split("/"))):
                raise ValueError("不能改写身份或凭据字段")
        return self


class Rule(Model):
    name: Name
    enabled: bool = True
    match: Match
    request: Request | None = None
    route: Name | None = None
    use_test_account: bool = False
    curl_headers: list[Name] | None = None
    forward_params: list[Name] = []
    sse: SSE | None = None
    response: Response | None = None
    map_local: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,120}\.(json|txt|sse|png|jpeg|jpg|webp|gif)$")
    mock: Response | None = None

    @model_validator(mode="after")
    def check(self) -> Self:
        if self.curl_headers is not None and not self.use_test_account:
            raise ValueError("curl_headers 需要启用 use_test_account")
        if self.forward_params or self.use_test_account:
            if not (self.route and self.match.path and self.match.method and self.match.device):
                raise ValueError("放行参数或测试身份必须指定目标、设备、方法和精确路径")
            if self.request and (self.request.path or self.request.method):
                raise ValueError("指定放行范围后不可更换方法或路径")
        if self.map_local and (self.route or self.mock or self.response or self.sse):
            raise ValueError("本地映射不可与其他响应来源或改写混用")
        if self.mock and self.mock.script:
            raise ValueError("脚本用于处理远程响应")
        if self.sse and (self.mock or self.response):
            raise ValueError("SSE 规则使用 sse.replace，不可混用整包响应改写")
        if self.mock and (self.route or self.response or self.mock.json_merge is not None):
            raise ValueError("mock 不能与 route / response / json_merge 同用")
        return self


class Rules(Model):
    rules: list[Rule] = []

    def validate_scope(self, profile: Profile):
        names = set()
        for rule in self.rules:
            if rule.name in names:
                raise ValueError("规则名重复")
            names.add(rule.name)
            if rule.match.origin not in profile.origins:
                raise ValueError("规则的 origin 未授权")
            if rule.route is not None:
                route = profile.targets.get(rule.route)
                if route is None or rule.match.origin != route.origin:
                    raise ValueError("route 未授权或与 origin 不对应")
                if not set(rule.forward_params).issubset(route.allowed_params):
                    raise ValueError("放行参数未获目标授权")
                if rule.use_test_account:
                    user, match = route.test_account, rule.match
                    if not user or (
                        (match.device, match.method, match.path) != (user.device, user.method, user.path)
                        or not user.query.items() <= match.query.items()
                        or rule.request and user.query.keys() & rule.request.query.keys()
                    ):
                        raise ValueError("测试身份与请求范围不一致")
                    if rule.curl_headers is not None:
                        check_curl_headers(rule.curl_headers, user.curl_headers)
            elif rule.enabled and not rule.mock and not rule.map_local and profile.unmatched == "block":
                raise ValueError("block 模式的启用规则必须指定 mock、map_local 或 route")


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("JSON 中有重复键")
    return dict(pairs)


def load(path: Path, model):
    try:
        data = json.loads(path.read_text("utf-8"), object_pairs_hook=_unique)
        return model.model_validate(data)
    except ValidationError as error:
        issue = error.errors(include_input=False, include_context=False)[0]
        field = ".".join(map(str, issue["loc"]))
        raise ValueError(f"{path.name}: {field}: {issue['msg']}") from None


class RuleFile:
    """Invalid edits block new requests, never accidentally fall through to origin."""

    def __init__(self, path: Path, profile: Profile):
        self.path, self.profile = path, profile
        self.version = None
        self.current()

    def local_body(self, name):
        directory = self.path.parent / "mocks"
        file = directory / name
        if directory.is_symlink() or file.is_symlink() or not file.is_file():
            raise ValueError("本地映射文件必须是 mocks 目录下的普通文件")
        if file.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("本地映射文件超过 16 MiB")
        body = file.read_bytes()
        if file.suffix == ".json" and protected(json.loads(body, object_pairs_hook=_unique)):
            raise ValueError("本地映射不能写入凭据")
        return body

    def current(self) -> Rules:
        stat = self.path.stat()
        version = stat.st_ino, stat.st_mtime_ns, stat.st_size
        if version != self.version:
            value = load(self.path, Rules)
            value.validate_scope(self.profile)
            for rule in value.rules:
                if rule.enabled and rule.map_local:
                    self.local_body(rule.map_local)
            self.value, self.version = value, version
        return self.value
