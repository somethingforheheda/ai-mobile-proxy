"""Keep secrets out of storage, diagnostics, routing and rule definitions."""

import re
from urllib.parse import unquote

MASK = "[REDACTED]"
_SENSITIVE = re.compile(
    r"authorization|cookie|password|passwd|passcode|token|secret|signature|credential|"
    r"apikey|privatekey|session|csrf|xsrf|bearer|authkey|"
    r"useruid|userid|islogin|loggedin|loginstate|idcard|mobilephone|deviceid|"
    r"phone(?:number)?$|email$|accesskey|^x?uid$|^x?auth$|"
    r"^(?:authentication|username|mobile|sid|pwd|key|sign|otp|"
    r"ticket|jwt|pin|deviceuuid|imei|clientid|referer|location|link|"
    r"proxycredentials|xforwardedfor|forwarded|xrealip)$"
)
_VALUE = re.compile(
    r"(?i)(?:\b(?:basic|bearer)\s+\S+|"
    r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|"
    r"""(?:password|cookie|authorization|access_token|token|api_key|secret|cookie_id)["']?\s*[:=])"""
)


def normalize(name: str) -> str:
    return re.sub("[^a-z0-9]", "", unquote(name).casefold())


def sensitive(name: str) -> bool:
    return bool(_SENSITIVE.search(normalize(name)))


def sensitive_value(text: str) -> bool:
    return bool(_VALUE.search(unquote(text)))


def protected(obj, hidden=sensitive, unsafe=sensitive_value) -> bool:
    if isinstance(obj, dict):
        return any(hidden(k) or protected(v, hidden, unsafe) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(protected(v, hidden, unsafe) for v in obj)
    return isinstance(obj, str) and unsafe(obj)


class Redactor:
    def __init__(self, extra=(), secrets=()):
        self.secrets = {normalize(key) for key in secrets}
        names = "|".join(map(re.escape, secrets))
        self.pattern = re.compile(rf"""(?i)(?:{names})["']?\s*[:=]""") if names else None
        self.extra = {normalize(k) for k in extra if normalize(k)}
        self.exact = {k.casefold() for k in extra}

    def unsafe(self, value: str) -> bool:
        return sensitive_value(value) or bool(self.pattern and self.pattern.search(unquote(value)))

    def hidden(self, key: str) -> bool:
        if self.secrets and any(name in normalize(key) for name in self.secrets):
            return True
        return sensitive(key) or normalize(key) in self.extra or key.casefold() in self.exact

    def clean(self, obj, depth=0):
        if depth > 64:
            return "[DEPTH LIMIT]"
        if isinstance(obj, dict):
            return {
                key: MASK if self.hidden(key) else self.clean(value, depth + 1)
                for key, value in obj.items()
            }
        if isinstance(obj, (list, tuple)):
            return [self.clean(x, depth + 1) for x in obj]
        if isinstance(obj, str) and self.unsafe(obj):
            return MASK
        return obj

    def pairs(self, pairs) -> list:
        return [[k, MASK if self.hidden(k) else self.clean(v)] for k, v in pairs]
