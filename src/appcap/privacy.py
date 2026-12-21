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


def protected(obj, hidden=sensitive) -> bool:
    if isinstance(obj, dict):
        return any(hidden(k) or protected(v, hidden) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(protected(v, hidden) for v in obj)
    return isinstance(obj, str) and sensitive_value(obj)


class Redactor:
    def __init__(self, extra=()):
        self.extra = {normalize(k) for k in extra if normalize(k)}
        self.exact = {k.casefold() for k in extra}

    def hidden(self, key: str) -> bool:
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
        if isinstance(obj, str) and sensitive_value(obj):
            return MASK
        return obj

    def pairs(self, pairs) -> list:
        return [[k, MASK if self.hidden(k) else self.clean(v)] for k, v in pairs]
