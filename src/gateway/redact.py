"""出口脱敏（规格第 12 节）。

只在工具返回、审批页、审计和 gateway.log 的出口使用，不改库内原值。
口令行、token=、secret=、api_key=、authorization:、私钥块，
以及键名本身就是这些敏感词时只替换值。不因为 key= 整行打码。
"""

from __future__ import annotations

import json
import re
from typing import Any

REDACTED = "***"

# 键名本身就是这些词时只替换值（大小写不敏感）。
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "口令",
    }
)

def _sensitive_key_regex() -> str:
    named = sorted((re.escape(k) for k in SENSITIVE_KEYS), key=len, reverse=True)
    return "(?:" + "|".join(named) + r"|[A-Za-z0-9_.\-]+)"


_KV_LINE = re.compile(
    rf"^(?P<prefix>\s*)(?P<key>{_sensitive_key_regex()})(?P<sep>\s*[=:]\s*)(?P<value>.*)$",
    re.IGNORECASE,
)
_INLINE_KV = re.compile(
    rf"(?P<key>{_sensitive_key_regex()})(?P<sep>\s*[=:]\s*)",
    re.IGNORECASE,
)
_BEGIN_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_END_KEY = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")


def _is_sensitive_key(key: str) -> bool:
    return key.casefold() in SENSITIVE_KEYS


def redact_text(text: str) -> str:
    """对自由文本做出口脱敏。"""

    if not text:
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_key_block = False
    for line in lines:
        stripped = line.strip()
        if in_key_block:
            out.append(REDACTED + ("\n" if line.endswith("\n") else ""))
            if _END_KEY.search(stripped):
                in_key_block = False
            continue
        if _BEGIN_KEY.search(stripped):
            in_key_block = True
            out.append(REDACTED + ("\n" if line.endswith("\n") else ""))
            if _END_KEY.search(stripped):
                in_key_block = False
            continue
        match = _KV_LINE.match(line.rstrip("\r\n"))
        if match and _is_sensitive_key(match.group("key")):
            ending = line[len(line.rstrip("\r\n")) :]
            out.append(
                f"{match.group('prefix')}{match.group('key')}{match.group('sep')}{REDACTED}{ending}"
            )
            continue
        core = line.rstrip("\r\n")
        ending = line[len(core):]
        out.append(_redact_inline_secrets(core) + ending)
    return "".join(out)


def _redact_inline_secrets(line: str) -> str:
    """行首不是敏感键时，仍把行内 token=/secret= 等的值替换掉。"""

    for match in _INLINE_KV.finditer(line):
        if _is_sensitive_key(match.group("key")):
            return line[: match.end("sep")] + REDACTED
    return line


def redact_value(value: Any) -> Any:
    """对结构化对象递归脱敏：敏感键只替换值，不改其它键名。"""

    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if type(key) is str and _is_sensitive_key(key):
                result[key] = REDACTED
            else:
                result[key] = redact_value(item)
        return result
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if type(value) is str:
        return redact_text(value)
    return value


def redact_json_text(text: str) -> str:
    """若正文是 JSON，按对象脱敏后再序列化；否则当自由文本处理。"""

    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return redact_text(text)
    return json.dumps(redact_value(parsed), ensure_ascii=False, separators=(",", ":"))


def drop_forbidden_audit_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """审计不得写密钥、令牌和 identity_file。command_text 可以保留。"""

    banned = {
        "identity_file",
        "private_key",
        "password",
        "passwd",
        "token",
        "approval_token",
        "client_key",
        "secret",
        "api_key",
    }
    return {k: v for k, v in payload.items() if k.casefold() not in banned}
