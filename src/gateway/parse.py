"""状态原文解析（规格第 8.3、12 节）。

解析针对原文。失败不把残缺字段当成测量值。这一步不脱敏。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

_KV = re.compile(r"^(?P<key>[A-Za-z0-9_.\-]+)\s*[=:]\s*(?P<value>.*)$")


@dataclass(frozen=True)
class ParseResult:
    """一次状态解析的结果。"""

    ok: bool
    snapshot: dict[str, Any] | None
    unrecognized_lines: tuple[str, ...]
    error: str


def parse_status(text: str, fmt: str) -> ParseResult:
    """按 profile 的 format 解析状态原文。"""

    if fmt == "json":
        return _parse_json(text)
    if fmt == "kv":
        return _parse_kv(text)
    return ParseResult(False, None, (), "unknown_format")


def _parse_json(text: str) -> ParseResult:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return ParseResult(False, None, (), "parse_error")
    if not isinstance(obj, dict):
        return ParseResult(False, None, (), "parse_error")
    return ParseResult(True, obj, (), "")


def _parse_kv(text: str) -> ParseResult:
    snapshot: dict[str, Any] = {}
    unrecognized: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _KV.match(line)
        if not match:
            unrecognized.append(raw_line)
            continue
        snapshot[match.group("key")] = match.group("value")
    if not snapshot and unrecognized:
        return ParseResult(False, None, tuple(unrecognized), "parse_error")
    return ParseResult(True, snapshot, tuple(unrecognized), "")


def numeric_value(value: Any) -> float | None:
    """将字段值视为数值；布尔不是数值。"""

    if type(value) is bool:
        return None
    if type(value) is int or type(value) is float:
        return float(value)
    if type(value) is str:
        text = value.strip()
        if not text:
            return None
        try:
            if re.fullmatch(r"[+-]?\d+", text):
                return float(int(text, 10))
            return float(text)
        except ValueError:
            return None
    return None
