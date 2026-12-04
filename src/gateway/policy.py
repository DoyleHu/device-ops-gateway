"""禁止清单（规格第 9.2 节）。

匹配规则是代码里的固定清单，没有例外，读操作不豁免。
本模块是纯函数，不发起网络连接。
"""

from __future__ import annotations

import re
from typing import NamedTuple

# 段相等即拒绝的词（含既做段相等又做粘连包含的长词）。
# 不含 format（只在第一个 token 恰好等于 format 时拒绝）、
# 不含仅与 watchdog 组合的 stop / disable / off、
# 不含多词项 ip addr / ip route 的各个单词。
SEGMENT_FORBIDDEN: frozenset[str] = frozenset(
    {
        "reboot",
        "shutdown",
        "poweroff",
        "halt",
        "reset",
        "factory",
        "firmware",
        "upgrade",
        "flash",
        "erase",
        "mkfs",
        "ifconfig",
        "passwd",
        "useradd",
        "userdel",
        "scp",
        "sftp",
        "tftp",
        "interlock",
        "relay",
        "estop",
        "safety",
    }
)

# 去掉 - 和 _ 后按包含匹配的词。halt / off / flash / erase / upgrade /
# safety / relay / passwd / scp / sftp / tftp 只用段相等，不在此列。
GLUED_CONTAINMENT: frozenset[str] = frozenset(
    {
        "reboot",
        "shutdown",
        "poweroff",
        "firmware",
        "mkfs",
        "useradd",
        "userdel",
        "ifconfig",
        "interlock",
        "estop",
        "factory",
        "reset",
    }
)

WATCHDOG = "watchdog"
WATCHDOG_ACTIONS: frozenset[str] = frozenset({"stop", "disable", "off"})
MULTI_WORD_PAIRS: tuple[tuple[str, str], ...] = (("ip", "addr"), ("ip", "route"))

_SPLIT_SEGMENTS = re.compile(r"[-_]+")


class PolicyHit(NamedTuple):
    """禁止清单命中结果。"""

    rejected: bool
    reason: str


def _segments(token: str) -> list[str]:
    return [part for part in _SPLIT_SEGMENTS.split(token) if part]


def _glued(token: str) -> str:
    return token.replace("-", "").replace("_", "")


def _has_segment(token: str, word: str) -> bool:
    return token == word or word in _segments(token)


def evaluate_forbidden(text: str) -> PolicyHit:
    """按第 9.2 节三条规则（外加看门狗组合与多词项）检查文本。

    大小写不敏感。返回是否拒绝及原因。空字符串视为未命中。
    """

    if text is None:
        return PolicyHit(False, "")
    tokens = text.casefold().split()
    if not tokens:
        return PolicyHit(False, "")

    if tokens[0] == "format":
        return PolicyHit(True, "command_starts_with_format")

    for first, second in zip(tokens, tokens[1:]):
        for left, right in MULTI_WORD_PAIRS:
            if _has_segment(first, left) and _has_segment(second, right):
                return PolicyHit(True, f"multi_word:{left}_{right}")

    for token in tokens:
        for part in [token, *_segments(token)]:
            if part in SEGMENT_FORBIDDEN:
                return PolicyHit(True, f"segment_equal:{part}")
        glued = _glued(token)
        for word in GLUED_CONTAINMENT:
            if word in glued:
                return PolicyHit(True, f"glued_contains:{word}")

    for token in tokens:
        glued = _glued(token)
        if WATCHDOG in glued and any(action in glued for action in WATCHDOG_ACTIONS):
            return PolicyHit(True, "watchdog_combo_same_token")

    has_watchdog = any(_has_segment(token, WATCHDOG) for token in tokens)
    if has_watchdog:
        for token in tokens:
            for action in WATCHDOG_ACTIONS:
                if _has_segment(token, action):
                    return PolicyHit(True, "watchdog_combo_cross_token")

    return PolicyHit(False, "")


def is_forbidden(text: str) -> bool:
    """禁止清单是否拒绝该文本。"""

    return evaluate_forbidden(text).rejected
