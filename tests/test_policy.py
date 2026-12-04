"""第 9.2 节禁止清单表格，以及第 9.1 节模板字符集。"""

from __future__ import annotations

import pytest

from gateway.policy import evaluate_forbidden, is_forbidden
from gateway.validate import check_template_charset, REASON_INVALID_CHARSET, REASON_SPACE_IN_EXEC

# 规格第 9.2 节表格：每一行都必须有测试。
FORBIDDEN_TABLE = [
    ("reboot", True, "段相等"),
    ("hardreboot", True, "粘连串包含 reboot"),
    ("reset-counter", True, "段 reset"),
    ("factoryreset", True, "粘连串包含 factory 和 reset"),
    ("warmreset", True, "粘连串包含 reset"),
    ("status --output kv", False, "示例命令"),
    ("status --format kv", False, "第一个词不是 format"),
    ("format disk", True, "第一个词恰好是 format"),
    ("offset 5", False, "offset 不等于 off"),
    ("halted", False, "不等于 halt，也不做 halt 的粘连子串"),
    ("poweroff", True, "段相等，粘连串也包含它"),
    ("e-stop", True, "去掉分隔符后是 estop"),
    ("mkfs", True, "段相等"),
    ("preset", True, "粘连串包含 reset。已知误伤"),
    ("watchdog stop", True, "另一个 token 段相等为 stop"),
    ("stopwatchdog", True, "同一个 token 的粘连串里同时有 stop 和 watchdog"),
    ("watchdog offset 10", False, "off 不对另一个 token 做包含匹配"),
    ("watchdog status", False, "没有 stop、disable、off"),
    ("ip addr add", True, "连续 token 为 ip、addr"),
]


@pytest.mark.parametrize("text,rejected,note", FORBIDDEN_TABLE, ids=[row[0] for row in FORBIDDEN_TABLE])
def test_forbidden_table_row(text: str, rejected: bool, note: str) -> None:
    hit = evaluate_forbidden(text)
    assert hit.rejected is rejected, f"{text!r} ({note}) 期望 rejected={rejected}，实际 {hit}"
    assert is_forbidden(text) is rejected


@pytest.mark.parametrize(
    "text",
    [
        "REBOOT",
        "HardReboot",
        "FORMAT disk",
        "WatchDog STOP",
    ],
)
def test_forbidden_is_case_insensitive(text: str) -> None:
    assert is_forbidden(text) is True


def test_ip_route_is_rejected() -> None:
    assert is_forbidden("ip route add default") is True


def test_watchdog_disable_rejected() -> None:
    assert is_forbidden("watchdog disable") is True


@pytest.mark.parametrize("char,sample", [(";", "motion speed 1; rm"), ("|", "status | cat"), ("`", "echo `id`")])
def test_template_charset_rejects_metacharacters(char: str, sample: str) -> None:
    assert char in sample
    assert check_template_charset(sample, mode="cli") == REASON_INVALID_CHARSET


@pytest.mark.parametrize(
    "template",
    [
        "status --output kv",
        "log show {log_id} --lines {lines}",
        "motion speed {speed}",
        "motion home",
    ],
)
def test_template_charset_allows_example_commands(template: str) -> None:
    assert check_template_charset(template, mode="cli") == ""


def test_exec_element_must_not_contain_space() -> None:
    assert check_template_charset("motion speed", mode="exec") == REASON_SPACE_IN_EXEC
    assert check_template_charset("motion", mode="exec") == ""
