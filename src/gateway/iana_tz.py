"""IANA 时区名校验与 logs-history 板上时区 stderr 解析（规格第 8.2、10.3 节）。

不发起网络连接。不把设备 stderr 原文回给调用方。
"""

from __future__ import annotations

import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

BOARD_TIMEZONE_LINE_RE = re.compile(r"^board_timezone=([A-Za-z0-9_+\-/]+)$")


def is_valid_iana_timezone(name: object) -> bool:
    """按原字符串判断是否为进程可用的合法 IANA 时区名。

    不接受前导冒号、偏移串与缩写。不合并别名。``UTC`` 在数据库中存在时合法。
    """

    if type(name) is not str or not name:
        return False
    if name.startswith(":"):
        return False
    try:
        ZoneInfo(name)
    except ZoneInfoNotFoundError:
        return False
    except Exception:
        return False
    return True


def extract_board_timezone(stderr_text: str) -> str | None:
    """从 stderr 中识别 ``board_timezone=<IANA>`` 行。

    只认整行符合格式且值为合法 IANA 名的行。无行、非法、或多行内容不同时返回 None（无法核对）。
    多行且内容相同则返回这一份。不把其他 stderr 内容带回。
    """

    if type(stderr_text) is not str or not stderr_text:
        return None
    found: list[str] = []
    for line in stderr_text.splitlines():
        match = BOARD_TIMEZONE_LINE_RE.match(line)
        if match is None:
            continue
        value = match.group(1)
        if not is_valid_iana_timezone(value):
            continue
        found.append(value)
    if not found:
        return None
    unique = set(found)
    if len(unique) != 1:
        return None
    return found[0]


def evaluate_timezone_check(expected: str | None, board: str | None) -> str:
    """比较登记时区与板上时区，返回 matched / mismatched / unverifiable。

    不比较查询时区。两者都有且字符串完全相同才 matched；都有但不同为 mismatched；
    缺任一侧为 unverifiable。不按别名合并。
    """

    if expected is None or board is None:
        return "unverifiable"
    if expected == board:
        return "matched"
    return "mismatched"


# 单行上限。时区报告行很短；超过这个长度且尚未遇到换行的行不可能是该格式，丢弃到下一个换行。
_BOARD_TIMEZONE_LINE_MAX_BYTES = 256


class BoardTimezoneStderrFilter:
    """从 stderr 字节流中只保留整行合法的 ``board_timezone=<IANA>``。

    继续读到 stderr 结束。其他 stderr 不保留，也不占用日志 stdout 的
    ``max_output_bytes``。最多保留两个不同的合法时区名：相同的多行按一份，
    两个不同名已足以判为无法核对。
    """

    def __init__(self) -> None:
        self._pending = bytearray()
        self._dropping_long_line = False
        self._kept: list[bytes] = []
        self._seen: set[str] = set()

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        data = chunk
        if self._dropping_long_line:
            nl = data.find(b"\n")
            if nl < 0:
                return
            data = data[nl + 1 :]
            self._dropping_long_line = False
        self._pending.extend(data)
        while True:
            nl = self._pending.find(b"\n")
            if nl < 0:
                if len(self._pending) > _BOARD_TIMEZONE_LINE_MAX_BYTES:
                    self._pending.clear()
                    self._dropping_long_line = True
                return
            line = bytes(self._pending[:nl])
            del self._pending[: nl + 1]
            self._consider(line)

    def finish(self) -> bytes:
        if not self._dropping_long_line and self._pending:
            self._consider(bytes(self._pending))
        self._pending.clear()
        self._dropping_long_line = False
        if not self._kept:
            return b""
        return b"\n".join(self._kept) + b"\n"

    def _consider(self, line: bytes) -> None:
        if line.endswith(b"\r"):
            line = line[:-1]
        if len(line) > _BOARD_TIMEZONE_LINE_MAX_BYTES:
            return
        text = line.decode("utf-8", errors="replace")
        match = BOARD_TIMEZONE_LINE_RE.match(text)
        if match is None:
            return
        value = match.group(1)
        if not is_valid_iana_timezone(value):
            return
        if value in self._seen:
            return
        if len(self._seen) >= 2:
            return
        self._seen.add(value)
        self._kept.append(line)
