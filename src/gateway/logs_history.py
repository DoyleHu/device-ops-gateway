"""logs-history 的纯函数：时间参数组合、行首时间戳解析、截断与续查边界。

规格第 10.3、10.6、15 节。不发起网络连接，不用网关本地时钟填补行时间。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from gateway.catalog import LOGS_HISTORY_ID, ParamSpec
from gateway.ssh_exec import decode_output, truncate_output
from gateway.validate import REASON_INVALID_PARAMS

LOGS_HISTORY_TIME_PARAMS = frozenset({"minutes", "since_utc", "until_utc"})
ISO_MS_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z) (?P<body>.*)$"
)

# 与规格第 10.3 节一致：minutes.max 对应的毫秒跨度在绑定处按 profile 声明计算。
MS_PER_MINUTE = 60 * 1000


@dataclass(frozen=True)
class HistoryLine:
    """已解析的一行历史日志。"""

    timestamp_ms: int
    """行首 UTC 毫秒 epoch。"""

    text: str
    """含行首时间戳的完整行（不含换行）。"""


@dataclass(frozen=True)
class HistoryParseSuccess:
    """成功整理后的 logs-history 正文与边界。"""

    text: str
    truncated: bool
    lines_returned: int
    next_until_utc: int | None
    since_utc: int
    until_utc: int
    coverage: str
    lines_before_filter: int | None = None
    lines_after_filter: int | None = None


def parse_iso_utc_ms(prefix: str) -> int | None:
    """把「以 Z 结尾、精确到毫秒的 ISO-8601」解析为 UTC 毫秒 epoch。失败返回 None。"""

    if type(prefix) is not str:
        return None
    try:
        occurred = datetime.strptime(prefix, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(occurred.timestamp()) * 1000 + occurred.microsecond // 1000


def parse_history_line(line: str) -> HistoryLine | None:
    """解析一行。缺前缀或无法解析则返回 None，调用方应转为 parse_error。"""

    match = ISO_MS_PREFIX_RE.match(line)
    if match is None:
        return None
    timestamp_ms = parse_iso_utc_ms(match.group("ts"))
    if timestamp_ms is None:
        return None
    return HistoryLine(timestamp_ms=timestamp_ms, text=line)


def bind_logs_history_times(
    params: Sequence[ParamSpec],
    raw: Mapping[str, Any],
    already: dict[str, Any],
    *,
    now_ms: int,
) -> tuple[dict[str, Any] | None, str | None]:
    """处理 minutes 与 since_utc/until_utc 的互斥与换算。

    省略不得当成默认值 0。成功时把 since_utc、until_utc 写入副本；minutes 不进入命令，
    换算后可从返回值中去掉 minutes。失败返回 (None, invalid_params)。
    """

    by_name = {spec.name: spec for spec in params}
    minutes_spec = by_name.get("minutes")
    since_spec = by_name.get("since_utc")
    until_spec = by_name.get("until_utc")
    if minutes_spec is None or since_spec is None or until_spec is None:
        return None, REASON_INVALID_PARAMS
    if since_spec.min is None or since_spec.max is None:
        return None, REASON_INVALID_PARAMS
    if until_spec.min is None or until_spec.max is None:
        return None, REASON_INVALID_PARAMS
    if minutes_spec.min is None or minutes_spec.max is None:
        return None, REASON_INVALID_PARAMS

    minutes_present = "minutes" in raw
    since_present = "since_utc" in raw
    until_present = "until_utc" in raw
    if minutes_present and not since_present and not until_present:
        minutes = already["minutes"]
        until_utc = int(now_ms)
        if until_utc < until_spec.min or until_utc > until_spec.max:
            return None, REASON_INVALID_PARAMS
        since_utc = until_utc - minutes * MS_PER_MINUTE
        if since_utc < since_spec.min:
            since_utc = since_spec.min
        if since_utc >= until_utc:
            return None, REASON_INVALID_PARAMS
        if since_utc > since_spec.max:
            return None, REASON_INVALID_PARAMS
        result = dict(already)
        result.pop("minutes", None)
        result["since_utc"] = since_utc
        result["until_utc"] = until_utc
        # 供时区核对内存命中：两次都用相同 minutes 时命中，不按确认时刻重算。
        result["_time_via_minutes"] = minutes
        return result, None
    if since_present and until_present and not minutes_present:
        since_utc = already["since_utc"]
        until_utc = already["until_utc"]
        if since_utc >= until_utc:
            return None, REASON_INVALID_PARAMS
        max_span = minutes_spec.max * MS_PER_MINUTE
        if until_utc - since_utc > max_span:
            return None, REASON_INVALID_PARAMS
        result = dict(already)
        result.pop("minutes", None)
        result["_time_via_minutes"] = None
        return result, None
    return None, REASON_INVALID_PARAMS


def _select_newest_fitting(
    lines: Sequence[HistoryLine],
    *,
    max_lines: int,
    max_output_bytes: int,
) -> tuple[list[HistoryLine], bool]:
    """保留靠近 until 的行（较新），仍按从旧到新排列；按行数和字节上限截断。"""

    truncated = False
    chosen = list(lines)
    if len(chosen) > max_lines:
        chosen = chosen[-max_lines:]
        truncated = True
    while chosen:
        encoded = ("\n".join(item.text for item in chosen) + "\n").encode("utf-8")
        if len(encoded) <= max_output_bytes:
            break
        chosen = chosen[1:]
        truncated = True
    if not chosen and lines:
        # 单行就超过字节上限：保留靠近 until 的那一行的字节前缀由调用方处理。
        newest = lines[-1]
        clipped, _cut = truncate_output(newest.text.encode("utf-8") + b"\n", max_output_bytes)
        # 截到不足一行完整时间戳时，交给调用方判定无法计算 next_until_utc。
        text = decode_output(clipped).rstrip("\n")
        parsed = parse_history_line(text) if ISO_MS_PREFIX_RE.match(text) else None
        if parsed is None:
            return [], True
        return [parsed], True
    return chosen, truncated


def format_logs_history(
    raw_text: str,
    *,
    since_utc: int,
    until_utc: int,
    lines_requested: int,
    max_output_bytes: int,
    contains: str | None,
    already_truncated: bool,
) -> HistoryParseSuccess | str:
    """整理设备输出。失败返回 ``parse_error`` 字符串，成功返回结构。

    不用本地时钟填补。不排序后再算边界。不静默丢行后当成功。行时间必须落在半开窗口 [since_utc, until_utc) 内。
    """

    # 去掉末尾空行后再按行处理；允许空正文。
    if raw_text == "":
        if already_truncated:
            return "parse_error"
        return HistoryParseSuccess(
            text="",
            truncated=False,
            lines_returned=0,
            next_until_utc=None,
            since_utc=since_utc,
            until_utc=until_utc,
            coverage="unknown",
        )

    raw_lines = raw_text.splitlines()
    parsed: list[HistoryLine] = []
    previous_ms: int | None = None
    for line in raw_lines:
        item = parse_history_line(line)
        if item is None:
            return "parse_error"
        if previous_ms is not None and item.timestamp_ms < previous_ms:
            return "parse_error"
        # 半开窗口 [since_utc, until_utc)：落在 until_utc 当毫秒或早于 since_utc 的行不得静默纳入。
        if item.timestamp_ms < since_utc or item.timestamp_ms >= until_utc:
            return "parse_error"
        previous_ms = item.timestamp_ms
        parsed.append(item)

    chosen, cut = _select_newest_fitting(
        parsed,
        max_lines=lines_requested,
        max_output_bytes=max_output_bytes,
    )
    # 行数达到请求上限视为设备 --lines 可能触发，按规格算截断。
    truncated = already_truncated or cut or (len(parsed) >= lines_requested)

    if not chosen:
        if truncated:
            return "parse_error"
        return HistoryParseSuccess(
            text="",
            truncated=False,
            lines_returned=0,
            next_until_utc=None,
            since_utc=since_utc,
            until_utc=until_utc,
            coverage="unknown",
        )

    next_until_utc = chosen[0].timestamp_ms
    kept = chosen
    before: int | None = None
    after: int | None = None
    if type(contains) is str:
        before = len(kept)
        kept = [item for item in kept if contains in item.text]
        after = len(kept)

    if truncated and next_until_utc is None:
        return "parse_error"

    text = "\n".join(item.text for item in kept)
    if text:
        text += "\n"
    return HistoryParseSuccess(
        text=text,
        truncated=truncated,
        lines_returned=len(kept),
        next_until_utc=next_until_utc if truncated else None,
        since_utc=since_utc,
        until_utc=until_utc,
        coverage="unknown",
        lines_before_filter=before,
        lines_after_filter=after,
    )


def is_logs_history_time_param(op_id: str, name: str) -> bool:
    """是否属于 logs-history 那组互斥时间参数。"""

    return op_id == LOGS_HISTORY_ID and name in LOGS_HISTORY_TIME_PARAMS
