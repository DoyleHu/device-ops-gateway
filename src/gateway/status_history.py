"""status-history 的纯函数：时间/单点参数互斥、设备 JSON 解析与 D8 映射。

规格第 10.3、10.6、19 节。不发起网络连接，不读网关本地 status_history 表。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from gateway.catalog import STATUS_HISTORY_ID, ParamSpec
from gateway.validate import REASON_INVALID_PARAMS

STATUS_HISTORY_TIME_PARAMS = frozenset({"minutes", "since_utc", "until_utc", "at_ms"})
MS_PER_MINUTE = 60 * 1000
STATUS_NOT_FOUND = "status_not_found"

WINDOW_TEMPLATE_MARKERS = frozenset({"since_utc", "until_utc", "lines"})
AT_TEMPLATE_MARKERS = frozenset({"at_ms"})


@dataclass(frozen=True)
class StatusHistoryWindowSuccess:
    """时间窗成功返回（工具层 snake_case 批信封）。"""

    since_utc: int
    until_utc: int
    count: int
    truncated: bool
    points: list[dict[str, Any]]
    next_until_utc: int | None = None


@dataclass(frozen=True)
class StatusHistoryAtSuccess:
    """单点命中：工具成功体即为 status_to_json（camelCase 原键）。"""

    point: dict[str, Any]


def is_status_history_time_param(op_id: str, name: str) -> bool:
    """是否属于 status-history 那组互斥时间/单点参数。"""

    return op_id == STATUS_HISTORY_ID and name in STATUS_HISTORY_TIME_PARAMS


def select_status_history_template(
    templates: Sequence[str],
    bound: Mapping[str, Any],
) -> str | None:
    """按绑定结果挑选唯一命令模板。失败返回 None。"""

    if "at_ms" in bound:
        for item in templates:
            placeholders = set(_placeholders(item))
            if placeholders == AT_TEMPLATE_MARKERS:
                return item
        return None
    if "since_utc" in bound and "until_utc" in bound:
        for item in templates:
            placeholders = set(_placeholders(item))
            if placeholders == WINDOW_TEMPLATE_MARKERS:
                return item
        return None
    return None


def _placeholders(template: str) -> list[str]:
    from gateway.validate import find_placeholders

    return find_placeholders(template)


def bind_status_history_times(
    params: Sequence[ParamSpec],
    raw: Mapping[str, Any],
    already: dict[str, Any],
    *,
    now_ms: int,
) -> tuple[dict[str, Any] | None, str | None]:
    """处理 minutes / since_utc+until_utc / at_ms 的互斥与换算。

    省略不得当成默认值 0。成功时：
    - 时间窗：写入 since_utc、until_utc；去掉 minutes 与 at_ms
    - 单点：保留 at_ms；去掉 minutes / since_utc / until_utc
    失败返回 (None, invalid_params)。
    """

    by_name = {spec.name: spec for spec in params}
    minutes_spec = by_name.get("minutes")
    since_spec = by_name.get("since_utc")
    until_spec = by_name.get("until_utc")
    at_spec = by_name.get("at_ms")
    if minutes_spec is None or since_spec is None or until_spec is None:
        return None, REASON_INVALID_PARAMS
    if since_spec.min is None or since_spec.max is None:
        return None, REASON_INVALID_PARAMS
    if until_spec.min is None or until_spec.max is None:
        return None, REASON_INVALID_PARAMS
    if minutes_spec.min is None or minutes_spec.max is None:
        return None, REASON_INVALID_PARAMS
    if at_spec is not None and (at_spec.min is None or at_spec.max is None):
        return None, REASON_INVALID_PARAMS

    minutes_present = "minutes" in raw
    since_present = "since_utc" in raw
    until_present = "until_utc" in raw
    at_present = "at_ms" in raw

    if at_present:
        # 与时间窗参数（含 lines）互斥；lines 即使有 default 也不得与 at_ms 同用。
        if minutes_present or since_present or until_present or "lines" in raw:
            return None, REASON_INVALID_PARAMS
        if at_spec is None:
            return None, REASON_INVALID_PARAMS
        result = dict(already)
        result.pop("minutes", None)
        result.pop("since_utc", None)
        result.pop("until_utc", None)
        result.pop("lines", None)
        return result, None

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
        result.pop("at_ms", None)
        result["since_utc"] = since_utc
        result["until_utc"] = until_utc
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
        result.pop("at_ms", None)
        return result, None

    return None, REASON_INVALID_PARAMS


def _parse_ms_field(raw: Any) -> int | None:
    """批级十进制字符串或 int → 毫秒 int。"""

    if type(raw) is int:
        return raw
    if type(raw) is str and raw.isdigit():
        try:
            return int(raw)
        except ValueError:
            return None
    return None


def _require_point_object(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict) or not item:
        return None
    if "error" in item and len(item) == 1:
        return None
    return item


def parse_status_history_stdout(
    text: str,
    *,
    mode: str,
    already_truncated: bool,
    max_output_bytes: int,
    lines_requested: int | None,
) -> StatusHistoryWindowSuccess | StatusHistoryAtSuccess | str:
    """解析设备 stdout。失败返回错误码字符串：parse_error / not_found。

    mode: ``window`` 或 ``at``。空 stdout 不得当成功空窗（由调用方先判 exec_failed）。
    """

    if text == "" or text.isspace():
        return "parse_error"

    # 规格：成功 stdout 为一行 JSON + 换行。多余非空行视为残缺。
    lines = text.splitlines()
    nonempty = [line for line in lines if line.strip()]
    if len(nonempty) != 1:
        return "parse_error"
    raw_line = nonempty[0]
    try:
        payload = json.loads(raw_line)
    except json.JSONDecodeError:
        return "parse_error"

    if mode == "at":
        if not isinstance(payload, dict):
            return "parse_error"
        if payload.get("error") == STATUS_NOT_FOUND:
            return "not_found"
        point = _require_point_object(payload)
        if point is None:
            return "parse_error"
        return StatusHistoryAtSuccess(point=point)

    if mode != "window":
        return "parse_error"
    if not isinstance(payload, dict):
        return "parse_error"

    since_utc = _parse_ms_field(payload.get("sinceUtc"))
    until_utc = _parse_ms_field(payload.get("untilUtc"))
    if since_utc is None or until_utc is None:
        return "parse_error"
    if "count" not in payload or type(payload["count"]) is not int:
        return "parse_error"
    if "truncated" not in payload or type(payload["truncated"]) is not bool:
        return "parse_error"
    if "points" not in payload or not isinstance(payload["points"], list):
        return "parse_error"

    count = payload["count"]
    truncated = bool(payload["truncated"]) or already_truncated
    points_raw = payload["points"]
    if count != len(points_raw):
        return "parse_error"

    points: list[dict[str, Any]] = []
    for item in points_raw:
        point = _require_point_object(item)
        if point is None:
            return "parse_error"
        points.append(point)

    # 整点截断：若网关字节上限要求再丢最旧侧整点。
    encoded = (json.dumps(
        {
            "sinceUtc": str(since_utc),
            "untilUtc": str(until_utc),
            "count": len(points),
            "truncated": truncated,
            "points": points,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ) + "\n").encode("utf-8")
    if len(encoded) > max_output_bytes and points:
        while points and len(encoded) > max_output_bytes:
            points = points[1:]
            truncated = True
            body: dict[str, Any] = {
                "sinceUtc": str(since_utc),
                "untilUtc": str(until_utc),
                "count": len(points),
                "truncated": True,
                "points": points,
            }
            encoded = (json.dumps(body, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        count = len(points)

    if lines_requested is not None and len(points) > lines_requested:
        points = points[-lines_requested:]
        truncated = True
        count = len(points)

    next_until_utc: int | None = None
    if truncated:
        next_raw = payload.get("nextUntilUtc")
        next_until_utc = _parse_ms_field(next_raw)
        if next_until_utc is None:
            return "parse_error"
        if not points and already_truncated:
            return "parse_error"

    if truncated and next_until_utc is None:
        return "parse_error"
    if not truncated and "nextUntilUtc" in payload:
        # 未截断却带续查边界：视为残缺契约。
        return "parse_error"

    return StatusHistoryWindowSuccess(
        since_utc=since_utc,
        until_utc=until_utc,
        count=count,
        truncated=truncated,
        points=points,
        next_until_utc=next_until_utc if truncated else None,
    )


def status_history_templates(command: str | tuple[str, ...] | None) -> tuple[str, ...]:
    """取出 status-history 的 CLI 模板列表。"""

    if isinstance(command, str):
        return (command,)
    if isinstance(command, tuple):
        return command
    return ()
