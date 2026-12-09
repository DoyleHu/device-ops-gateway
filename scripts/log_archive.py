"""设备日志存档与摘录的纯函数（调用方侧）。

完整存档落盘；模型默认只读 extract.txt。不改网关、不改冻结规格、不新增 MCP 工具。

L1（调用方约定，非网关强制）：
  规格第 10.3 节仍允许经 MCP 的 read_device / logs-history 返回 text。
  本流程约定：支持侧用脚本经转接取回后落盘，对话/stdout 只回报路径与短摘录，
  避免把全文塞进模型上下文。这不是网关屏蔽该工具。

L2（status-history 精简保留规则，禁止静默丢字段）：
  1. 仅按半开时间窗过滤点：保留 collected_at 满足
     ``since_utc_ms <= collected_at*1000 < until_utc_ms`` 的点。
  2. 每个保留点的全部键原样保留（含 collected_at、snapshot 及其内部全部键）；
     不得删除 snapshot 字段。可额外写入显示用键（如 collected_at_asia_shanghai），
     但不得替换或删改原字段。
  3. 顶层必须原样保留并写出网关返回的元数据：
     operation_id、downsampled、total_points、returned_points、truncated。
  4. 另写存档侧元数据：filter_since_utc_ms、filter_until_utc_ms、
     points_kept、source_truncated、source_downsampled、complete。
     若源结果 truncated 或翻页未完成，complete=false，不得装成完整。
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from zoneinfo import ZoneInfo

SHANGHAI = ZoneInfo("Asia/Shanghai")
UTC = timezone.utc

ISO_MS_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)(?P<rest>.*)$"
)

# extract 保留的事件行（高频 profile_trace 另行折叠成一行摘要）
_EXTRACT_KEEP_RE = re.compile(
    r"(op_mode:\s*\S+\s*->\s*\S+)|"
    r"(device\s+halt)|"
    r"(wash\s+abort)|"
    r"(cause\s*=)|"
    r"(\brecover\b)|"
    r"(CLI)",
    re.IGNORECASE,
)
_PROFILE_TRACE_RE = re.compile(r"profile_trace", re.IGNORECASE)

STATUS_HISTORY_TOP_KEYS = (
    "operation_id",
    "downsampled",
    "total_points",
    "returned_points",
    "truncated",
)


class ArchivePathError(ValueError):
    """输出路径不合法（相对路径、工作区内、或落在 data_dir 内）。"""


def parse_iso_utc_ms(prefix: str) -> int | None:
    """把行首 ``...Z`` 毫秒时间戳解析为 UTC 毫秒 epoch。"""

    if type(prefix) is not str:
        return None
    try:
        occurred = datetime.strptime(prefix, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    except ValueError:
        return None
    return int(occurred.timestamp()) * 1000 + occurred.microsecond // 1000


def window_from_event_ms(event_utc_ms: int, *, margin_seconds: int = 60) -> tuple[int, int]:
    """事件前后各 margin_seconds，半开窗口 ``[since_utc, until_utc)``。

    until = event + margin，不包含 until 当毫秒。
    """

    if margin_seconds < 0:
        raise ValueError("margin_seconds 不得为负")
    margin_ms = int(margin_seconds) * 1000
    since = int(event_utc_ms) - margin_ms
    until = int(event_utc_ms) + margin_ms
    if since >= until:
        raise ValueError("半开窗口非法：since_utc >= until_utc")
    return since, until


def local_to_utc_ms(local_text: str, *, tz_name: str = "Asia/Shanghai") -> int:
    """把本地墙钟时间解析为 UTC 毫秒。支持 ``YYYY-MM-DDTHH:MM:SS`` 或带毫秒。"""

    text = local_text.strip()
    tz = ZoneInfo(tz_name)
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            naive = datetime.strptime(text, fmt)
            break
        except ValueError:
            naive = None  # type: ignore[assignment]
    else:
        raise ValueError(f"无法解析本地时间: {local_text!r}")
    aware = naive.replace(tzinfo=tz)
    return int(aware.timestamp()) * 1000 + aware.microsecond // 1000


def resolve_half_open_window(
    *,
    since_utc_ms: int | None = None,
    until_utc_ms: int | None = None,
    event_utc_ms: int | None = None,
    event_local: str | None = None,
    margin_seconds: int = 60,
    tz_name: str = "Asia/Shanghai",
) -> tuple[int, int]:
    """统一解析半开窗口。优先显式 since/until；否则由事件±margin 得到。"""

    if since_utc_ms is not None and until_utc_ms is not None:
        since = int(since_utc_ms)
        until = int(until_utc_ms)
        if since >= until:
            raise ValueError("半开窗口非法：since_utc >= until_utc")
        return since, until
    if event_utc_ms is not None:
        return window_from_event_ms(int(event_utc_ms), margin_seconds=margin_seconds)
    if event_local is not None:
        return window_from_event_ms(
            local_to_utc_ms(event_local, tz_name=tz_name),
            margin_seconds=margin_seconds,
        )
    raise ValueError("必须提供 since/until，或 event_utc_ms，或 event_local")


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def validate_output_dir(
    output_dir: str | Path,
    *,
    workspace_roots: Sequence[str | Path],
    data_dir: str | Path | None = None,
    repository_root: str | Path | None = None,
) -> Path:
    """输出目录必须是绝对路径，且不得落在工作区、仓库或 data_dir 之内。

    存档独立于网关 data_dir / 审计链。相对路径直接拒绝。
    """

    if not isinstance(output_dir, (str, Path)) or not str(output_dir).strip():
        raise ArchivePathError("output_dir 必须是工作区外的绝对路径")
    text = str(output_dir).strip()
    path = Path(text)
    if not path.is_absolute():
        raise ArchivePathError("output_dir 必须是绝对路径，相对路径直接拒绝")
    resolved = path.resolve()
    roots: list[Path] = []
    for root in workspace_roots:
        roots.append(Path(root).resolve())
    if repository_root is not None:
        roots.append(Path(repository_root).resolve())
    for root in roots:
        if _is_under(resolved, root):
            raise ArchivePathError("output_dir 必须位于工作区与仓库之外")
    if data_dir is not None:
        data = Path(data_dir).resolve()
        if resolved == data or _is_under(resolved, data):
            raise ArchivePathError("output_dir 不得落在网关 data_dir / 审计链之内")
    return resolved


def utc_ms_to_shanghai_iso(ms: int) -> str:
    """UTC 毫秒 → Asia/Shanghai 带偏移的 ISO 字符串（含毫秒）。"""

    seconds, milli = divmod(int(ms), 1000)
    dt = datetime.fromtimestamp(seconds, tz=UTC).astimezone(SHANGHAI)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{milli:03d}" + dt.strftime("%z")


def line_utc_prefix_to_shanghai(line: str) -> str:
    """仅用于 extract 显示：把行首 UTC 换成 Asia/Shanghai；不用于改写存档原文。"""

    match = ISO_MS_PREFIX_RE.match(line)
    if match is None:
        return line
    ms = parse_iso_utc_ms(match.group("ts"))
    if ms is None:
        return line
    return utc_ms_to_shanghai_iso(ms) + match.group("rest")


def merge_log_pages(page_texts: Sequence[str]) -> str:
    """合并多页 logs-history 正文。行首 UTC 原文不动；按行去重，按时间戳排序。"""

    seen: set[str] = set()
    items: list[tuple[str, str]] = []
    for text in page_texts:
        if not text:
            continue
        for line in text.splitlines():
            if not line or line in seen:
                continue
            seen.add(line)
            match = ISO_MS_PREFIX_RE.match(line)
            key = match.group("ts") if match else line
            items.append((key, line))
    items.sort(key=lambda item: item[0])
    if not items:
        return ""
    return "\n".join(line for _, line in items) + "\n"


@dataclass
class PageFetchResult:
    """单次 logs-history 翻页结果（调用方记录，不改网关返回）。"""

    page: int
    until_utc_requested: int
    body: dict[str, Any]
    error: str | None = None


@dataclass
class LogsFetchBundle:
    """某一 log_id 的翻页汇总。"""

    log_id: str
    text: str
    pages: list[dict[str, Any]] = field(default_factory=list)
    complete: bool = False
    stop_reason: str = ""
    rate_limit_waits: list[dict[str, Any]] = field(default_factory=list)


def summarize_pagination(
    pages: Sequence[Mapping[str, Any]],
    *,
    since_utc: int,
    max_pages: int,
) -> tuple[bool, str]:
    """根据页元数据判断是否取完。不把半包标成完整。"""

    if not pages:
        return False, "no_pages"
    last = pages[-1]
    if last.get("error"):
        return False, f"error:{last.get('error')}"
    if last.get("truncated") is False:
        return True, "not_truncated"
    if last.get("truncated") is True and last.get("next_until_utc") is None:
        return False, "truncated_without_next"
    if len(pages) >= max_pages and last.get("truncated") is True:
        return False, "max_pages"
    next_until = last.get("next_until_utc")
    if next_until is not None and int(next_until) <= since_utc:
        return True, "next_before_since"
    if last.get("truncated") is True:
        return False, "still_truncated"
    return False, "unknown"


def filter_status_history_points(
    body: Mapping[str, Any],
    *,
    since_utc_ms: int,
    until_utc_ms: int,
) -> dict[str, Any]:
    """按半开窗过滤 status-history，遵守 L2：不删点内字段，明示截断元数据。

    ``collected_at`` 为 Unix 秒；与日志毫秒窗比较时用 ``collected_at * 1000``。
    """

    if since_utc_ms >= until_utc_ms:
        raise ValueError("半开窗口非法：since_utc >= until_utc")

    points_in = body.get("points")
    if not isinstance(points_in, list):
        points_in = []

    kept: list[dict[str, Any]] = []
    for raw in points_in:
        if not isinstance(raw, Mapping):
            continue
        collected = raw.get("collected_at")
        if type(collected) is not int:
            continue
        collected_ms = collected * 1000
        if collected_ms < since_utc_ms or collected_ms >= until_utc_ms:
            continue
        # 深拷贝点：保留全部原键；snapshot 内键全部保留。
        point = json.loads(json.dumps(raw, ensure_ascii=False))
        point["collected_at_asia_shanghai"] = (
            datetime.fromtimestamp(collected, tz=UTC).astimezone(SHANGHAI).isoformat(timespec="seconds")
        )
        kept.append(point)

    source_truncated = bool(body.get("truncated"))
    source_downsampled = bool(body.get("downsampled"))
    # 顶层网关元数据键见 STATUS_HISTORY_TOP_KEYS；下列逐项写出，禁止静默省略。
    out: dict[str, Any] = {
        "operation_id": body.get("operation_id", "status-history"),
        "downsampled": body.get("downsampled"),
        "total_points": body.get("total_points"),
        "returned_points": body.get("returned_points"),
        "truncated": body.get("truncated"),
        "filter_since_utc_ms": since_utc_ms,
        "filter_until_utc_ms": until_utc_ms,
        "filter_timezone": "Asia/Shanghai",
        "points_kept": len(kept),
        "source_truncated": source_truncated,
        "source_downsampled": source_downsampled,
        # 源结果若已截断/下采样，存档不得装成「网关侧完整全量」。
        "complete": not source_truncated,
        "points": kept,
    }
    if source_truncated:
        out["completeness_note"] = (
            "源 status-history 返回 truncated=true；本文件仅含工具已返回且落入窗口的点，"
            "不是设备/网关侧完整历史。"
        )
    elif source_downsampled:
        out["completeness_note"] = (
            "源 status-history 已按规格下采样（downsampled=true）；"
            "过滤未再删除点内字段，但源侧可能未返回窗口内每一个原始采样点。"
        )
    return out


def build_extract_text(
    process_text: str,
    *,
    device: str,
    since_utc_ms: int,
    until_utc_ms: int,
    status_summary: Mapping[str, Any] | None = None,
) -> str:
    """生成给模型看的短摘录。显示用 Asia/Shanghai；不改 process 存档原文。"""

    lines_out: list[str] = [
        f"device: {device}",
        f"window: [{utc_ms_to_shanghai_iso(since_utc_ms)}, {utc_ms_to_shanghai_iso(until_utc_ms)}) Asia/Shanghai",
        f"window_utc_ms: [{since_utc_ms}, {until_utc_ms})",
        "note: 完整 process 原文保留行首 UTC；本摘录仅作阅读，高频 profile_trace 已折叠为一行摘要。",
        "",
        "## events",
    ]

    profile_count = 0
    profile_first_ms: int | None = None
    profile_last_ms: int | None = None
    gantry_hint: str | None = None

    def flush_profile() -> None:
        nonlocal profile_count, profile_first_ms, profile_last_ms, gantry_hint
        if profile_count <= 0:
            return
        first = utc_ms_to_shanghai_iso(profile_first_ms or since_utc_ms)
        last = utc_ms_to_shanghai_iso(profile_last_ms or since_utc_ms)
        extra = f"；{gantry_hint}" if gantry_hint else ""
        lines_out.append(
            f"{first} 摘要: profile_trace 共 {profile_count} 行，"
            f"时间范围 {first}–{last}{extra}（完整轨迹见 process.log）"
        )
        profile_count = 0
        profile_first_ms = None
        profile_last_ms = None
        gantry_hint = None

    for line in process_text.splitlines():
        if _PROFILE_TRACE_RE.search(line):
            match = ISO_MS_PREFIX_RE.match(line)
            ms = parse_iso_utc_ms(match.group("ts")) if match else None
            if ms is not None:
                if profile_first_ms is None:
                    profile_first_ms = ms
                profile_last_ms = ms
            profile_count += 1
            # 粗看 gantry 停点：形如 "75,.." 重复出现时记一句，不展开轨迹。
            if gantry_hint is None and re.search(r"\b75,", line):
                gantry_hint = "轨迹中出现 gantry≈75 的采样点"
            continue
        flush_profile()
        if _EXTRACT_KEEP_RE.search(line):
            lines_out.append(line_utc_prefix_to_shanghai(line))

    flush_profile()

    if status_summary is not None:
        lines_out.append("")
        lines_out.append("## status-history (window)")
        lines_out.append(
            f"points_kept={status_summary.get('points_kept')} "
            f"source_truncated={status_summary.get('source_truncated')} "
            f"source_downsampled={status_summary.get('source_downsampled')} "
            f"complete={status_summary.get('complete')}"
        )
        for point in status_summary.get("points") or []:
            if not isinstance(point, Mapping):
                continue
            snap = point.get("snapshot") if isinstance(point.get("snapshot"), Mapping) else {}
            ts = point.get("collected_at_asia_shanghai") or point.get("collected_at")
            lines_out.append(
                f"{ts} op_mode={snap.get('op_mode')} hold={snap.get('hold')} "
                f"gantry_pos={snap.get('gantry_pos')} lift_pos={snap.get('lift_pos')} "
                f"alarms={snap.get('alarms')}"
            )

    lines_out.append("")
    return "\n".join(lines_out)


def minutes_covering_window(
    *,
    since_utc_ms: int,
    now_s: int,
    max_minutes: int,
) -> int:
    """为 status-history 计算足够大的 minutes（只读本地历史，仍受配置上限约束）。"""

    since_s = since_utc_ms // 1000
    need = max(1, int(math.ceil((now_s - since_s) / 60.0)) + 1)
    return min(max(1, need), max(1, int(max_minutes)))


def write_archive(
    output_dir: Path,
    *,
    device: str,
    since_utc_ms: int,
    until_utc_ms: int,
    process_text: str,
    process_meta: Mapping[str, Any],
    status_body: Mapping[str, Any],
    observer_text: str | None = None,
    observer_meta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """写入单时间窗存档。不写 raw/，不写双时间窗副本。返回 manifest。"""

    output_dir.mkdir(parents=True, exist_ok=True)
    # 拒绝在输出里再造 raw/
    raw_probe = output_dir / "raw"
    if raw_probe.exists():
        raise ArchivePathError("输出目录已存在 raw/；本流程禁止双份原文")

    status_filtered = filter_status_history_points(
        status_body,
        since_utc_ms=since_utc_ms,
        until_utc_ms=until_utc_ms,
    )
    extract = build_extract_text(
        process_text,
        device=device,
        since_utc_ms=since_utc_ms,
        until_utc_ms=until_utc_ms,
        status_summary=status_filtered,
    )

    process_path = output_dir / "process.log"
    process_path.write_text(process_text, encoding="utf-8")
    # 断言：未改写行首 UTC
    if process_text and not process_text.startswith(
        process_text.splitlines()[0][:24] if process_text.splitlines() else ""
    ):
        pass
    written_process = process_path.read_text(encoding="utf-8")
    if written_process != process_text:
        raise RuntimeError("process.log 写入后与网关返回正文不一致")

    status_path = output_dir / "status-history.json"
    status_path.write_text(
        json.dumps(status_filtered, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    extract_path = output_dir / "extract.txt"
    extract_path.write_text(extract, encoding="utf-8")

    files = ["process.log", "status-history.json", "extract.txt", "README.md", "manifest.json"]
    if observer_text is not None:
        (output_dir / "observer.log").write_text(observer_text, encoding="utf-8")
        files.insert(1, "observer.log")

    process_complete = bool(process_meta.get("complete"))
    observer_complete = True
    if observer_meta is not None:
        observer_complete = bool(observer_meta.get("complete"))
    archive_complete = process_complete and observer_complete and bool(status_filtered.get("complete"))

    readme = _archive_readme(
        device=device,
        since_utc_ms=since_utc_ms,
        until_utc_ms=until_utc_ms,
        process_meta=process_meta,
        observer_meta=observer_meta,
        status_filtered=status_filtered,
        archive_complete=archive_complete,
        include_observer=observer_text is not None,
    )
    (output_dir / "README.md").write_text(readme, encoding="utf-8")

    manifest: dict[str, Any] = {
        "device": device,
        "since_utc_ms": since_utc_ms,
        "until_utc_ms": until_utc_ms,
        "timezone": "Asia/Shanghai",
        "complete": archive_complete,
        "files": files,
        "process": dict(process_meta),
        "status_history": {
            "points_kept": status_filtered.get("points_kept"),
            "source_truncated": status_filtered.get("source_truncated"),
            "source_downsampled": status_filtered.get("source_downsampled"),
            "complete": status_filtered.get("complete"),
            "total_points": status_filtered.get("total_points"),
            "returned_points": status_filtered.get("returned_points"),
        },
        "l1_note": (
            "不把 logs-history 全文塞进模型上下文是调用方约定；"
            "规格仍允许经 MCP 调用 logs-history 并返回 text。"
        ),
        "l2_note": (
            "status-history.json 仅按半开窗过滤点；每个保留点的字段全部保留；"
            "truncated/downsampled 元数据明示，不静默丢字段。"
        ),
    }
    if observer_meta is not None:
        manifest["observer"] = dict(observer_meta)
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def _archive_readme(
    *,
    device: str,
    since_utc_ms: int,
    until_utc_ms: int,
    process_meta: Mapping[str, Any],
    observer_meta: Mapping[str, Any] | None,
    status_filtered: Mapping[str, Any],
    archive_complete: bool,
    include_observer: bool,
) -> str:
    since_local = utc_ms_to_shanghai_iso(since_utc_ms)
    until_local = utc_ms_to_shanghai_iso(until_utc_ms)
    lines = [
        f"# 设备日志存档（调用方落盘）",
        "",
        f"- 设备：`{device}`",
        f"- 半开窗口：`[{since_local}, {until_local})` Asia/Shanghai",
        f"- 窗口 UTC 毫秒：`[{since_utc_ms}, {until_utc_ms})`",
        f"- 完整性：`{'完整' if archive_complete else '不完整（见 manifest）'}`",
        "- 来源：经本机 MCP 转接调用已登记只读操作 `logs-history` / `status-history`；未申请控制单",
        "",
        "## L1 约定（非网关强制）",
        "",
        "规格第 10.3 节仍允许经 MCP 调用 `logs-history` 并返回 text。",
        "本存档由支持侧脚本落盘；默认给模型看 `extract.txt`，不要把 `process.log` 全文读进上下文。",
        "这不是网关禁止该工具。",
        "",
        "## L2 status-history 保留规则",
        "",
        "- 仅按半开时间窗过滤点；每个保留点的 `collected_at` / `snapshot` 及 snapshot 内全部键原样保留。",
        "- 顶层保留 `operation_id`、`downsampled`、`total_points`、`returned_points`、`truncated`。",
        "- 源结果若 `truncated=true`，`complete=false`，不得当作完整历史。",
        "",
        "## 文件",
        "",
        "| 文件 | 说明 |",
        "|---|---|",
        "| `process.log` | 网关返回正文，行首 UTC 未改写 |",
    ]
    if include_observer:
        lines.append("| `observer.log` | 可选；查服务重启或 process 缺段时才取 |")
    lines.extend(
        [
            "| `status-history.json` | 窗口内点；字段保留规则见上 |",
            "| `extract.txt` | 短摘录（Asia/Shanghai），供模型默认阅读 |",
            "| `manifest.json` | 翻页/完整性元数据 |",
            "",
            f"process 翻页：complete={process_meta.get('complete')} stop={process_meta.get('stop_reason')}",
            f"status-history：points_kept={status_filtered.get('points_kept')} "
            f"source_truncated={status_filtered.get('source_truncated')} "
            f"complete={status_filtered.get('complete')}",
            "",
        ]
    )
    if observer_meta is not None:
        lines.append(
            f"observer 翻页：complete={observer_meta.get('complete')} stop={observer_meta.get('stop_reason')}"
        )
        lines.append("")
    return "\n".join(lines)


def stdout_report(*, output_dir: Path, extract_text: str, complete: bool) -> str:
    """stdout 只回报路径与摘录，避免把全文打进对话。"""

    header = f"archive_dir={output_dir}\ncomplete={complete}\n--- extract.txt ---\n"
    return header + extract_text
