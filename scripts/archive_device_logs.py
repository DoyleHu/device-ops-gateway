#!/usr/bin/env python3
"""调用方：经 MCP 转接取 logs-history / status-history 并落盘（非网关工具）。

本脚本不被常驻网关 import。只调用已登记只读操作，不调用 request_control。
翻页计入网关侧 ssh_reads_per_minute；遇 rate_limited 则等待重试并记入 manifest。

L1：不把 logs-history 全文塞进模型上下文是调用方约定；规格第 10.3 节仍允许
经 MCP 调用并返回 text——本脚本不会、也不能在网关侧关掉该工具。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any, Protocol

from scripts.log_archive import (
    ArchivePathError,
    LogsFetchBundle,
    merge_log_pages,
    minutes_covering_window,
    resolve_half_open_window,
    stdout_report,
    summarize_pagination,
    validate_output_dir,
    write_archive,
)

# 默认翻页与限流等待（仍走网关限流，不绕过）
DEFAULT_LINES = 500
DEFAULT_MAX_PAGES = 40
DEFAULT_RATE_LIMIT_WAIT_S = 8
DEFAULT_RATE_LIMIT_RETRIES = 8
DEFAULT_MARGIN_SECONDS = 60


class ReadDeviceClient(Protocol):
    """只读调用接口；测试可注入假客户端。"""

    async def read_device(
        self,
        device: str,
        operation_id: str,
        params: dict[str, Any],
        *,
        freshness: str | None = None,
    ) -> dict[str, Any]:
        ...


def tool_payload(result: Any) -> Any:
    """从 MCP CallToolResult 取出 JSON 对象或文本。"""

    if getattr(result, "structuredContent", None):
        return result.structuredContent
    if getattr(result, "structured_content", None):
        return result.structured_content
    parts: list[str] = []
    for item in getattr(result, "content", []) or []:
        text = getattr(item, "text", None)
        if text:
            parts.append(text)
    joined = "".join(parts)
    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        return joined


class McpForwardReadClient:
    """经 gateway.mcp_forward stdio 调用 read_device。"""

    def __init__(self, session: Any) -> None:
        self._session = session

    async def read_device(
        self,
        device: str,
        operation_id: str,
        params: dict[str, Any],
        *,
        freshness: str | None = None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {
            "device": device,
            "operation_id": operation_id,
            "params": params,
        }
        if freshness is not None:
            args["freshness"] = freshness
        # 只允许只读工具名；禁止误调 request_control
        if operation_id in {"request_control", "get_control_request"}:
            raise RuntimeError("本脚本禁止调用控制类操作")
        result = await asyncio.wait_for(
            self._session.call_tool("read_device", args),
            timeout=180,
        )
        payload = tool_payload(result)
        if not isinstance(payload, dict):
            return {"error": "bad_result", "raw_type": type(payload).__name__}
        return payload


async def call_with_rate_limit(
    client: ReadDeviceClient,
    device: str,
    operation_id: str,
    params: dict[str, Any],
    *,
    freshness: str | None = None,
    waits: list[dict[str, Any]],
    rate_limit_wait_s: float = DEFAULT_RATE_LIMIT_WAIT_S,
    rate_limit_retries: int = DEFAULT_RATE_LIMIT_RETRIES,
) -> dict[str, Any]:
    """遇 rate_limited 等待后重试；不绕过额度。"""

    last: dict[str, Any] = {}
    for attempt in range(1, rate_limit_retries + 1):
        last = await client.read_device(device, operation_id, params, freshness=freshness)
        err = last.get("error")
        if err in {"rate_limited", "too_many_requests", "busy"}:
            wait = rate_limit_wait_s * attempt
            waits.append({"attempt": attempt, "error": err, "wait_s": wait})
            await asyncio.sleep(wait)
            continue
        return last
    return last


async def paginate_logs_history(
    client: ReadDeviceClient,
    *,
    device: str,
    log_id: str,
    since_utc: int,
    until_utc: int,
    lines: int = DEFAULT_LINES,
    max_pages: int = DEFAULT_MAX_PAGES,
    page_pause_s: float = 1.0,
    rate_limit_wait_s: float = DEFAULT_RATE_LIMIT_WAIT_S,
    rate_limit_retries: int = DEFAULT_RATE_LIMIT_RETRIES,
) -> LogsFetchBundle:
    """按 truncated / next_until_utc 向前翻页，直到取完或达上限。"""

    pages: list[dict[str, Any]] = []
    page_texts: list[str] = []
    waits: list[dict[str, Any]] = []
    current_until = int(until_utc)
    seen_until: set[int] = set()

    for page_no in range(1, max_pages + 1):
        if current_until in seen_until:
            stop = "repeated_until"
            bundle_pages = pages
            complete, _ = summarize_pagination(bundle_pages, since_utc=since_utc, max_pages=max_pages)
            return LogsFetchBundle(
                log_id=log_id,
                text=merge_log_pages(page_texts),
                pages=pages,
                complete=False,
                stop_reason=stop,
                rate_limit_waits=waits,
            )
        seen_until.add(current_until)
        params = {
            "log_id": log_id,
            "since_utc": int(since_utc),
            "until_utc": int(current_until),
            "lines": int(lines),
        }
        body = await call_with_rate_limit(
            client,
            device,
            "logs-history",
            params,
            freshness="live",
            waits=waits,
            rate_limit_wait_s=rate_limit_wait_s,
            rate_limit_retries=rate_limit_retries,
        )
        page_info: dict[str, Any] = {
            "page": page_no,
            "until_utc_requested": current_until,
            "error": body.get("error"),
            "lines_returned": body.get("lines_returned"),
            "truncated": body.get("truncated"),
            "next_until_utc": body.get("next_until_utc"),
            "since_utc": body.get("since_utc"),
            "until_utc": body.get("until_utc"),
            "coverage": body.get("coverage"),
        }
        pages.append(page_info)
        if body.get("error"):
            complete, stop = summarize_pagination(pages, since_utc=since_utc, max_pages=max_pages)
            return LogsFetchBundle(
                log_id=log_id,
                text=merge_log_pages(page_texts),
                pages=pages,
                complete=False,
                stop_reason=stop,
                rate_limit_waits=waits,
            )
        text = body.get("text") or ""
        if isinstance(text, str):
            page_texts.append(text)
            page_info["raw_line_count"] = len([ln for ln in text.splitlines() if ln])
        truncated = bool(body.get("truncated"))
        next_until = body.get("next_until_utc")
        if not truncated:
            break
        if next_until is None:
            break
        if int(next_until) <= int(since_utc):
            break
        current_until = int(next_until)
        await asyncio.sleep(page_pause_s)

    complete, stop = summarize_pagination(pages, since_utc=since_utc, max_pages=max_pages)
    return LogsFetchBundle(
        log_id=log_id,
        text=merge_log_pages(page_texts),
        pages=pages,
        complete=complete,
        stop_reason=stop,
        rate_limit_waits=waits,
    )


async def fetch_and_write(
    client: ReadDeviceClient,
    *,
    device: str,
    output_dir: Path,
    since_utc_ms: int,
    until_utc_ms: int,
    include_observer: bool = False,
    lines: int = DEFAULT_LINES,
    max_pages: int = DEFAULT_MAX_PAGES,
    status_history_max_minutes: int = 24 * 60,
    now_s: int | None = None,
) -> tuple[dict[str, Any], str]:
    """拉取并落盘。返回 (manifest, extract_text)。"""

    now = int(time.time()) if now_s is None else int(now_s)
    minutes = minutes_covering_window(
        since_utc_ms=since_utc_ms,
        now_s=now,
        max_minutes=status_history_max_minutes,
    )
    status_waits: list[dict[str, Any]] = []
    status_body = await call_with_rate_limit(
        client,
        device,
        "status-history",
        {"minutes": minutes},
        waits=status_waits,
    )
    if status_body.get("error"):
        # 仍写入说明性空结构，complete=false
        status_body = {
            "operation_id": "status-history",
            "points": [],
            "downsampled": False,
            "total_points": 0,
            "returned_points": 0,
            "truncated": True,
            "error": status_body.get("error"),
        }

    process = await paginate_logs_history(
        client,
        device=device,
        log_id="process",
        since_utc=since_utc_ms,
        until_utc=until_utc_ms,
        lines=lines,
        max_pages=max_pages,
    )
    process_meta = {
        "complete": process.complete,
        "stop_reason": process.stop_reason,
        "pages": process.pages,
        "rate_limit_waits": process.rate_limit_waits,
        "line_count": len(process.text.splitlines()),
    }

    observer_text = None
    observer_meta = None
    if include_observer:
        observer = await paginate_logs_history(
            client,
            device=device,
            log_id="observer",
            since_utc=since_utc_ms,
            until_utc=until_utc_ms,
            lines=lines,
            max_pages=max_pages,
        )
        observer_text = observer.text
        observer_meta = {
            "complete": observer.complete,
            "stop_reason": observer.stop_reason,
            "pages": observer.pages,
            "rate_limit_waits": observer.rate_limit_waits,
            "line_count": len(observer.text.splitlines()),
        }

    # 若 status 调用失败，强制 truncated 以让 complete=false
    if "error" in status_body and status_body.get("error"):
        status_body = dict(status_body)
        status_body["truncated"] = True

    manifest = write_archive(
        output_dir,
        device=device,
        since_utc_ms=since_utc_ms,
        until_utc_ms=until_utc_ms,
        process_text=process.text,
        process_meta=process_meta,
        status_body=status_body,
        observer_text=observer_text,
        observer_meta=observer_meta,
    )
    if status_waits:
        manifest["status_history_rate_limit_waits"] = status_waits
        (output_dir / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    extract_text = (output_dir / "extract.txt").read_text(encoding="utf-8")
    return manifest, extract_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="archive_device_logs",
        description=(
            "调用方落盘脚本：经 MCP 转接取只读 logs-history / status-history，"
            "写入单时间窗存档与 extract.txt。不是网关 MCP 工具。"
        ),
    )
    parser.add_argument("--device", required=True, help="设备 alias")
    parser.add_argument(
        "--output-dir",
        required=True,
        help="存档目录：必须是工作区与 data_dir 之外的绝对路径",
    )
    parser.add_argument("--config-dir", required=True, help="网关配置目录（绝对路径，工作区外）")
    parser.add_argument("--workspace-root", required=True, help="Agent 工作区根（绝对路径）")
    parser.add_argument(
        "--forward-python",
        default=sys.executable,
        help="用于启动 gateway.mcp_forward 的 Python（默认当前解释器）",
    )
    parser.add_argument("--since-utc-ms", type=int, default=None)
    parser.add_argument("--until-utc-ms", type=int, default=None)
    parser.add_argument("--event-utc-ms", type=int, default=None)
    parser.add_argument(
        "--event-local",
        default=None,
        help="事件本地时间，如 2026-12-07T16:12:34（默认按 Asia/Shanghai 解释）",
    )
    parser.add_argument("--margin-seconds", type=int, default=DEFAULT_MARGIN_SECONDS)
    parser.add_argument("--timezone", default="Asia/Shanghai")
    parser.add_argument(
        "--include-observer",
        action="store_true",
        help="额外拉取 observer；默认只拉 process + status-history",
    )
    parser.add_argument("--lines", type=int, default=DEFAULT_LINES)
    parser.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES)
    parser.add_argument(
        "--status-history-max-minutes",
        type=int,
        default=24 * 60,
        help="status-history minutes 上限（通常等于 status_history_hours*60）",
    )
    return parser


async def _run_with_forward(args: argparse.Namespace) -> int:
    # 延迟导入：仅 CLI 路径需要 mcp / gateway
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    from gateway.catalog import load_config
    from gateway.paths import configure_workspace_root, repository_root

    configure_workspace_root(args.workspace_root, use_env=False)
    loaded = load_config(args.config_dir)
    data_dir = loaded.gateway.data_dir
    try:
        output_dir = validate_output_dir(
            args.output_dir,
            workspace_roots=[args.workspace_root],
            data_dir=data_dir,
            repository_root=repository_root(),
        )
    except ArchivePathError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    since_utc_ms, until_utc_ms = resolve_half_open_window(
        since_utc_ms=args.since_utc_ms,
        until_utc_ms=args.until_utc_ms,
        event_utc_ms=args.event_utc_ms,
        event_local=args.event_local,
        margin_seconds=args.margin_seconds,
        tz_name=args.timezone,
    )

    forward_cmd = [
        args.forward_python,
        "-m",
        "gateway.mcp_forward",
        "--config-dir",
        args.config_dir,
        "--workspace-root",
        args.workspace_root,
    ]
    err_path = output_dir / "mcp_forward.stderr.txt"
    output_dir.mkdir(parents=True, exist_ok=True)
    errlog = err_path.open("w", encoding="utf-8")
    params = StdioServerParameters(
        command=forward_cmd[0],
        args=forward_cmd[1:],
        cwd=str(repository_root()),
    )
    try:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write) as session:
                await asyncio.wait_for(session.initialize(), timeout=30)
                client = McpForwardReadClient(session)
                manifest, extract_text = await fetch_and_write(
                    client,
                    device=args.device,
                    output_dir=output_dir,
                    since_utc_ms=since_utc_ms,
                    until_utc_ms=until_utc_ms,
                    include_observer=bool(args.include_observer),
                    lines=args.lines,
                    max_pages=args.max_pages,
                    status_history_max_minutes=args.status_history_max_minutes,
                )
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        errlog.close()

    # stdout：只路径 + 摘录
    sys.stdout.write(
        stdout_report(
            output_dir=output_dir,
            extract_text=extract_text,
            complete=bool(manifest.get("complete")),
        )
    )
    return 0 if manifest.get("complete") else 3


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run_with_forward(args))
    except ArchivePathError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
