"""调用方日志存档脚本测试：半开窗、UTC 行首、L2 字段保留、翻页、路径拒绝。

不接真机、不读真实密钥；只用临时目录与假数据。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from scripts.archive_device_logs import fetch_and_write, paginate_logs_history
from scripts.log_archive import (
    ArchivePathError,
    build_extract_text,
    filter_status_history_points,
    line_utc_prefix_to_shanghai,
    merge_log_pages,
    resolve_half_open_window,
    summarize_pagination,
    validate_output_dir,
    window_from_event_ms,
    write_archive,
)


def test_half_open_window_from_event_boundaries() -> None:
    event = 1_700_000_000_000
    since, until = window_from_event_ms(event, margin_seconds=60)
    assert since == event - 60_000
    assert until == event + 60_000
    # 半开：until 本身不在窗内语义由调用方按 [since, until) 使用
    assert since < event < until
    with pytest.raises(ValueError):
        resolve_half_open_window(since_utc_ms=10, until_utc_ms=10)


def test_half_open_window_from_event_local_shanghai() -> None:
    from scripts.log_archive import local_to_utc_ms

    since, until = resolve_half_open_window(
        event_local="2026-12-07T16:12:34",
        margin_seconds=60,
        tz_name="Asia/Shanghai",
    )
    event = local_to_utc_ms("2026-12-07T16:12:34", tz_name="Asia/Shanghai")
    assert (since, until) == (event - 60_000, event + 60_000)
    # 2026-12-07 16:12:34 +08 = 08:12:34Z
    assert event == 1_796_631_154_000


def test_process_archive_preserves_utc_line_prefix(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    workspace = tmp_path / "ws"
    data = tmp_path / "data"
    out = tmp_path / "out"
    for p in (repo, workspace, data, out):
        p.mkdir()

    line = "2026-12-07T08:12:34.698Z 2026/12/07 16:12:34.698 [I] op_mode: ACTIVE -> STOPPED\n"
    process_text = line + "2026-12-07T08:12:35.000Z note\n"
    status_body = {
        "operation_id": "status-history",
        "downsampled": False,
        "total_points": 1,
        "returned_points": 1,
        "truncated": False,
        "points": [
            {
                "collected_at": 1_796_631_154,  # within window around line time
                "snapshot": {"op_mode": "STOPPED", "gantry_pos": 75, "extra_keep": 1},
            }
        ],
    }
    # event around 08:12:34Z
    since = 1_796_631_094_000
    until = 1_796_631_214_000
    # Fix collected_at to fall in window: since/1000 <= c < until/1000
    status_body["points"][0]["collected_at"] = since // 1000 + 10

    write_archive(
        out,
        device="dev-a",
        since_utc_ms=since,
        until_utc_ms=until,
        process_text=process_text,
        process_meta={"complete": True, "stop_reason": "not_truncated"},
        status_body=status_body,
    )
    written = (out / "process.log").read_text(encoding="utf-8")
    assert written == process_text
    assert written.splitlines()[0].startswith("2026-12-07T08:12:34.698Z")
    assert "raw" not in {p.name for p in out.iterdir()}
    # extract 用上海时间，不得回头改 process
    extract = (out / "extract.txt").read_text(encoding="utf-8")
    assert "2026-12-07T16:12:34.698+0800" in extract or "2026-12-07T16:12:34.698+08:00" in extract
    assert (out / "process.log").read_text(encoding="utf-8").startswith("2026-12-07T08:12:34.698Z")


def test_status_history_keeps_all_snapshot_keys_and_flags_truncated() -> None:
    since = 1_000_000_000_000
    until = 1_000_000_120_000
    body = {
        "operation_id": "status-history",
        "downsampled": True,
        "total_points": 100,
        "returned_points": 3,
        "truncated": True,
        "points": [
            {
                "collected_at": since // 1000 + 1,
                "snapshot": {"op_mode": "ACTIVE", "gantry_pos": 10, "lift_pos": 2, "diag": {"a": 1}},
                "unexpected_top": "keep-me",
            },
            {
                "collected_at": until // 1000,  # == until → 半开窗外，应丢点而非删字段
                "snapshot": {"op_mode": "STOPPED"},
            },
            {
                "collected_at": since // 1000 - 1,  # 窗外
                "snapshot": {"op_mode": "STOPPED"},
            },
        ],
    }
    filtered = filter_status_history_points(body, since_utc_ms=since, until_utc_ms=until)
    assert filtered["truncated"] is True
    assert filtered["downsampled"] is True
    assert filtered["total_points"] == 100
    assert filtered["returned_points"] == 3
    assert filtered["source_truncated"] is True
    assert filtered["complete"] is False
    assert filtered["points_kept"] == 1
    point = filtered["points"][0]
    assert point["unexpected_top"] == "keep-me"
    assert point["snapshot"]["diag"] == {"a": 1}
    assert point["snapshot"]["gantry_pos"] == 10
    assert "completeness_note" in filtered
    # 边界：until 当秒不纳入
    assert all(p["collected_at"] * 1000 < until for p in filtered["points"])
    assert all(p["collected_at"] * 1000 >= since for p in filtered["points"])


def test_status_history_boundary_includes_since_excludes_until() -> None:
    since = 5_000_000
    until = 5_000_100
    # collected_at seconds: since_ms/1000 = 5000, until_ms/1000 = 5000 (until 5_000_100 → 5000)
    # Use clearer numbers
    since = 5_000_000_000
    until = 5_000_060_000
    body = {
        "operation_id": "status-history",
        "downsampled": False,
        "total_points": 2,
        "returned_points": 2,
        "truncated": False,
        "points": [
            {"collected_at": 5_000_000, "snapshot": {"k": 1}},  # == since → keep
            {"collected_at": 5_000_060, "snapshot": {"k": 2}},  # == until_s → 5_000_060*1000 == until → exclude
        ],
    }
    filtered = filter_status_history_points(body, since_utc_ms=since, until_utc_ms=until)
    assert filtered["points_kept"] == 1
    assert filtered["points"][0]["snapshot"]["k"] == 1
    assert filtered["complete"] is True


def test_reject_relative_and_workspace_and_data_dir_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    repo = tmp_path / "repo"
    data = tmp_path / "data"
    safe = tmp_path / "safe-out"
    nested_ws = workspace / "logs"
    nested_data = data / "archives"
    for p in (workspace, repo, data, safe, nested_ws, nested_data):
        p.mkdir(parents=True, exist_ok=True)

    with pytest.raises(ArchivePathError, match="绝对路径"):
        validate_output_dir("relative/out", workspace_roots=[workspace], data_dir=data, repository_root=repo)

    with pytest.raises(ArchivePathError, match="工作区"):
        validate_output_dir(nested_ws, workspace_roots=[workspace], data_dir=data, repository_root=repo)

    with pytest.raises(ArchivePathError, match="data_dir"):
        validate_output_dir(nested_data, workspace_roots=[workspace], data_dir=data, repository_root=repo)

    with pytest.raises(ArchivePathError, match="工作区"):
        validate_output_dir(repo / "out", workspace_roots=[workspace], data_dir=data, repository_root=repo)

    resolved = validate_output_dir(safe, workspace_roots=[workspace], data_dir=data, repository_root=repo)
    assert resolved == safe.resolve()


def test_merge_pages_does_not_rewrite_utc_prefix() -> None:
    p1 = "2026-12-07T08:12:34.698Z older\n2026-12-07T08:12:40.000Z mid\n"
    p2 = "2026-12-07T08:12:30.000Z oldest\n2026-12-07T08:12:40.000Z mid\n"
    merged = merge_log_pages([p1, p2])
    assert "2026-12-07T08:12:30.000Z oldest" in merged
    assert merged.index("2026-12-07T08:12:30.000Z") < merged.index("2026-12-07T08:12:34.698Z")
    assert merged.count("2026-12-07T08:12:40.000Z mid") == 1


def test_summarize_pagination_truncated_and_complete() -> None:
    pages_ok = [{"truncated": False, "error": None}]
    assert summarize_pagination(pages_ok, since_utc=1, max_pages=10) == (True, "not_truncated")

    pages_bad = [{"truncated": True, "next_until_utc": None, "error": None}]
    complete, reason = summarize_pagination(pages_bad, since_utc=1, max_pages=10)
    assert complete is False
    assert reason == "truncated_without_next"

    pages_max = [{"truncated": True, "next_until_utc": 50, "error": None}] * 3
    complete, reason = summarize_pagination(pages_max, since_utc=1, max_pages=3)
    assert complete is False
    assert reason == "max_pages"


class FakeClient:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def read_device(
        self,
        device: str,
        operation_id: str,
        params: dict[str, Any],
        *,
        freshness: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append((operation_id, dict(params)))
        if operation_id == "request_control":
            raise AssertionError("不得调用 request_control")
        if not self.responses:
            return {"error": "exhausted"}
        return self.responses.pop(0)


@pytest.mark.asyncio
async def test_paginate_handles_truncated_next_until_and_rate_limit() -> None:
    since = 1_000
    until = 5_000
    line_old = "2026-12-07T08:00:01.000Z old"
    line_new = "2026-12-07T08:00:04.000Z new"
    client = FakeClient(
        [
            {"error": "rate_limited"},
            {
                "text": line_new + "\n",
                "truncated": True,
                "next_until_utc": 2_000,
                "lines_returned": 1,
            },
            {
                "text": line_old + "\n" + line_new + "\n",
                "truncated": False,
                "next_until_utc": None,
                "lines_returned": 2,
            },
        ]
    )
    bundle = await paginate_logs_history(
        client,
        device="d",
        log_id="process",
        since_utc=since,
        until_utc=until,
        lines=100,
        max_pages=10,
        page_pause_s=0,
        rate_limit_wait_s=0.01,
        rate_limit_retries=4,
    )
    assert bundle.complete is True
    assert line_old in bundle.text
    assert line_new in bundle.text
    assert bundle.rate_limit_waits
    assert all(c[0] == "logs-history" for c in client.calls)
    # 第二页 until 应为 next_until
    assert client.calls[1][1]["until_utc"] == until
    assert client.calls[2][1]["until_utc"] == 2_000


@pytest.mark.asyncio
async def test_fetch_and_write_single_window_no_raw(tmp_path: Path) -> None:
    out = tmp_path / "archive-out"
    out.mkdir()
    since = 1_700_000_000_000
    until = 1_700_000_120_000
    process_line = "2026-12-07T08:12:34.698Z op_mode: ACTIVE -> STOPPED\n"
    client = FakeClient(
        [
            {
                "operation_id": "status-history",
                "downsampled": False,
                "total_points": 2,
                "returned_points": 2,
                "truncated": False,
                "points": [
                    {
                        "collected_at": since // 1000 + 5,
                        "snapshot": {"op_mode": "STOPPED", "hold": 0, "gantry_pos": 75},
                    }
                ],
            },
            {
                "text": process_line,
                "truncated": False,
                "lines_returned": 1,
            },
        ]
    )
    manifest, extract = await fetch_and_write(
        client,
        device="dev-a",
        output_dir=out,
        since_utc_ms=since,
        until_utc_ms=until,
        include_observer=False,
        now_s=since // 1000 + 10_000,
    )
    assert (out / "process.log").read_text(encoding="utf-8") == process_line
    assert not (out / "raw").exists()
    names = sorted(p.name for p in out.iterdir())
    assert "process.log" in names
    assert "status-history.json" in names
    assert "extract.txt" in names
    assert "1608" not in "".join(names)  # 无双时间窗文件名
    status = json.loads((out / "status-history.json").read_text(encoding="utf-8"))
    assert status["points"][0]["snapshot"]["gantry_pos"] == 75
    assert "op_mode: ACTIVE -> STOPPED" in extract
    assert manifest["complete"] is True
    assert client.calls[0][0] == "status-history"
    assert client.calls[1][0] == "logs-history"


def test_extract_collapses_profile_trace() -> None:
    text = "\n".join(
        [
            "2026-12-07T08:10:55.501Z profile_trace: dir=fwd n=3",
            "2026-12-07T08:10:55.501Z profile_trace: 75,19,1,2",
            "2026-12-07T08:10:55.502Z profile_trace: 75,19,1,2",
            "2026-12-07T08:12:34.698Z op_mode: ACTIVE -> STOPPED",
            "2026-12-07T08:12:34.700Z wash abort cause=5",
        ]
    )
    extract = build_extract_text(
        text,
        device="d",
        since_utc_ms=1,
        until_utc_ms=9_999_999_999_999,
    )
    assert extract.count("profile_trace:") == 0
    assert "profile_trace 共 3 行" in extract
    assert "ACTIVE -> STOPPED" in extract
    assert "cause=5" in extract


def test_line_utc_prefix_to_shanghai_display_only() -> None:
    src = "2026-12-07T08:12:34.698Z hello"
    converted = line_utc_prefix_to_shanghai(src)
    assert converted.startswith("2026-12-07T16:12:34.698")
    assert src.startswith("2026-12-07T08:12:34.698Z")
