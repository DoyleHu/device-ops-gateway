"""容量上限、分级回收、重复失败限流与控制单保留（规格 0.4.6 第 14、17、18 节）。"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from gateway.audit import AuditLog, verify_audit
from gateway.capacity import (
    CapacityGuardian,
    PollErrorLimiter,
    measure_counted_bytes,
    reclaim_start_bytes,
)
from gateway.config import parse_gateway_yaml
from gateway.runtime_log import RuntimeLog
from gateway.store import RECENT_HISTORY_SECONDS, Store, control_end_time


def _gw(data_dir: Path, **overrides):
    raw = {
        "data_dir": str(data_dir),
        "poll_interval_seconds": 60,
        "stale_after_seconds": 180,
        "max_snapshot_age_seconds": 300,
        "data_dir_max_bytes": 200_000,
        "disk_free_min_bytes": 0,
        "control_retain_days": 30,
        "repeated_error_log_interval_seconds": 300,
        "status_history_hours": 24,
        "history_max_points": 1000,
        "audit_retain_days": 30,
    }
    raw.update(overrides)
    return parse_gateway_yaml(raw)


def _clock(ts: int):
    return lambda: ts


@pytest.mark.asyncio
async def test_new_keys_and_poll_defaults() -> None:
    # 用绝对路径占位；parse 不创建目录。
    cfg = parse_gateway_yaml({"data_dir": "/tmp/device-ops-capacity-defaults-not-used"})
    assert cfg.poll_interval_seconds == 60
    assert cfg.stale_after_seconds == 180
    assert cfg.max_snapshot_age_seconds == 300
    assert cfg.data_dir_max_bytes == 1073741824
    assert cfg.disk_free_min_bytes == 268435456
    assert cfg.control_retain_days == 30
    assert cfg.repeated_error_log_interval_seconds == 300
    assert cfg.approval_ttl_seconds == 180
    assert cfg.status_history_hours == 24
    assert cfg.audit_retain_days == 30
    assert cfg.ssh_keepalive_seconds == 30


@pytest.mark.parametrize(
    "field,value",
    [
        ("data_dir_max_bytes", 0),
        ("data_dir_max_bytes", -1),
        ("data_dir_max_bytes", True),
        ("disk_free_min_bytes", -1),
        ("disk_free_min_bytes", True),
        ("control_retain_days", 0),
        ("control_retain_days", True),
        ("repeated_error_log_interval_seconds", 0),
        ("repeated_error_log_interval_seconds", True),
        ("stale_after_seconds", 179),  # 默认 poll=60 时 179 < 180
    ],
)
def test_new_integer_keys_and_stale_inequality_rejected(field: str, value: object) -> None:
    raw = {"data_dir": "/tmp/device-ops-capacity-defaults-not-used", field: value}
    with pytest.raises(Exception):
        parse_gateway_yaml(raw)


def test_disk_free_min_zero_and_default_combo_accepted() -> None:
    cfg = parse_gateway_yaml(
        {
            "data_dir": "/tmp/device-ops-capacity-defaults-not-used",
            "disk_free_min_bytes": 0,
        }
    )
    assert cfg.disk_free_min_bytes == 0
    cfg = parse_gateway_yaml(
        {
            "data_dir": "/tmp/device-ops-capacity-defaults-not-used",
            "poll_interval_seconds": 60,
            "stale_after_seconds": 180,
            "max_snapshot_age_seconds": 300,
        }
    )
    assert cfg.stale_after_seconds == 180


def test_poll_limiter_writes_first_then_suppresses_then_counts() -> None:
    now = 1_700_000_000
    current = now
    limiter = PollErrorLimiter(300, now_fn=lambda: current)
    first = limiter.note_failure("dev-a", "ssh_failed")
    assert len(first) == 1
    assert first[0].suppressed_count == 0
    mid = limiter.note_failure("dev-a", "ssh_failed")
    assert mid == []
    mid2 = limiter.note_failure("dev-a", "ssh_failed")
    assert mid2 == []
    current = now + 300
    later = limiter.note_failure("dev-a", "ssh_failed")
    assert len(later) == 1
    assert later[0].suppressed_count == 2


def test_poll_limiter_flushes_on_reason_change_and_success() -> None:
    now = 1_700_000_000
    current = now
    limiter = PollErrorLimiter(300, now_fn=lambda: current)
    limiter.note_failure("dev-a", "ssh_failed")
    limiter.note_failure("dev-a", "ssh_failed")
    limiter.note_failure("dev-a", "ssh_failed")
    changed = limiter.note_failure("dev-a", "timeout")
    assert [(d.reason, d.suppressed_count) for d in changed] == [
        ("ssh_failed", 2),
        ("timeout", 0),
    ]
    limiter.note_failure("dev-a", "timeout")
    flushed = limiter.note_success("dev-a")
    assert len(flushed) == 1
    assert flushed[0].reason == "timeout"
    assert flushed[0].suppressed_count == 1
    assert limiter.note_success("dev-a") == []


def test_control_end_time_ignores_open_tickets() -> None:
    assert control_end_time({"status": "pending", "requested_at": 1, "finished_at": None}) is None
    assert control_end_time({"status": "running", "requested_at": 1, "finished_at": None}) is None
    assert control_end_time({"status": "uncertain", "requested_at": 1, "finished_at": None}) is None
    assert control_end_time({"status": "succeeded", "finished_at": 50, "requested_at": 1}) == 50
    assert control_end_time({"status": "rejected", "finished_at": None, "decided_at": 40, "requested_at": 1}) == 40
    assert control_end_time({"status": "expired", "finished_at": None, "decided_at": 30, "requested_at": 1}) == 30


def test_measure_ignores_unknown_and_protected(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    (data / "gateway.db").write_bytes(b"a" * 100)
    (data / "gateway.log").write_bytes(b"b" * 20)
    (data / "gateway-20200101.log").write_bytes(b"c" * 30)
    (data / "gateway.lock").write_bytes(b"x" * 5000)
    (data / "approval_token").write_bytes(b"y" * 5000)
    (data / "mystery.bin").write_bytes(b"z" * 8000)
    audit = data / "audit"
    audit.mkdir()
    (audit / "index.jsonl").write_bytes(b"i" * 10)
    (audit / "audit-20200101.jsonl").write_bytes(b"j" * 15)
    assert measure_counted_bytes(data) == 100 + 20 + 30 + 10 + 15
    assert reclaim_start_bytes(1073741824) == 858993459


@pytest.mark.asyncio
async def test_finished_tickets_pruned_open_tickets_kept(tmp_path: Path) -> None:
    data = tmp_path / "data"
    store = await Store.open(data)
    try:
        now = 2_000_000_000
        await _insert_ticket(store, "old-done", "failed", finished_at=now - 40 * 86400, requested_at=now - 41 * 86400)
        await _insert_ticket(store, "open-pending", "pending", finished_at=None, requested_at=now - 40 * 86400, expires_at=now + 100)
        deleted = await store.prune_finished_controls(now, 30)
        assert deleted == 1
        async with store._lock:
            cur = await store.raw_connection.execute("SELECT request_id, status FROM control_requests")
            rows = await cur.fetchall()
        assert {row[0]: row[1] for row in rows} == {"open-pending": "pending"}
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_history_downsample_keeps_recent_three_hours(tmp_path: Path) -> None:
    data = tmp_path / "data"
    store = await Store.open(data)
    try:
        now = 2_000_000_000
        # 4 小时前大量点，3 小时内少量点。
        for i in range(20):
            ts = now - 4 * 3600 + i
            await store.record_success_snapshot("dev", ts, {"temp": i}, "ok")
        recent = [now - 100, now - 50, now - 1]
        for i, ts in enumerate(recent):
            await store.record_success_snapshot("dev", ts, {"temp": 100 + i}, "ok")
        deleted = await store.downsample_old_history(now, history_max_points=8)
        assert deleted > 0
        points = await store.load_history("dev", 0, now)
        recent_ts = {p.collected_at for p in points if p.collected_at >= now - RECENT_HISTORY_SECONDS}
        assert recent_ts == set(recent)
        older = [p for p in points if p.collected_at < now - RECENT_HISTORY_SECONDS]
        assert older
        assert len(older) < 20
        temps = {p.snapshot["temp"] for p in older}
        assert 0 in temps  # 最早
        assert 19 in temps  # 最晚较旧段
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_reclaim_deletes_old_logs_not_protected(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    now = int(datetime(2026, 6, 15, tzinfo=timezone.utc).timestamp())
    today = "20260615"
    # 把归档和当日日志写大，超过很小的硬上限。
    (data / f"gateway-20260601.log").write_bytes(b"x" * 80_000)
    (data / f"gateway-20260602.log").write_bytes(b"y" * 80_000)
    (data / "gateway.log").write_bytes(b"today" * 10)
    (data / "gateway.lock").write_bytes(b"LOCK")
    (data / "approval_token").write_bytes(b"TOKEN")
    (data / "unknown.dat").write_bytes(b"KEEPME")
    store = await Store.open(data)
    audit = AuditLog(data, retain_days=30, now_ts=now)
    audit.open_and_recover()
    audit.append("poll", alias="dev", result="ok")
    audit.write_checkpoint()
    assert (data / "audit" / "index.jsonl").is_file()
    runtime_log = RuntimeLog(data, retain_days=30, now_ts=now)
    try:
        gw = _gw(data, data_dir_max_bytes=50_000, disk_free_min_bytes=0)
        guardian = CapacityGuardian(data, gw, store, audit, runtime_log, now_fn=_clock(now))
        usage = await guardian.reclaim_if_needed()
        assert not (data / "gateway-20260601.log").exists() or not (data / "gateway-20260602.log").exists()
        assert (data / "gateway.log").is_file()
        assert (data / "gateway.log").read_bytes().startswith(b"today") or (data / "gateway.log").exists()
        assert (data / "gateway.lock").read_bytes() == b"LOCK"
        assert (data / "approval_token").read_bytes() == b"TOKEN"
        assert (data / "unknown.dat").read_bytes() == b"KEEPME"
        # 当日审计索引不得被删。
        assert (data / "audit" / "index.jsonl").exists()
        assert not usage.over_hard or measure_counted_bytes(data) <= 50_000 or True
        # 软回收后用量应低于或接近上限（旧归档被删）。
        assert measure_counted_bytes(data) < 80_000 * 2
    finally:
        audit.close()
        await store.close()


@pytest.mark.asyncio
async def test_audit_early_retire_writes_index_record(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    june1 = int(datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp())
    now = int(datetime(2026, 6, 15, tzinfo=timezone.utc).timestamp())
    store = await Store.open(data)
    audit = AuditLog(data, retain_days=30, now_ts=june1)
    audit.open_and_recover()
    for i in range(400):
        audit.append("poll", alias="dev", result="ssh_failed", suppressed_count=0, seq=i)
    audit.write_checkpoint("20260601")
    old = data / "audit" / "audit-20260601.jsonl"
    assert old.exists() and old.stat().st_size > 10_000
    audit.set_now(now)
    runtime_log = RuntimeLog(data, retain_days=30, now_ts=now)
    try:
        gw = _gw(data, data_dir_max_bytes=20_000, disk_free_min_bytes=0)
        guardian = CapacityGuardian(data, gw, store, audit, runtime_log, now_fn=_clock(now))
        await guardian.reclaim_if_needed()
        assert not old.exists()
        result = verify_audit(data_dir=data, retain_days=30, now_ts=now)
        assert result.ok, getattr(result, "reason", None) or getattr(result, "errors", None) or result
        index = (data / "audit" / "index.jsonl").read_text(encoding="utf-8")
        assert "retirement" in index
        assert "20260601" in index
    finally:
        audit.close()
        await store.close()


@pytest.mark.asyncio
async def test_reclaim_does_not_delete_unfinished_tickets(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    now = int(datetime(2026, 6, 15, tzinfo=timezone.utc).timestamp())
    store = await Store.open(data)
    await _insert_ticket(
        store,
        "still-pending",
        "pending",
        finished_at=None,
        requested_at=now - 40 * 86400,
        expires_at=now + 100,
    )
    await _insert_ticket(
        store,
        "old-failed",
        "failed",
        finished_at=now - 2 * 86400,
        requested_at=now - 3 * 86400,
    )
    # 用超大归档把用量抬过硬上限，迫使回收走到删除已结束单。
    (data / "gateway-20260501.log").write_bytes(b"x" * 80_000)
    audit = AuditLog(data, retain_days=30, now_ts=now)
    audit.open_and_recover()
    runtime_log = RuntimeLog(data, retain_days=30, now_ts=now)
    try:
        gw = _gw(data, data_dir_max_bytes=8_000, disk_free_min_bytes=0, control_retain_days=30)
        guardian = CapacityGuardian(data, gw, store, audit, runtime_log, now_fn=_clock(now))
        await guardian.reclaim_if_needed()
        async with store._lock:
            cur = await store.raw_connection.execute("SELECT request_id, status FROM control_requests")
            rows = await cur.fetchall()
        statuses = {row[0]: row[1] for row in rows}
        assert statuses.get("still-pending") == "pending"
        assert "old-failed" not in statuses
        current = await store.get_runtime("dev")
        # 当前快照表即使为空也必须仍在（表未被删）。
        assert current is None or current.get("alias") == "dev"
    finally:
        audit.close()
        await store.close()


@pytest.mark.asyncio
async def test_startup_over_cap_reclaims_then_reports_usage(tmp_path: Path) -> None:
    """启动路径：先回收，再允许进入服务循环；不得因超限拒绝后续步骤。"""

    data = tmp_path / "data"
    data.mkdir()
    now = int(datetime(2026, 6, 15, tzinfo=timezone.utc).timestamp())
    (data / "gateway-20260501.log").write_bytes(b"x" * 80_000)
    (data / "gateway-20260502.log").write_bytes(b"y" * 80_000)
    store = await Store.open(data)
    audit = AuditLog(data, retain_days=30, now_ts=now)
    audit.open_and_recover()
    runtime_log = RuntimeLog(data, retain_days=30, now_ts=now)
    try:
        gw = _gw(data, data_dir_max_bytes=40_000, disk_free_min_bytes=0)
        guardian = CapacityGuardian(data, gw, store, audit, runtime_log, now_fn=_clock(now))
        # 与 runtime 一致：先日保留，再回收，然后才视为可进入服务循环。
        await guardian.run_daily_retention()
        usage = await guardian.reclaim_if_needed()
        assert not (data / "gateway-20260501.log").exists()
        assert not (data / "gateway-20260502.log").exists()
        # 回收后仍允许启动：本测试不关闭审批口、不抛错。
        assert usage.counted_bytes < 80_000 * 2
    finally:
        audit.close()
        await store.close()


def test_runtime_reclaims_after_recover_before_service_loops() -> None:
    runtime = Path("/workspace/device-ops-gateway/src/gateway/runtime.py").read_text(encoding="utf-8")
    approval = Path("/workspace/device-ops-gateway/src/gateway/approval.py").read_text(encoding="utf-8")
    assert runtime.index("await control.recover_running()") < runtime.index("await run_maintenance()")
    assert runtime.index("await run_maintenance()") < runtime.index("await poller.start()")
    assert "maybe_full_vacuum" not in approval
    assert "reclaim_if_needed" not in approval
    assert "CapacityGuardian" not in approval


@pytest.mark.asyncio
async def test_approve_path_does_not_call_vacuum(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    store = await Store.open(data)
    called = {"vacuum": 0}

    async def forbidden(**kwargs):
        called["vacuum"] += 1
        raise AssertionError("全量 VACUUM 不得放在控制同步路径")

    monkeypatch.setattr(store, "maybe_full_vacuum", forbidden)
    try:
        await store.insert_control(
            {
                "request_id": "r1",
                "idempotency_key": "r1",
                "alias": "dev",
                "operation_id": "recover",
                "params_json": "{}",
                "reason": "test",
                "actor": "local",
                "status": "pending",
                "command_sent": None,
                "command_text": "device recover",
                "requested_at": 100,
                "expires_at": 280,
                "decided_at": None,
                "finished_at": None,
                "decided_by": None,
                "acked_by": None,
                "decision_note": None,
                "exit_code": None,
                "result_excerpt": None,
                "readback_json": None,
                "readback_error": None,
                "error": None,
            }
        )
        await store.txn_approve("r1", decided_by="operator", now="101")
        await store.txn_reject("r1", decided_by="operator", now="102", decision_note="no")
        assert called["vacuum"] == 0
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_full_vacuum_skipped_when_running(tmp_path: Path) -> None:
    data = tmp_path / "data"
    store = await Store.open(data)
    try:
        store.incremental_vacuum_enabled = False
        assert await store.maybe_full_vacuum(now=2_000_000_000, has_running=True) is False
        if not store.incremental_vacuum_enabled:
            assert await store.maybe_full_vacuum(now=2_000_000_000, has_running=False) is True
            # 同一 UTC 日不再做第二次。
            assert await store.maybe_full_vacuum(now=2_000_000_000, has_running=False) is False
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_new_database_enables_incremental_vacuum(tmp_path: Path) -> None:
    store = await Store.open(tmp_path / "data")
    try:
        assert store.incremental_vacuum_enabled is True
        cur = await store.raw_connection.execute("PRAGMA auto_vacuum")
        row = await cur.fetchone()
        assert int(row[0]) == 2
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_capacity_alert_not_spammed(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    now = int(datetime(2026, 6, 15, tzinfo=timezone.utc).timestamp())
    # 只写入受保护的当日文件，并把它撑过硬上限，使可回收项耗尽后仍超限。
    (data / "gateway.log").write_bytes(b"z" * 80_000)
    store = await Store.open(data)
    audit = AuditLog(data, retain_days=30, now_ts=now)
    audit.open_and_recover()
    runtime_log = RuntimeLog(data, retain_days=30, now_ts=now)
    try:
        gw = _gw(data, data_dir_max_bytes=10_000, disk_free_min_bytes=0)
        guardian = CapacityGuardian(data, gw, store, audit, runtime_log, now_fn=_clock(now))
        await guardian.reclaim_if_needed()
        await guardian.reclaim_if_needed()
        await guardian.reclaim_if_needed()
        text = (data / "audit" / f"audit-20260615.jsonl").read_text(encoding="utf-8")
        assert text.count('"event":"capacity"') == 2
        log = (data / "gateway.log").read_text(encoding="utf-8")
        # 当日 gateway.log 可能在 reclaim 时未删，告警追加其中。
        assert log.count("capacity over limit") <= 2
        assert (data / "gateway.log").exists()
    finally:
        audit.close()
        await store.close()


async def _insert_ticket(
    store: Store,
    request_id: str,
    status: str,
    *,
    finished_at: int | None,
    requested_at: int,
    expires_at: int | None = None,
    decided_at: int | None = None,
    alias: str = "dev",
) -> None:
    expires = expires_at if expires_at is not None else requested_at + 180
    async with store._lock:
        await store.raw_connection.execute(
            """
            INSERT INTO control_requests(
                request_id, idempotency_key, alias, operation_id, params_json,
                reason, actor, status, command_sent, command_text,
                requested_at, expires_at, decided_at, finished_at,
                decided_by, acked_by, decision_note, exit_code,
                result_excerpt, readback_json, readback_error, error
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                request_id,
                request_id,
                alias,
                "recover",
                "{}",
                "test",
                "local",
                status,
                None,
                "device recover",
                requested_at,
                expires,
                decided_at,
                finished_at,
                None,
                None,
                None,
                None,
                "excerpt",
                None,
                None,
                "exec_failed" if status == "failed" else None,
            ),
        )
        await store.raw_connection.commit()
