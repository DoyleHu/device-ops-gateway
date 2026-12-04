"""审计链、退役记录、半行恢复与启动拒绝（规格第 14、17、18 节）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from gateway.audit import AuditLog, sha256_bytes, split_complete_and_tail, verify_audit
from gateway.catalog import load_config
from gateway.errors import ConfigError, VerifyResult
from tests.conftest import write_config_tree


def _open_audit(data_dir: Path, *, retain_days: int = 30, now: int = 1_700_000_000) -> AuditLog:
    data_dir.mkdir(parents=True, exist_ok=True)
    log = AuditLog(data_dir, retain_days=retain_days, now_ts=now)
    log.open_and_recover()
    return log


def test_same_day_restart_and_append_still_verifies(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir)
    log.append("poll", alias="line-a-controller", result="ssh_failed")
    log.close()
    assert verify_audit(data_dir=data_dir, retain_days=30, now_ts=1_700_000_000).ok

    log2 = _open_audit(data_dir)
    log2.append("poll", alias="line-a-controller", result="parse_error")
    log2.close()
    result = verify_audit(data_dir=data_dir, retain_days=30, now_ts=1_700_000_000)
    assert result.ok, result.message


def test_prefix_rewrite_fails_verify(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir)
    log.append("poll", alias="a", result="ssh_failed")
    log.close()
    day = next((data_dir / "audit").glob("audit-*.jsonl"))
    data = day.read_bytes()
    day.write_bytes(b"x" + data[1:])
    result = verify_audit(data_dir=data_dir, retain_days=30, now_ts=1_700_000_000)
    assert result.ok is False


def test_missing_day_without_retirement_fails_verify(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir, now=1_700_000_000)
    log.append("poll", alias="a", result="ssh_failed")
    log.close()
    # 第二天再写，形成日期跨度，然后删掉第一天文件且不写退役记录。
    later = 1_700_000_000 + 86400
    log2 = AuditLog(data_dir, retain_days=30, now_ts=later)
    log2.open_and_recover()
    log2.append("poll", alias="a", result="ssh_failed")
    log2.close()
    first = sorted((data_dir / "audit").glob("audit-*.jsonl"))[0]
    first.unlink()
    result = verify_audit(data_dir=data_dir, retain_days=30, now_ts=later)
    assert result.ok is False


def test_never_generated_date_in_span_still_verifies(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir, now=1_700_000_000)
    log.append("poll", alias="a", result="ssh_failed")
    log.close()
    later = 1_700_000_000 + 2 * 86400
    log2 = AuditLog(data_dir, retain_days=30, now_ts=later)
    log2.open_and_recover()
    log2.append("poll", alias="a", result="ssh_failed")
    log2.close()
    result = verify_audit(data_dir=data_dir, retain_days=30, now_ts=later)
    assert result.ok, result.message
    dates = sorted(p.name[6:14] for p in (data_dir / "audit").glob("audit-*.jsonl"))
    assert len(dates) == 2


def test_retirement_allows_missing_day(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir, now=1_700_000_000)
    log.append("poll", alias="a", result="ssh_failed")
    log.close()
    later = 1_700_000_000 + 86400
    log2 = AuditLog(data_dir, retain_days=30, now_ts=later)
    log2.open_and_recover()
    log2.append("poll", alias="a", result="ssh_failed")
    # 为第一天写退役记录
    first = sorted({p.name[6:14] for p in (data_dir / "audit").glob("audit-*.jsonl")})[0]
    log2.retire_date(first)
    log2.close()
    result = verify_audit(data_dir=data_dir, retain_days=30, now_ts=later)
    assert result.ok, result.message


def test_half_line_recovers_and_starts(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir)
    log.append("poll", alias="a", result="ssh_failed")
    log.close()
    day = next((data_dir / "audit").glob("audit-*.jsonl"))
    day.write_bytes(day.read_bytes() + b'{"event":"poll","partial"')
    log2 = AuditLog(data_dir, retain_days=30, now_ts=1_700_000_000)
    log2.open_and_recover()
    text = day.read_text(encoding="utf-8")
    assert "recovered_tail" in text
    assert "partial" not in text
    log2.close()
    result = verify_audit(data_dir=data_dir, retain_days=30, now_ts=1_700_000_000)
    assert result.ok, result.message


def test_complete_line_hash_mismatch_rejects_start(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir)
    log.append("poll", alias="a", result="ssh_failed")
    log.close()
    day = next((data_dir / "audit").glob("audit-*.jsonl"))
    # 完整行但 prev_sha256 不对
    day.write_bytes(
        b'{"event":"poll","ts":1700000000,"prev_sha256":"deadbeef","alias":"a"}\n'
    )
    log2 = AuditLog(data_dir, retain_days=30, now_ts=1_700_000_000)
    with pytest.raises(ConfigError, match="哈希"):
        log2.open_and_recover()


def test_audit_does_not_write_identity_file_or_token(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    log = _open_audit(data_dir)
    log.append(
        "poll",
        alias="a",
        identity_file="/secret/key",
        token="super-token",
        result="ssh_failed",
    )
    log.close()
    day = next((data_dir / "audit").glob("audit-*.jsonl"))
    text = day.read_text(encoding="utf-8")
    assert "identity_file" not in text
    assert "super-token" not in text
    assert "/secret/key" not in text


def test_audit_verify_cli(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    data_dir = Path(loaded.gateway.data_dir)
    log = AuditLog(data_dir, retain_days=loaded.gateway.audit_retain_days, now_ts=1_700_000_000)
    log.open_and_recover()
    log.append("poll", alias="line-a-controller", result="ssh_failed")
    log.close()
    from gateway.server import main

    from tests.conftest import agent_workspace
    assert main(["--config-dir", str(config_dir), "--workspace-root", str(agent_workspace(tmp_path)), "audit", "verify"]) == 0
