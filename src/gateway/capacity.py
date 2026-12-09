"""数据目录容量统计、分级回收与重复轮询失败限流（规格第 14.1–14.3、14.2 节）。

在到期扫描或轮询回合中执行，不得放在批准、拒绝、确认、建单或控制执行的同步路径上。
转接进程不负责回收。容量告警只写审计与 gateway.log，不写 MCP stdout 或工具返回体。
0.4.9：成功的按需 status 仍须能更新当前短缓存；不得因用量超限而停写当前快照。本地 status_history 不再当真源。
"""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from gateway.audit import AuditLog, utc_date_str
from gateway.config import GatewayConfig
from gateway.runtime_log import RuntimeLog
from gateway.store import Store

COUNTED_ROOT_EXACT = frozenset({"gateway.db", "gateway.db-wal", "gateway.db-shm", "gateway.log"})
GATEWAY_ARCHIVE_RE = re.compile(r"^gateway-(\d{8})\.log$")
AUDIT_DAY_RE = re.compile(r"^audit-(\d{8})\.jsonl$")
PROTECTED_ROOT_NAMES = frozenset({"gateway.lock", "gateway.sock", "approval_token", "gateway.log"})


def reclaim_start_bytes(data_dir_max_bytes: int) -> int:
    return data_dir_max_bytes * 80 // 100


def _file_size(path: Path) -> int:
    try:
        if path.is_file():
            return path.stat().st_size
    except OSError:
        return 0
    return 0


def measure_counted_bytes(data_dir: Path) -> int:
    """只统计规格列出的文件。未知文件不计入。"""

    total = 0
    for name in ("gateway.db", "gateway.db-wal", "gateway.db-shm", "gateway.log"):
        total += _file_size(data_dir / name)
    if data_dir.is_dir():
        for item in data_dir.iterdir():
            match = GATEWAY_ARCHIVE_RE.match(item.name)
            if match:
                total += _file_size(item)
    audit_dir = data_dir / "audit"
    total += _file_size(audit_dir / "index.jsonl")
    if audit_dir.is_dir():
        for item in audit_dir.iterdir():
            if AUDIT_DAY_RE.match(item.name):
                total += _file_size(item)
    return total


def disk_free_bytes(data_dir: Path) -> int:
    try:
        return int(shutil.disk_usage(data_dir).free)
    except OSError:
        return 0


@dataclass(frozen=True)
class UsageSnapshot:
    counted_bytes: int
    disk_free: int
    data_dir_max_bytes: int
    disk_free_min_bytes: int

    @property
    def reclaim_start(self) -> int:
        return reclaim_start_bytes(self.data_dir_max_bytes)

    @property
    def over_soft(self) -> bool:
        if self.counted_bytes >= self.reclaim_start:
            return True
        if self.disk_free_min_bytes > 0 and self.disk_free < self.disk_free_min_bytes:
            return True
        return False

    @property
    def over_hard(self) -> bool:
        if self.counted_bytes > self.data_dir_max_bytes:
            return True
        if self.disk_free_min_bytes > 0 and self.disk_free < self.disk_free_min_bytes:
            return True
        return False


@dataclass(frozen=True)
class PollLogDecision:
    alias: str
    reason: str
    suppressed_count: int


class PollErrorLimiter:
    """按 (alias, reason) 压缩重复按需状态读/审批补读失败日志（规格第 14.2 节）。不用于控制单生命周期审计。"""

    def __init__(self, interval_seconds: int, now_fn: Callable[[], int]) -> None:
        self._interval = interval_seconds
        self._now = now_fn
        self._state: dict[str, dict[str, Any]] = {}

    def note_failure(self, alias: str, reason: str) -> list[PollLogDecision]:
        now = self._now()
        out: list[PollLogDecision] = []
        current = self._state.get(alias)
        if current is not None and current["reason"] != reason:
            if current["suppressed_count"] > 0:
                out.append(
                    PollLogDecision(alias, current["reason"], current["suppressed_count"])
                )
            current = None
        if current is None:
            self._state[alias] = {
                "reason": reason,
                "last_written_at": now,
                "suppressed_count": 0,
            }
            out.append(PollLogDecision(alias, reason, 0))
            return out
        if now - current["last_written_at"] < self._interval:
            current["suppressed_count"] = int(current["suppressed_count"]) + 1
            return out
        out.append(PollLogDecision(alias, reason, int(current["suppressed_count"])))
        current["last_written_at"] = now
        current["suppressed_count"] = 0
        return out

    def note_success(self, alias: str) -> list[PollLogDecision]:
        current = self._state.pop(alias, None)
        if current is None:
            return []
        if int(current["suppressed_count"]) > 0:
            return [PollLogDecision(alias, current["reason"], int(current["suppressed_count"]))]
        return []


class CapacityGuardian:
    """容量检查与分级回收。不得挡住审批入口。"""

    def __init__(
        self,
        data_dir: Path,
        gateway: GatewayConfig,
        store: Store,
        audit: AuditLog,
        runtime_log: RuntimeLog,
        *,
        now_fn: Callable[[], int] | None = None,
    ) -> None:
        self.data_dir = data_dir
        self._gateway = gateway
        self._store = store
        self._audit = audit
        self._runtime_log = runtime_log
        self._now = now_fn or (lambda: int(datetime.now(timezone.utc).timestamp()))
        self._alert_active = False
        self._alert_followup_written = False

    def usage(self) -> UsageSnapshot:
        return UsageSnapshot(
            counted_bytes=measure_counted_bytes(self.data_dir),
            disk_free=disk_free_bytes(self.data_dir),
            data_dir_max_bytes=self._gateway.data_dir_max_bytes,
            disk_free_min_bytes=self._gateway.disk_free_min_bytes,
        )

    def _today(self) -> str:
        return utc_date_str(self._now())

    async def run_daily_retention(self) -> None:
        now = self._now()
        # 0.4.9：清理遗留本地历史（非查询真源），不再按 status_history_hours 保留。
        await self._store.clear_legacy_status_history()
        await self._store.prune_finished_controls(now, self._gateway.control_retain_days)
        self._audit._apply_retention()
        self._runtime_log.prune_expired()

    async def reclaim_if_needed(self) -> UsageSnapshot:
        usage = self.usage()
        if usage.over_soft:
            await self._reclaim(usage)
            usage = self.usage()
        self._maybe_alert(usage)
        return usage

    async def _reclaim(self, usage: UsageSnapshot) -> None:
        # 步骤 1：检查点与空洞回收。
        await self._store.wal_checkpoint()
        running = await self._store.running_control_aliases()
        await self._store.maybe_full_vacuum(now=self._now(), has_running=bool(running))
        if not self.usage().over_soft:
            return
        # 步骤 2：最旧运行日志归档（不删当日 gateway.log）。
        while self.usage().over_soft:
            if not self._delete_oldest_log_archive():
                break
        if not self.usage().over_soft:
            return
        # 步骤 3：清理遗留本地 status_history（已非查询真源），不得抽空当前快照。
        await self._store.clear_legacy_status_history()
        if not self.usage().over_soft:
            return
        # 步骤 4：超期已结束单，再清大字段，再从早到晚删未满保留期的已结束单。
        await self._store.prune_finished_controls(self._now(), self._gateway.control_retain_days)
        if not self.usage().over_soft:
            return
        if self.usage().over_soft:
            await self._store.clear_finished_control_payloads()
        while self.usage().over_soft:
            if await self._store.delete_oldest_finished_controls(limit=20) <= 0:
                break
        if not self.usage().over_soft:
            return
        # 步骤 5：提前退役最旧审计日文件（不是今天，不是索引）。
        while self.usage().over_soft:
            if not self._retire_oldest_audit_day():
                break
        # 若仍超硬上限或预留不足：继续从旧到新，不得停写当前短缓存快照。
        while self.usage().over_hard:
            progressed = False
            if self._delete_oldest_log_archive():
                progressed = True
            elif await self._store.clear_finished_control_payloads() > 0:
                progressed = True
            elif await self._store.delete_oldest_finished_controls(limit=20) > 0:
                progressed = True
            elif self._retire_oldest_audit_day():
                progressed = True
            if not progressed:
                break

    def _log_archives(self) -> list[Path]:
        items: list[tuple[str, Path]] = []
        if not self.data_dir.is_dir():
            return []
        for item in self.data_dir.iterdir():
            match = GATEWAY_ARCHIVE_RE.match(item.name)
            if match and item.is_file():
                items.append((match.group(1), item))
        today = self._today()
        items = [(date, path) for date, path in items if date != today]
        items.sort(key=lambda pair: pair[0])
        return [path for _, path in items]

    def _delete_oldest_log_archive(self) -> bool:
        archives = self._log_archives()
        if not archives:
            return False
        path = archives[0]
        try:
            path.unlink()
            return True
        except OSError:
            return False

    def _audit_days(self) -> list[str]:
        audit_dir = self.data_dir / "audit"
        if not audit_dir.is_dir():
            return []
        today = self._today()
        dates: list[str] = []
        for item in audit_dir.iterdir():
            match = AUDIT_DAY_RE.match(item.name)
            if match and item.is_file() and match.group(1) != today:
                dates.append(match.group(1))
        dates.sort()
        return dates

    def _retire_oldest_audit_day(self) -> bool:
        dates = self._audit_days()
        if not dates:
            return False
        date = dates[0]
        self._audit.retire_date(date)
        return True

    def _maybe_alert(self, usage: UsageSnapshot) -> None:
        if not usage.over_hard:
            self._alert_active = False
            self._alert_followup_written = False
            return
        message = (
            f"capacity over limit counted_bytes={usage.counted_bytes} "
            f"max_bytes={usage.data_dir_max_bytes} disk_free={usage.disk_free}"
        )
        if not self._alert_active:
            self._audit.append("capacity", result="over_limit", counted_bytes=usage.counted_bytes)
            self._runtime_log.write(message)
            self._alert_active = True
            self._alert_followup_written = False
            return
        if not self._alert_followup_written:
            self._audit.append("capacity", result="still_over_limit", counted_bytes=usage.counted_bytes)
            self._runtime_log.write(message + " still_over")
            self._alert_followup_written = True


def write_poll_decisions(
    decisions: list[PollLogDecision],
    audit: AuditLog,
    runtime_log: RuntimeLog,
) -> None:
    """写出按需状态读失败的限流记录。event=status_read（0.4.9，原 poll）。"""

    for item in decisions:
        audit.append(
            "status_read",
            alias=item.alias,
            result=item.reason,
            suppressed_count=item.suppressed_count,
        )
        runtime_log.write(
            f"status_read failed alias={item.alias} error={item.reason} "
            f"suppressed_count={item.suppressed_count}"
        )
