"""运行数据存储（规格第 14 节）。

SQLite 使用 WAL，busy_timeout 5 秒。读写走 aiosqlite，不堵在事件循环里。
时间列是 INTEGER，UTC epoch 秒。解析失败不覆盖成功快照。
"""

from __future__ import annotations

import asyncio
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import aiosqlite

from gateway.parse import numeric_value

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS devices_runtime (
    alias TEXT PRIMARY KEY,
    reachable INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    collected_at INTEGER,
    snapshot_json TEXT,
    raw_excerpt TEXT
);

CREATE TABLE IF NOT EXISTS status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alias TEXT NOT NULL,
    collected_at INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_status_history_alias_time
ON status_history(alias, collected_at);

CREATE TABLE IF NOT EXISTS control_requests (
    request_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL,
    alias TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    params_json TEXT NOT NULL,
    reason TEXT,
    actor TEXT NOT NULL,
    status TEXT NOT NULL,
    command_sent INTEGER,
    command_text TEXT,
    requested_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    decided_at INTEGER,
    finished_at INTEGER,
    decided_by TEXT,
    acked_by TEXT,
    decision_note TEXT,
    exit_code INTEGER,
    result_excerpt TEXT,
    readback_json TEXT,
    readback_error TEXT,
    error TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_active_control
ON control_requests(alias)
WHERE status IN ('pending', 'running', 'uncertain');

CREATE TABLE IF NOT EXISTS approval_nonces (
    nonce TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    action TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
"""


@dataclass(frozen=True)
class HistoryPoint:
    """一条状态历史。snapshot 为库内原值，尚未脱敏。"""

    collected_at: int
    snapshot: dict[str, Any]


@dataclass(frozen=True)
class DownsampleResult:
    """status-history 的抽样结果。"""

    points: tuple[HistoryPoint, ...]
    total_points: int
    returned_points: int
    downsampled: bool
    truncated: bool


def downsample_history(points: Iterable[HistoryPoint], history_max_points: int) -> DownsampleResult:
    """按第 10.3 节分段保留最早、最晚和各数值字段的最小、最大样本。"""

    ordered = tuple(sorted(points, key=lambda p: p.collected_at))
    total = len(ordered)
    if total == 0:
        return DownsampleResult((), 0, 0, False, False)
    if history_max_points < 1:
        history_max_points = 1

    field_names: set[str] = set()
    for point in ordered:
        for key, value in point.snapshot.items():
            if numeric_value(value) is not None:
                field_names.add(key)
    numeric_fields = tuple(sorted(field_names))
    f_count = len(numeric_fields)
    per_segment = 2 if f_count == 0 else 2 + 2 * f_count
    n_segments = min(240, max(1, math.floor(history_max_points / per_segment)))

    t_min = ordered[0].collected_at
    t_max = ordered[-1].collected_at
    buckets: list[list[HistoryPoint]] = [[] for _ in range(n_segments)]
    if t_max == t_min or n_segments == 1:
        buckets[0] = list(ordered)
    else:
        span = t_max - t_min
        for point in ordered:
            index = min(n_segments - 1, int((point.collected_at - t_min) * n_segments / span))
            buckets[index].append(point)

    kept: list[HistoryPoint] = []
    seen: set[tuple[int, str]] = set()

    def _add(point: HistoryPoint) -> None:
        token = (point.collected_at, json.dumps(point.snapshot, sort_keys=True, ensure_ascii=False))
        if token in seen:
            return
        seen.add(token)
        kept.append(point)

    for bucket in buckets:
        if not bucket:
            continue
        _add(bucket[0])
        _add(bucket[-1])
        for field in numeric_fields:
            numbered = [(numeric_value(p.snapshot.get(field)), p) for p in bucket]
            numbered = [(n, p) for n, p in numbered if n is not None]
            if not numbered:
                continue
            _add(min(numbered, key=lambda item: (item[0], item[1].collected_at))[1])
            _add(max(numbered, key=lambda item: (item[0], -item[1].collected_at))[1])

    kept.sort(key=lambda p: p.collected_at)
    truncated = False
    if len(kept) > history_max_points:
        kept = kept[-history_max_points:]
        truncated = True
    downsampled = len(kept) < total
    return DownsampleResult(
        points=tuple(kept),
        total_points=total,
        returned_points=len(kept),
        downsampled=downsampled,
        truncated=truncated,
    )



CONTROL_COLUMNS = (
    "request_id, alias, operation_id, params_json, reason, actor, status, "
    "command_text, command_sent, error, result_excerpt, exit_code, "
    "readback_json, readback_error, decided_by, acked_by, decision_note, "
    "idempotency_key, requested_at, expires_at, decided_at, finished_at"
)

OPEN_CONTROL_STATUSES = frozenset({"pending", "running", "uncertain"})
FINISHED_CONTROL_STATUSES = frozenset({"succeeded", "failed", "rejected", "expired", "acknowledged"})
RECENT_HISTORY_SECONDS = 3 * 3600
"""容量回收时最近 3 小时历史仍留全量。按 collected_at、UTC，不另设配置项。"""


def control_end_time(row: dict[str, Any]) -> int | None:
    """已结束单的保留截止时间。未结束单返回 None，不得用 requested_at 把未结束单算进保留期。"""

    status = row.get("status")
    if status in OPEN_CONTROL_STATUSES:
        return None
    finished_at = row.get("finished_at")
    if finished_at is not None:
        return int(finished_at)
    decided_at = row.get("decided_at")
    if status in {"rejected", "expired"} and decided_at is not None:
        return int(decided_at)
    times = [row.get("decided_at"), row.get("expires_at"), row.get("finished_at")]
    present = [int(v) for v in times if v is not None]
    if present:
        return max(present)
    return None


def sql_control_end_time_expr() -> str:
    """与 control_end_time 一致的 SQL 表达式。未结束单不使用本式删除。"""

    return """CASE
        WHEN finished_at IS NOT NULL THEN finished_at
        WHEN status IN ('rejected', 'expired') AND decided_at IS NOT NULL THEN decided_at
        WHEN decided_at IS NOT NULL THEN decided_at
        WHEN expires_at IS NOT NULL THEN expires_at
        ELSE NULL
    END"""



def control_row_to_dict(row: Any) -> dict[str, Any]:
    """把 control_requests 一行转成字典。command_sent：NULL / 0 / 1 映射为 None / False / True。"""

    command_sent_raw = row[8]
    if command_sent_raw is None:
        command_sent: bool | None = None
    else:
        command_sent = bool(command_sent_raw)
    return {
        "request_id": row[0],
        "alias": row[1],
        "operation_id": row[2],
        "params_json": row[3],
        "reason": row[4],
        "actor": row[5],
        "status": row[6],
        "command_text": row[7],
        "command_sent": command_sent,
        "error": row[9],
        "result_excerpt": row[10],
        "exit_code": row[11],
        "readback_json": row[12],
        "readback_error": row[13],
        "decided_by": row[14],
        "acked_by": row[15],
        "decision_note": row[16],
        "idempotency_key": row[17],
        "requested_at": row[18],
        "expires_at": row[19],
        "decided_at": row[20],
        "finished_at": row[21],
    }


async def _fetch_control(conn: aiosqlite.Connection, request_id: str) -> dict[str, Any] | None:
    cur = await conn.execute(
        f"SELECT {CONTROL_COLUMNS} FROM control_requests WHERE request_id=?",
        (request_id,),
    )
    row = await cur.fetchone()
    return control_row_to_dict(row) if row is not None else None



def _epoch(value: Any) -> int:
    return int(value)



async def begin_immediate(conn: aiosqlite.Connection) -> None:
    """结束可能存在的隐式事务后再 BEGIN IMMEDIATE。"""

    try:
        await conn.commit()
    except Exception:
        try:
            await conn.rollback()
        except Exception:
            pass
    await conn.execute("BEGIN IMMEDIATE")



async def immediate_consume_nonce(
    conn: aiosqlite.Connection,
    nonce: str,
    *,
    request_id: str,
    action: str,
    now: int,
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：未使用且未过期、绑定单号与动作的 nonce 记为已使用。"""

    await begin_immediate(conn)
    try:
        cur = await conn.execute(
            "SELECT nonce, request_id, action, expires_at, used_at FROM approval_nonces WHERE nonce=?",
            (nonce,),
        )
        row = await cur.fetchone()
        if row is None:
            await conn.commit()
            return {"ok": False, "reason": "missing"}
        if row[4] is not None:
            await conn.commit()
            return {"ok": False, "reason": "reused"}
        if int(now) >= int(row[3]):
            await conn.commit()
            return {"ok": False, "reason": "expired"}
        if row[1] != request_id or row[2] != action:
            await conn.commit()
            return {"ok": False, "reason": "mismatch"}
        await conn.execute(
            "UPDATE approval_nonces SET used_at=? WHERE nonce=? AND used_at IS NULL",
            (int(now), nonce),
        )
        await conn.commit()
        return {"ok": True, "reason": "ok"}
    except Exception:
        await conn.rollback()
        raise


async def immediate_approve(
    conn: aiosqlite.Connection,
    request_id: str,
    *,
    decided_by: str,
    now: str,
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：pending 且 requested_at <= now < expires_at 则改为 running。

    返回 {ok, reason, ticket}。reason 为 ok / missing / clock_anomaly / not_pending / expired。
    已过期时在同一事务中记为 expired。
    """

    await begin_immediate(conn)
    try:
        ticket = await _fetch_control(conn, request_id)
        if ticket is None:
            await conn.commit()
            return {"ok": False, "reason": "missing", "ticket": None}
        if ticket["status"] != "pending":
            await conn.commit()
            return {"ok": False, "reason": "not_pending", "ticket": ticket}
        if _epoch(now) < _epoch(ticket["requested_at"]):
            await conn.commit()
            return {"ok": False, "reason": "clock_anomaly", "ticket": ticket}
        if _epoch(now) >= _epoch(ticket["expires_at"]):
            await conn.execute(
                """
                UPDATE control_requests
                SET status='expired', finished_at=?
                WHERE request_id=? AND status='pending'
                """,
                (now, request_id),
            )
            await conn.commit()
            updated = await _fetch_control(conn, request_id)
            return {"ok": False, "reason": "expired", "ticket": updated}
        await conn.execute(
            """
            UPDATE control_requests
            SET status='running', decided_by=?, decided_at=?
            WHERE request_id=? AND status='pending'
            """,
            (decided_by, now, request_id),
        )
        await conn.commit()
        updated = await _fetch_control(conn, request_id)
        return {"ok": True, "reason": "ok", "ticket": updated}
    except Exception:
        await conn.rollback()
        raise


async def immediate_reject(
    conn: aiosqlite.Connection,
    request_id: str,
    *,
    decided_by: str,
    now: str,
    decision_note: str | None = None,
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：pending 改为 rejected。过期则按过期处理。"""

    await begin_immediate(conn)
    try:
        ticket = await _fetch_control(conn, request_id)
        if ticket is None:
            await conn.commit()
            return {"ok": False, "reason": "missing", "ticket": None}
        if ticket["status"] != "pending":
            await conn.commit()
            return {"ok": False, "reason": "not_pending", "ticket": ticket}
        if _epoch(now) < _epoch(ticket["requested_at"]):
            await conn.commit()
            return {"ok": False, "reason": "clock_anomaly", "ticket": ticket}
        if _epoch(now) >= _epoch(ticket["expires_at"]):
            await conn.execute(
                """
                UPDATE control_requests
                SET status='expired', finished_at=?
                WHERE request_id=? AND status='pending'
                """,
                (now, request_id),
            )
            await conn.commit()
            updated = await _fetch_control(conn, request_id)
            return {"ok": False, "reason": "expired", "ticket": updated}
        await conn.execute(
            """
            UPDATE control_requests
            SET status='rejected', decided_by=?, decided_at=?, finished_at=?, decision_note=?
            WHERE request_id=? AND status='pending'
            """,
            (decided_by, now, now, decision_note, request_id),
        )
        await conn.commit()
        updated = await _fetch_control(conn, request_id)
        return {"ok": True, "reason": "ok", "ticket": updated}
    except Exception:
        await conn.rollback()
        raise


async def immediate_expire(
    conn: aiosqlite.Connection,
    request_id: str,
    *,
    now: str,
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：pending 且 now >= expires_at 且 now >= requested_at 则过期。"""

    await begin_immediate(conn)
    try:
        ticket = await _fetch_control(conn, request_id)
        if ticket is None:
            await conn.commit()
            return {"ok": False, "reason": "missing", "ticket": None}
        if ticket["status"] != "pending":
            await conn.commit()
            return {"ok": False, "reason": "not_pending", "ticket": ticket}
        if _epoch(now) < _epoch(ticket["requested_at"]):
            await conn.commit()
            return {"ok": False, "reason": "clock_anomaly", "ticket": ticket}
        if _epoch(now) < _epoch(ticket["expires_at"]):
            await conn.commit()
            return {"ok": False, "reason": "not_due", "ticket": ticket}
        await conn.execute(
            """
            UPDATE control_requests
            SET status='expired', finished_at=?
            WHERE request_id=? AND status='pending'
            """,
            (now, request_id),
        )
        await conn.commit()
        updated = await _fetch_control(conn, request_id)
        return {"ok": True, "reason": "ok", "ticket": updated}
    except Exception:
        await conn.rollback()
        raise


async def immediate_acknowledge(
    conn: aiosqlite.Connection,
    request_id: str,
    *,
    acked_by: str,
    now: str,
    decision_note: str | None = None,
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：uncertain 改为 acknowledged，解除设备锁定。"""

    await begin_immediate(conn)
    try:
        ticket = await _fetch_control(conn, request_id)
        if ticket is None:
            await conn.commit()
            return {"ok": False, "reason": "missing", "ticket": None}
        if ticket["status"] != "uncertain":
            await conn.commit()
            return {"ok": False, "reason": "not_uncertain", "ticket": ticket}
        await conn.execute(
            """
            UPDATE control_requests
            SET status='acknowledged', acked_by=?, finished_at=?, decision_note=?
            WHERE request_id=? AND status='uncertain'
            """,
            (acked_by, now, decision_note, request_id),
        )
        await conn.commit()
        updated = await _fetch_control(conn, request_id)
        return {"ok": True, "reason": "ok", "ticket": updated}
    except Exception:
        await conn.rollback()
        raise


async def immediate_mark_command_sent(
    conn: aiosqlite.Connection,
    request_id: str,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：把 command_sent 写成 1（命令字节已写入）。"""

    await begin_immediate(conn)
    try:
        ticket = await _fetch_control(conn, request_id)
        if ticket is None:
            await conn.commit()
            return {"ok": False, "reason": "missing", "ticket": None}
        await conn.execute(
            "UPDATE control_requests SET command_sent=1 WHERE request_id=?",
            (request_id,),
        )
        await conn.commit()
        updated = await _fetch_control(conn, request_id)
        return {"ok": True, "reason": "ok", "ticket": updated}
    except Exception:
        await conn.rollback()
        raise


async def immediate_finish_control(
    conn: aiosqlite.Connection,
    request_id: str,
    *,
    status: str,
    error: str | None,
    command_sent: bool | None = None,
    result_excerpt: str | None = None,
    exit_code: int | None = None,
    readback_json: str | None = None,
    readback_error: str | None = None,
    now: str,
    only_if_status: str | None = "running",
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：结束或更新一张控制单（成功、失败、uncertain，或补写回读）。"""

    await begin_immediate(conn)
    try:
        ticket = await _fetch_control(conn, request_id)
        if ticket is None:
            await conn.commit()
            return {"ok": False, "reason": "missing", "ticket": None}
        if only_if_status is not None and ticket["status"] != only_if_status:
            await conn.commit()
            return {"ok": False, "reason": "conflict", "ticket": ticket}
        sent_sql = ""
        params: list[Any] = [status, error, result_excerpt, exit_code, readback_json, readback_error, now]
        if command_sent is True:
            sent_sql = ", command_sent=1"
        elif command_sent is False:
            sent_sql = ", command_sent=0"
        await conn.execute(
            f"""
            UPDATE control_requests
            SET status=?, error=?, result_excerpt=?, exit_code=?,
                readback_json=?, readback_error=?, finished_at=?{sent_sql}
            WHERE request_id=?
            """,
            (*params, request_id),
        )
        await conn.commit()
        updated = await _fetch_control(conn, request_id)
        return {"ok": True, "reason": "ok", "ticket": updated}
    except Exception:
        await conn.rollback()
        raise


async def immediate_recover_running(
    conn: aiosqlite.Connection,
    request_id: str,
    *,
    now: str,
) -> dict[str, Any]:
    """BEGIN IMMEDIATE：遗留 running 改为 uncertain，error=gateway_restarted。"""

    await begin_immediate(conn)
    try:
        ticket = await _fetch_control(conn, request_id)
        if ticket is None:
            await conn.commit()
            return {"ok": False, "reason": "missing", "ticket": None}
        if ticket["status"] != "running":
            await conn.commit()
            return {"ok": False, "reason": "not_running", "ticket": ticket}
        await conn.execute(
            """
            UPDATE control_requests
            SET status='uncertain', error='gateway_restarted', finished_at=?
            WHERE request_id=? AND status='running'
            """,
            (now, request_id),
        )
        await conn.commit()
        updated = await _fetch_control(conn, request_id)
        return {"ok": True, "reason": "ok", "ticket": updated}
    except Exception:
        await conn.rollback()
        raise


class Store:
    """gateway.db 的异步访问。"""

    def __init__(self, conn: aiosqlite.Connection, path: Path) -> None:
        self._conn = conn
        self.path = path
        self._lock = asyncio.Lock()
        self.incremental_vacuum_enabled = False
        self._last_full_vacuum_utc_date: str | None = None

    @classmethod
    async def open(cls, data_dir: Path) -> Store:
        data_dir.mkdir(mode=0o700, exist_ok=True)
        path = data_dir / "gateway.db"
        is_new = (not path.exists()) or path.stat().st_size == 0
        conn = await aiosqlite.connect(str(path))
        if is_new:
            # 必须在建表之前设置。已有库无法在线改为增量。
            await conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        await conn.execute("PRAGMA journal_mode=WAL")
        await conn.execute("PRAGMA busy_timeout=5000")
        await conn.executescript(SCHEMA)
        await conn.commit()
        cur = await conn.execute("PRAGMA auto_vacuum")
        row = await cur.fetchone()
        incremental = bool(row and int(row[0]) == 2)
        if os_name_posix():
            os_chmod_600(path)
        store = cls(conn, path)
        store.incremental_vacuum_enabled = incremental
        store._last_full_vacuum_utc_date: str | None = None
        return store

    async def close(self) -> None:
        await self._conn.close()

    async def record_reachable(self, alias: str, reachable: bool, last_error: str | None) -> None:
        async with self._lock:
            await self._conn.execute(
                """
                INSERT INTO devices_runtime(alias, reachable, last_error)
                VALUES (?, ?, ?)
                ON CONFLICT(alias) DO UPDATE SET
                    reachable=excluded.reachable,
                    last_error=excluded.last_error
                """,
                (alias, 1 if reachable else 0, last_error or ""),
            )
            await self._conn.commit()

    async def record_parse_failure(self, alias: str, last_error: str) -> None:
        """解析失败：更新 last_error 和 reachable，不覆盖成功快照。"""

        async with self._lock:
            await self._conn.execute(
                """
                INSERT INTO devices_runtime(alias, reachable, last_error)
                VALUES (?, 1, ?)
                ON CONFLICT(alias) DO UPDATE SET
                    reachable=1,
                    last_error=excluded.last_error
                """,
                (alias, last_error),
            )
            await self._conn.commit()

    async def record_success_snapshot(
        self,
        alias: str,
        collected_at: int,
        snapshot: dict[str, Any],
        raw_excerpt: str,
    ) -> None:
        async with self._lock:
            snapshot_json = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
            await self._conn.execute(
                """
                INSERT INTO devices_runtime(
                    alias, reachable, last_error, collected_at, snapshot_json, raw_excerpt
                )
                VALUES (?, 1, '', ?, ?, ?)
                ON CONFLICT(alias) DO UPDATE SET
                    reachable=1,
                    last_error='',
                    collected_at=excluded.collected_at,
                    snapshot_json=excluded.snapshot_json,
                    raw_excerpt=excluded.raw_excerpt
                """,
                (alias, collected_at, snapshot_json, raw_excerpt),
            )
            await self._conn.execute(
                """
                INSERT INTO status_history(alias, collected_at, snapshot_json)
                VALUES (?, ?, ?)
                """,
                (alias, collected_at, snapshot_json),
            )
            await self._conn.commit()

    async def prune_history(self, alias: str, now: int, status_history_hours: int) -> int:
        """删除超时历史行。若有删除则做 WAL 检查点与增量回收。返回删除行数。"""

        async with self._lock:
            cutoff = now - status_history_hours * 3600
            cur = await self._conn.execute(
                "DELETE FROM status_history WHERE alias=? AND collected_at < ?",
                (alias, cutoff),
            )
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            await self._conn.commit()
            if deleted:
                await self._checkpoint_and_reclaim_unlocked()
            return deleted

    async def load_history(self, alias: str, since: int, until: int) -> list[HistoryPoint]:
        async with self._lock:
            return await self._load_history_unlocked(alias, since, until)

    async def _load_history_unlocked(self, alias: str, since: int, until: int) -> list[HistoryPoint]:
        cur = await self._conn.execute(
            """
            SELECT collected_at, snapshot_json
            FROM status_history
            WHERE alias=? AND collected_at>=? AND collected_at<=?
            ORDER BY collected_at ASC
            """,
            (alias, since, until),
        )
        rows = await cur.fetchall()
        points: list[HistoryPoint] = []
        for collected_at, snapshot_json in rows:
            try:
                snap = json.loads(snapshot_json)
            except json.JSONDecodeError:
                continue
            if isinstance(snap, dict):
                points.append(HistoryPoint(int(collected_at), snap))
        return points

    async def query_status_history(
        self,
        alias: str,
        *,
        minutes: int,
        now: int,
        history_max_points: int,
    ) -> DownsampleResult:
        since = now - minutes * 60
        async with self._lock:
            points = await self._load_history_unlocked(alias, since, now)
        return downsample_history(points, history_max_points)

    async def get_runtime(self, alias: str) -> dict[str, Any] | None:
        async with self._lock:
            cur = await self._conn.execute(
                """
                SELECT alias, reachable, last_error, collected_at, snapshot_json, raw_excerpt
                FROM devices_runtime WHERE alias=?
                """,
                (alias,),
            )
            row = await cur.fetchone()
            if row is None:
                return None
            return {
                "alias": row[0],
                "reachable": bool(row[1]),
                "last_error": row[2] or "",
                "collected_at": row[3],
                "snapshot_json": row[4],
                "raw_excerpt": row[5],
            }

    async def running_control_aliases(self) -> set[str]:
        """供轮询与 AI 读让路：存在 running 或 uncertain 单据的设备。"""

        async with self._lock:
            cur = await self._conn.execute(
                "SELECT alias FROM control_requests WHERE status IN ('running', 'uncertain')"
            )
            rows = await cur.fetchall()
            return {row[0] for row in rows}

    async def connect_additional(self) -> aiosqlite.Connection:
        """同一进程里再开一条数据库连接，供竞争测试覆盖 BEGIN IMMEDIATE。"""

        conn = await aiosqlite.connect(str(self.path))
        await conn.execute("PRAGMA journal_mode=WAL")
        await conn.execute("PRAGMA busy_timeout=5000")
        return conn

    async def get_control(self, request_id: str) -> dict[str, Any] | None:
        async with self._lock:
            cur = await self._conn.execute(
                f"SELECT {CONTROL_COLUMNS} FROM control_requests WHERE request_id=?",
                (request_id,),
            )
            row = await cur.fetchone()
            return control_row_to_dict(row) if row is not None else None

    async def get_open_control_for_alias(self, alias: str) -> dict[str, Any] | None:
        async with self._lock:
            cur = await self._conn.execute(
                f"""
                SELECT {CONTROL_COLUMNS} FROM control_requests
                WHERE alias=? AND status IN ('pending', 'running', 'uncertain')
                """,
                (alias,),
            )
            row = await cur.fetchone()
            return control_row_to_dict(row) if row is not None else None

    async def get_pending_by_idempotency(self, idempotency_key: str) -> dict[str, Any] | None:
        async with self._lock:
            cur = await self._conn.execute(
                f"""
                SELECT {CONTROL_COLUMNS} FROM control_requests
                WHERE idempotency_key=? AND status='pending'
                """,
                (idempotency_key,),
            )
            row = await cur.fetchone()
            return control_row_to_dict(row) if row is not None else None

    async def count_pending(self) -> int:
        async with self._lock:
            cur = await self._conn.execute(
                "SELECT COUNT(*) FROM control_requests WHERE status='pending'"
            )
            row = await cur.fetchone()
            return int(row[0]) if row else 0

    async def insert_control(self, row: dict[str, Any]) -> None:
        async with self._lock:
            await self._conn.execute(
                """
                INSERT INTO control_requests(
                    request_id, alias, operation_id, params_json, reason, actor, status,
                    command_text, command_sent, error, result_excerpt, exit_code,
                    readback_json, readback_error, decided_by, acked_by, decision_note,
                    idempotency_key, requested_at, expires_at, decided_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["request_id"],
                    row["alias"],
                    row["operation_id"],
                    row["params_json"],
                    row["reason"],
                    row["actor"],
                    row["status"],
                    row["command_text"],
                    row["command_sent"],
                    row["error"],
                    row["result_excerpt"],
                    row["exit_code"],
                    row["readback_json"],
                    row["readback_error"],
                    row["decided_by"],
                    row["acked_by"],
                    row["decision_note"],
                    row["idempotency_key"],
                    row["requested_at"],
                    row["expires_at"],
                    row["decided_at"],
                    row["finished_at"],
                ),
            )
            await self._conn.commit()

    async def list_pending(self) -> list[dict[str, Any]]:
        async with self._lock:
            cur = await self._conn.execute(
                f"SELECT {CONTROL_COLUMNS} FROM control_requests WHERE status='pending'"
            )
            rows = await cur.fetchall()
            return [control_row_to_dict(r) for r in rows]

    async def list_running(self) -> list[dict[str, Any]]:
        async with self._lock:
            cur = await self._conn.execute(
                f"SELECT {CONTROL_COLUMNS} FROM control_requests WHERE status='running'"
            )
            rows = await cur.fetchall()
            return [control_row_to_dict(r) for r in rows]



    async def list_open_controls(self) -> list[dict[str, Any]]:
        async with self._lock:
            cur = await self._conn.execute(
                f"""
                SELECT {CONTROL_COLUMNS} FROM control_requests
                WHERE status IN ('pending', 'running', 'uncertain')
                """
            )
            rows = await cur.fetchall()
        tickets = [control_row_to_dict(r) for r in rows]
        rank = {"uncertain": 0, "running": 1, "pending": 2}
        tickets.sort(key=lambda t: (rank.get(t["status"], 9), t["requested_at"], t["request_id"]))
        return tickets

    async def insert_nonce(
        self,
        nonce: str,
        *,
        request_id: str,
        action: str,
        expires_at: int,
    ) -> None:
        async with self._lock:
            await self._conn.execute(
                """
                INSERT INTO approval_nonces(nonce, request_id, action, expires_at, used_at)
                VALUES (?, ?, ?, ?, NULL)
                """,
                (nonce, request_id, action, int(expires_at)),
            )
            await self._conn.commit()

    async def txn_consume_nonce(
        self,
        nonce: str,
        *,
        request_id: str,
        action: str,
        now: int,
    ) -> dict[str, Any]:
        """BEGIN IMMEDIATE：校验 nonce 绑定的单号与动作，用过即废。"""

        async with self._lock:
            return await immediate_consume_nonce(
                self._conn, nonce, request_id=request_id, action=action, now=now
            )

    async def expire_nonces(self, now: int, nonce_ttl_seconds: int) -> None:
        async with self._lock:
            await self._conn.execute(
                "DELETE FROM approval_nonces WHERE expires_at <= ?",
                (int(now),),
            )
            await self._conn.execute(
                "DELETE FROM approval_nonces WHERE used_at IS NOT NULL AND used_at + ? <= ?",
                (int(nonce_ttl_seconds), int(now)),
            )
            await self._conn.commit()

    async def txn_approve(self, request_id: str, *, decided_by: str, now: str) -> dict[str, Any]:
        async with self._lock:
            return await immediate_approve(self._conn, request_id, decided_by=decided_by, now=now)

    async def txn_reject(
        self,
        request_id: str,
        *,
        decided_by: str,
        now: str,
        decision_note: str | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            return await immediate_reject(
                self._conn, request_id, decided_by=decided_by, now=now, decision_note=decision_note
            )

    async def txn_expire(self, request_id: str, *, now: str) -> dict[str, Any]:
        async with self._lock:
            return await immediate_expire(self._conn, request_id, now=now)

    async def txn_acknowledge(
        self,
        request_id: str,
        *,
        acked_by: str,
        now: str,
        decision_note: str | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            return await immediate_acknowledge(
                self._conn, request_id, acked_by=acked_by, now=now, decision_note=decision_note
            )

    async def txn_mark_command_sent(self, request_id: str, *, now: str | None = None) -> dict[str, Any]:
        async with self._lock:
            return await immediate_mark_command_sent(self._conn, request_id, now=now)

    async def txn_finish_control(self, request_id: str, **kwargs: Any) -> dict[str, Any]:
        async with self._lock:
            return await immediate_finish_control(self._conn, request_id, **kwargs)

    async def txn_recover_running(self, request_id: str, *, now: str) -> dict[str, Any]:
        async with self._lock:
            return await immediate_recover_running(self._conn, request_id, now=now)


    async def prune_all_history(self, now: int, status_history_hours: int) -> int:
        async with self._lock:
            cutoff = now - status_history_hours * 3600
            cur = await self._conn.execute(
                "DELETE FROM status_history WHERE collected_at < ?",
                (cutoff,),
            )
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            await self._conn.commit()
            if deleted:
                await self._checkpoint_and_reclaim_unlocked()
            return deleted

    async def prune_finished_controls(self, now: int, control_retain_days: int) -> int:
        """删除超过保留期的已结束单。未结束单不会被本函数删除。"""

        cutoff = now - control_retain_days * 86400
        end_expr = sql_control_end_time_expr()
        async with self._lock:
            cur = await self._conn.execute(
                f"""
                DELETE FROM control_requests
                WHERE status NOT IN ('pending', 'running', 'uncertain')
                  AND ({end_expr}) IS NOT NULL
                  AND ({end_expr}) < ?
                """,
                (cutoff,),
            )
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            await self._conn.commit()
            if deleted:
                await self._checkpoint_and_reclaim_unlocked()
            return deleted

    async def clear_finished_control_payloads(self) -> int:
        """清空已结束单中的大字段，保留 request_id、status、时间和 error。未结束单不动。"""

        async with self._lock:
            cur = await self._conn.execute(
                """
                UPDATE control_requests
                SET result_excerpt=NULL, readback_json=NULL, command_text=NULL
                WHERE status NOT IN ('pending', 'running', 'uncertain')
                  AND (
                    result_excerpt IS NOT NULL OR readback_json IS NOT NULL
                    OR command_text IS NOT NULL
                  )
                """
            )
            updated = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            await self._conn.commit()
            if updated:
                await self._checkpoint_and_reclaim_unlocked()
            return updated

    async def delete_oldest_finished_controls(self, limit: int = 20) -> int:
        """按结束时间从早到晚删除尚未满保留期的已结束单。未结束单不删。"""

        end_expr = sql_control_end_time_expr()
        async with self._lock:
            cur = await self._conn.execute(
                f"""
                SELECT request_id FROM control_requests
                WHERE status NOT IN ('pending', 'running', 'uncertain')
                ORDER BY ({end_expr}) ASC, request_id ASC
                LIMIT ?
                """,
                (limit,),
            )
            ids = [row[0] for row in await cur.fetchall()]
            if not ids:
                return 0
            placeholders = ",".join("?" * len(ids))
            cur = await self._conn.execute(
                f"DELETE FROM control_requests WHERE request_id IN ({placeholders})",
                ids,
            )
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            await self._conn.commit()
            if deleted:
                await self._checkpoint_and_reclaim_unlocked()
            return deleted

    async def count_finished_controls(self) -> int:
        async with self._lock:
            cur = await self._conn.execute(
                """
                SELECT COUNT(*) FROM control_requests
                WHERE status NOT IN ('pending', 'running', 'uncertain')
                """
            )
            row = await cur.fetchone()
            return int(row[0]) if row else 0

    async def downsample_old_history(self, now: int, history_max_points: int) -> int:
        """将 3 小时之前的 status_history 就地按极值算法抽样。最近 3 小时全量保留。"""

        cutoff = now - RECENT_HISTORY_SECONDS
        async with self._lock:
            cur = await self._conn.execute("SELECT DISTINCT alias FROM status_history")
            aliases = [row[0] for row in await cur.fetchall()]
            deleted_total = 0
            for alias in aliases:
                old_points = await self._load_history_unlocked(alias, 0, cutoff - 1)
                if not old_points:
                    continue
                kept = downsample_history(old_points, history_max_points).points
                kept_keys = {(p.collected_at, json.dumps(p.snapshot, ensure_ascii=False, separators=(",", ":"))) for p in kept}
                # 删除未被保留的旧点；最近窗口不动。
                cur = await self._conn.execute(
                    """
                    SELECT id, collected_at, snapshot_json FROM status_history
                    WHERE alias=? AND collected_at < ?
                    """,
                    (alias, cutoff),
                )
                rows = await cur.fetchall()
                drop_ids = [row[0] for row in rows if (row[1], row[2]) not in kept_keys]
                if not drop_ids:
                    continue
                placeholders = ",".join("?" * len(drop_ids))
                cur = await self._conn.execute(
                    f"DELETE FROM status_history WHERE id IN ({placeholders})",
                    drop_ids,
                )
                deleted_total += cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else len(drop_ids)
            if deleted_total:
                await self._conn.commit()
                await self._checkpoint_and_reclaim_unlocked()
            else:
                await self._conn.commit()
            return deleted_total

    async def trim_oldest_history_beyond_recent(self, now: int, limit: int = 50) -> int:
        """删除 3 小时之前最旧的若干历史点。最近 3 小时全量保留。"""

        cutoff = now - RECENT_HISTORY_SECONDS
        async with self._lock:
            cur = await self._conn.execute(
                """
                SELECT id FROM status_history
                WHERE collected_at < ?
                ORDER BY collected_at ASC, id ASC
                LIMIT ?
                """,
                (cutoff, limit),
            )
            ids = [row[0] for row in await cur.fetchall()]
            if not ids:
                return 0
            placeholders = ",".join("?" * len(ids))
            cur = await self._conn.execute(
                f"DELETE FROM status_history WHERE id IN ({placeholders})",
                ids,
            )
            deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
            await self._conn.commit()
            if deleted:
                await self._checkpoint_and_reclaim_unlocked()
            return deleted

    async def count_history_beyond_recent(self, now: int) -> int:
        cutoff = now - RECENT_HISTORY_SECONDS
        async with self._lock:
            cur = await self._conn.execute(
                "SELECT COUNT(*) FROM status_history WHERE collected_at < ?",
                (cutoff,),
            )
            row = await cur.fetchone()
            return int(row[0]) if row else 0

    async def wal_checkpoint(self) -> None:
        async with self._lock:
            await self._checkpoint_unlocked()

    async def _checkpoint_unlocked(self) -> None:
        cur = await self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        await cur.fetchall()
        await cur.close()

    async def _checkpoint_and_reclaim_unlocked(self) -> None:
        await self._checkpoint_unlocked()
        if self.incremental_vacuum_enabled:
            cur = await self._conn.execute("PRAGMA incremental_vacuum")
            await cur.fetchall()
            await cur.close()

    async def maybe_full_vacuum(self, *, now: int, has_running: bool) -> bool:
        """已有库无法增量回收时，按 UTC 日最多一次全量 VACUUM。不得在有 running 单时调用。"""

        if self.incremental_vacuum_enabled or has_running:
            return False
        from datetime import datetime, timezone

        today = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y%m%d")
        if self._last_full_vacuum_utc_date == today:
            return False
        async with self._lock:
            if self._last_full_vacuum_utc_date == today:
                return False
            await self._checkpoint_unlocked()
            cur = await self._conn.execute("VACUUM")
            await cur.fetchall()
            await cur.close()
            self._last_full_vacuum_utc_date = today
            return True

    @property
    def raw_connection(self) -> aiosqlite.Connection:
        return self._conn


def os_name_posix() -> bool:
    import os

    return os.name == "posix"


def os_chmod_600(path: Path) -> None:
    import os

    os.chmod(path, 0o600)
