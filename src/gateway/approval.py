"""控制单据与审批状态机（规格第 10.4、10.5、11 节）。

本模块提供建单、查询，以及批准、拒绝、过期、确认、写入 command_sent
等供测试和本机审批入口调用的函数。批准后才执行命令。
模型没有 apply 能力，也没有跳过审批的开关。

本机 HTTP 与 CLI 审批入口分别由 approve_http 与 approve_cli 提供；
本模块不监听端口。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from gateway.catalog import STATUS_ID, LoadedConfig
from gateway.config import device_name_index
from gateway.parse import parse_status
from gateway.redact import redact_text, redact_value
from gateway.runtime_log import RuntimeLog
from gateway.ssh_exec import SshManager
from gateway.store import (
    Store,
    immediate_acknowledge,
    immediate_approve,
    immediate_expire,
    immediate_finish_control,
    immediate_mark_command_sent,
    immediate_recover_running,
    immediate_reject,
)
from gateway.tools import _bind_params, error_result
from gateway.validate import prepare_command, render_bound_params

NowFn = Callable[[], float]
AuditFn = Callable[..., None]

ACTOR_V1 = "local"
REASON_MIN = 1
REASON_MAX = 500
RESULT_EXCERPT_CHARS = 4096
WAIT_SECONDS_MIN = 0
WAIT_SECONDS_MAX = 3600
OPEN_WAIT_STATUSES = frozenset({"pending", "running"})


def parse_wait_seconds(value: Any) -> tuple[bool, int | None]:
    """校验 get_control_request 的 wait_seconds。

    返回 (ok, parsed)。省略或 JSON null 时 parsed 为 None，表示走默认等待。
    合法整数（含 0）原样返回。布尔、其它类型、负数或大于 3600 时 ok 为 False。
    """

    if value is None:
        return True, None
    if type(value) is bool or type(value) is not int:
        return False, None
    if value < WAIT_SECONDS_MIN or value > WAIT_SECONDS_MAX:
        return False, None
    return True, value


def iso_utc(ts: float) -> str:
    """UTC 时间戳格式化为可比较的 ISO 8601（秒精度，Z 后缀）。"""

    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")



def _as_epoch(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def make_idempotency_key(alias: str, operation_id: str, params: dict[str, Any]) -> str:
    payload = json.dumps(
        {"alias": alias, "operation_id": operation_id, "params": params},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _excerpt(text: str) -> str:
    if len(text) <= RESULT_EXCERPT_CHARS:
        return text
    return text[:RESULT_EXCERPT_CHARS]


# 仅在标准错误非空时写入摘录，避免改变只有标准输出的成功单。
_STDERR_LABEL = "stderr:\n"


def _split_excerpt_budget(stdout_len: int, stderr_len: int, budget: int) -> tuple[int, int]:
    """把剩余字数分给标准输出和标准错误，尽量两段都留下前缀。"""

    if budget <= 0:
        return 0, 0
    if stdout_len + stderr_len <= budget:
        return stdout_len, stderr_len
    stdout_keep = min(stdout_len, budget // 2) if stdout_len else 0
    if stdout_len and stdout_keep == 0 and budget >= 2:
        stdout_keep = 1
    stderr_keep = min(stderr_len, budget - stdout_keep)
    if stderr_len and stderr_keep == 0 and budget >= 1:
        stderr_keep = 1
        stdout_keep = budget - stderr_keep
    leftover = budget - stdout_keep - stderr_keep
    if leftover:
        stdout_keep = min(stdout_len, stdout_keep + leftover)
    return stdout_keep, stderr_keep


def _result_excerpt(stdout: str, stderr: str) -> str:
    """组成控制单 result_excerpt。

    标准错误为空时只含标准输出。有标准错误时保留非空的标准输出，
    并在其后写入 stderr 段。总长度不超过 RESULT_EXCERPT_CHARS。
    库内保存原文，出口再脱敏（规格第 12、14 节）。
    """

    stdout = stdout or ""
    stderr = stderr or ""
    if not stderr:
        return _excerpt(stdout)
    stdout_part = stdout if (not stdout or stdout.endswith("\n")) else stdout + "\n"
    combined = stdout_part + _STDERR_LABEL + stderr
    if len(combined) <= RESULT_EXCERPT_CHARS:
        return combined
    budget = RESULT_EXCERPT_CHARS - len(_STDERR_LABEL)
    if budget <= 0:
        return _STDERR_LABEL[:RESULT_EXCERPT_CHARS]
    stdout_keep, stderr_keep = _split_excerpt_budget(len(stdout_part), len(stderr), budget)
    return stdout_part[:stdout_keep] + _STDERR_LABEL + stderr[:stderr_keep]



async def approval_preconditions(
    store: Store,
    loaded: LoadedConfig,
    alias: str,
    *,
    now: int,
) -> tuple[bool, str]:
    """批准前的现场检查：离线或快照超过最大年龄时不允许盲批。不改变单据。"""

    devices = {d.alias: d for d in loaded.devices}
    device = devices.get(alias)
    if device is None:
        return False, "unknown_device"
    if not device.enabled:
        return False, "device_disabled"
    runtime = await store.get_runtime(alias)
    if runtime is None or not runtime.get("reachable"):
        return False, "offline"
    collected = runtime.get("collected_at")
    snapshot = runtime.get("snapshot_json")
    if collected is None or not snapshot:
        return False, "offline"
    if now - int(collected) > loaded.gateway.max_snapshot_age_seconds:
        return False, "stale_data"
    return True, ""


class ControlService:
    """控制单据服务：MCP 只调用 request / get；执行发生在人工批准之后。"""

    def __init__(
        self,
        loaded: LoadedConfig,
        store: Store,
        ssh: SshManager,
        *,
        now_fn: NowFn | None = None,
        audit_append: AuditFn | None = None,
    ) -> None:
        self._loaded = loaded
        self._store = store
        self._ssh = ssh
        self._now = now_fn or time.time
        self._audit_append = audit_append
        self._devices = device_name_index(loaded.devices)
        self._inflight: dict[str, asyncio.Task[None]] = {}
        self._written_at: dict[str, float] = {}
        self._waiters: dict[str, set[asyncio.Event]] = {}
        self._shutting_down = False

    def _now_epoch(self) -> int:
        return int(self._now())

    def _audit(self, event: str, **fields: Any) -> None:
        if self._audit_append is None:
            return
        # 审计可含 command_text；不得含密钥、账号、令牌。
        safe = {
            k: v
            for k, v in fields.items()
            if k
            in {
                "request_id",
                "alias",
                "operation_id",
                "status",
                "error",
                "command_sent",
                "command_text",
                "reason",
                "detail",
                "decided_by",
                "acked_by",
            }
        }
        self._audit_append(event, **safe)

    async def request_control(
        self,
        device: Any,
        operation_id: Any,
        params: Any = None,
        reason: Any = None,
    ) -> dict[str, Any]:
        """立即返回：只建待审单或拒绝，不在本调用里执行命令。"""

        await self.expire_due()
        if params is None:
            params = {}
        if type(device) is not str or not device:
            return error_result("invalid_params")
        if type(operation_id) is not str or not operation_id:
            return error_result("invalid_params")
        if type(params) is not dict:
            return error_result("invalid_params")
        if type(reason) is not str or not (REASON_MIN <= len(reason) <= REASON_MAX):
            return error_result("invalid_params")

        dev = self._devices.get(device)
        if dev is None:
            return error_result("unknown_device")
        if not dev.enabled:
            return error_result("device_disabled")
        # 入口归一化：之后一律使用主 alias（规格第 10.7 节）
        device = dev.alias

        profile = self._loaded.profiles[dev.profile]
        op = profile.operation(operation_id)
        if op is None or op.kind != "control":
            return error_result("unknown_operation")

        bound, bind_err = _bind_params(op, params, self._loaded)
        if bind_err:
            return bind_err

        rendered = render_bound_params(op, bound)
        prepared = prepare_command(
            op.command,
            rendered,
            mode=op.mode,
            max_command_chars=self._loaded.gateway.max_command_chars,
        )
        if not prepared.ok or prepared.command_text is None:
            self._audit(
                "control_denied",
                alias=device,
                operation_id=operation_id,
                error="forbidden",
                detail=prepared.reason,
            )
            return error_result("forbidden")
        command_text = prepared.command_text

        key = make_idempotency_key(device, operation_id, bound)
        existing_open = await self._store.get_open_control_for_alias(device)
        if existing_open is not None:
            if existing_open["status"] == "pending" and existing_open["idempotency_key"] == key:
                return {
                    "request_id": existing_open["request_id"],
                    "status": existing_open["status"],
                    "expires_at": existing_open["expires_at"],
                    "summary": op.summary,
                }
            self._audit(
                "control_denied",
                alias=device,
                operation_id=operation_id,
                error="busy",
                request_id=existing_open["request_id"],
            )
            return error_result("busy", request_id=existing_open["request_id"])

        if await self._store.count_pending() >= self._loaded.gateway.max_pending_requests:
            self._audit(
                "control_denied",
                alias=device,
                operation_id=operation_id,
                error="too_many_requests",
            )
            return error_result("too_many_requests")

        now = self._now_epoch()
        requested_at = str(now)
        expires_at = str(now + self._loaded.gateway.approval_ttl_seconds)
        request_id = str(uuid.uuid4())
        params_json = json.dumps(bound, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        try:
            await self._store.insert_control(
                {
                    "request_id": request_id,
                    "alias": device,
                    "operation_id": operation_id,
                    "params_json": params_json,
                    "reason": reason,
                    "actor": ACTOR_V1,
                    "status": "pending",
                    "command_text": command_text,
                    "command_sent": None,
                    "error": None,
                    "result_excerpt": None,
                    "exit_code": None,
                    "readback_json": None,
                    "readback_error": None,
                    "decided_by": None,
                    "acked_by": None,
                    "decision_note": None,
                    "idempotency_key": key,
                    "requested_at": requested_at,
                    "expires_at": expires_at,
                    "decided_at": None,
                    "finished_at": None,
                }
            )
        except sqlite3.IntegrityError:
            raced = await self._store.get_open_control_for_alias(device)
            if raced is not None and raced["status"] == "pending" and raced["idempotency_key"] == key:
                return {
                    "request_id": raced["request_id"],
                    "status": raced["status"],
                    "expires_at": raced["expires_at"],
                    "summary": op.summary,
                }
            existing_id = raced["request_id"] if raced is not None else None
            extra = {"request_id": existing_id} if existing_id else {}
            return error_result("busy", **extra)

        self._audit(
            "control_requested",
            request_id=request_id,
            alias=device,
            operation_id=operation_id,
            status="pending",
            command_text=command_text,
        )
        return {
            "request_id": request_id,
            "status": "pending",
            "expires_at": expires_at,
            "summary": op.summary,
        }

    async def get_control_request(
        self,
        request_id: Any,
        wait_seconds: Any = None,
    ) -> dict[str, Any]:
        """查询一张控制单。默认等到结束态；wait_seconds=0 立即返回当前状态。不含 command_text。"""

        ok, parsed_wait = parse_wait_seconds(wait_seconds)
        if not ok:
            return error_result("invalid_params")
        if type(request_id) is not str or not request_id:
            return error_result("invalid_params")
        await self.expire_due()
        ticket = await self._store.get_control(request_id)
        if ticket is None:
            return error_result("not_found")
        if ticket["status"] not in OPEN_WAIT_STATUSES or parsed_wait == 0:
            return self._public_ticket(ticket)
        budget = self._wait_budget_seconds(ticket, parsed_wait)
        if budget <= 0:
            return self._public_ticket(ticket)
        return await self._wait_for_terminal(request_id, budget)

    def _command_timeout_for_ticket(self, ticket: dict[str, Any]) -> int:
        default = int(self._loaded.gateway.default_command_timeout_seconds)
        dev = self._devices.get(ticket["alias"])
        if dev is None:
            return default
        profile = self._loaded.profiles.get(dev.profile)
        if profile is None:
            return default
        op = profile.operation(ticket["operation_id"])
        if op is None or op.timeout_seconds is None:
            return default
        return int(op.timeout_seconds)

    def _wait_cap_seconds(self, ticket: dict[str, Any]) -> int:
        now = self._now_epoch()
        expires_at = _as_epoch(ticket["expires_at"])
        remaining = max(0, (expires_at if expires_at is not None else now) - now)
        cap = remaining + int(self._loaded.gateway.lock_wait_seconds) + self._command_timeout_for_ticket(ticket)
        return min(WAIT_SECONDS_MAX, cap)

    def _wait_budget_seconds(self, ticket: dict[str, Any], wait_seconds: int | None) -> int:
        cap = self._wait_cap_seconds(ticket)
        if wait_seconds is None:
            return cap
        return min(int(wait_seconds), cap)

    def _add_waiter(self, request_id: str, event: asyncio.Event) -> None:
        self._waiters.setdefault(request_id, set()).add(event)

    def _remove_waiter(self, request_id: str, event: asyncio.Event) -> None:
        events = self._waiters.get(request_id)
        if not events:
            return
        events.discard(event)
        if not events:
            self._waiters.pop(request_id, None)

    def _notify_ticket_waiters(self, request_id: str) -> None:
        for event in list(self._waiters.get(request_id, ())):
            event.set()

    async def _wait_for_terminal(self, request_id: str, budget: int) -> dict[str, Any]:
        deadline = time.monotonic() + float(budget)
        event = asyncio.Event()
        self._add_waiter(request_id, event)
        try:
            while True:
                await self.expire_due()
                ticket = await self._store.get_control(request_id)
                if ticket is None:
                    return error_result("not_found")
                if ticket["status"] not in OPEN_WAIT_STATUSES:
                    return self._public_ticket(ticket)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self._public_ticket(ticket)
                sleep_for = remaining
                if ticket["status"] == "pending":
                    expires_at = _as_epoch(ticket["expires_at"])
                    if expires_at is not None:
                        until_expire = expires_at - self._now_epoch()
                        if until_expire <= 0:
                            sleep_for = min(sleep_for, 0.05)
                        else:
                            sleep_for = min(sleep_for, float(until_expire))
                try:
                    await asyncio.wait_for(event.wait(), timeout=sleep_for)
                except asyncio.TimeoutError:
                    pass
                else:
                    event.clear()
        finally:
            self._remove_waiter(request_id, event)

    def _public_ticket(self, ticket: dict[str, Any]) -> dict[str, Any]:
        now = self._now_epoch()
        status = ticket["status"]
        command_sent = ticket["command_sent"]
        error = ticket["error"]
        needs_human_ack = status == "uncertain"
        if status == "uncertain":
            retry_allowed = False
        elif status in {"pending", "running"}:
            retry_allowed = False
        else:
            retry_allowed = True

        params: Any = {}
        if ticket["params_json"]:
            try:
                params = json.loads(ticket["params_json"])
            except json.JSONDecodeError:
                params = {}

        readback: Any = None
        if ticket["readback_json"]:
            try:
                parsed = json.loads(ticket["readback_json"])
            except json.JSONDecodeError:
                parsed = None
            if parsed is not None:
                readback = redact_value(parsed)

        excerpt = ticket["result_excerpt"]
        if type(excerpt) is str:
            excerpt = redact_text(excerpt)

        body: dict[str, Any] = {
            "request_id": ticket["request_id"],
            "device": ticket["alias"],
            "operation_id": ticket["operation_id"],
            "params": params,
            "reason": ticket["reason"],
            "actor": ticket["actor"],
            "status": status,
            "command_sent": command_sent,
            "error": error,
            "readback": readback,
            "readback_error": ticket["readback_error"],
            "decided_by": ticket["decided_by"],
            "acked_by": ticket["acked_by"],
            "decision_note": ticket["decision_note"],
            "requested_at": _as_epoch(ticket["requested_at"]),
            "expires_at": _as_epoch(ticket["expires_at"]),
            "decided_at": _as_epoch(ticket["decided_at"]),
            "finished_at": _as_epoch(ticket["finished_at"]),
            "exit_code": ticket["exit_code"],
            "result_excerpt": excerpt,
            "retry_allowed": retry_allowed,
            "needs_human_ack": needs_human_ack,
        }
        if now < int(ticket["requested_at"]):
            body["clock_anomaly"] = True
            self._audit("clock_anomaly", request_id=ticket["request_id"], alias=ticket["alias"])
        return body

    async def expire_due(self) -> list[dict[str, Any]]:
        """扫描并过期到期的 pending 单。时钟回拨（now < requested_at）不推进。"""

        now = str(self._now_epoch())
        expired: list[dict[str, Any]] = []
        for ticket in await self._store.list_pending():
            result = await self._store.txn_expire(ticket["request_id"], now=now)
            if result["ok"]:
                expired.append(result["ticket"])
                self._notify_ticket_waiters(ticket["request_id"])
                self._audit(
                    "expired",
                    request_id=ticket["request_id"],
                    alias=ticket["alias"],
                    operation_id=ticket["operation_id"],
                    status="expired",
                )
            elif result["reason"] == "clock_anomaly":
                self._audit("clock_anomaly", request_id=ticket["request_id"], alias=ticket["alias"])
        return expired

    async def approve(self, request_id: str, *, decided_by: str, decision_note: str | None = None) -> dict[str, Any]:
        """人工批准：事务内 pending→running，然后在事务外抢锁并执行。"""

        if type(request_id) is not str or not request_id:
            return {"ok": False, "reason": "invalid_params", "ticket": None}
        if type(decided_by) is not str or not decided_by.strip():
            return {"ok": False, "reason": "invalid_params", "ticket": None}
        if self._shutting_down:
            ticket = await self._store.get_control(request_id)
            return {"ok": False, "reason": "shutting_down", "ticket": ticket}
        await self.expire_due()
        now = str(self._now_epoch())
        result = await self._store.txn_approve(
            request_id,
            decided_by=decided_by.strip(),
            now=now,
        )
        if result["reason"] == "clock_anomaly":
            self._audit("clock_anomaly", request_id=request_id)
            return result
        if result["reason"] == "expired":
            self._audit("expired", request_id=request_id, status="expired")
            return result
        if not result["ok"] or result["ticket"] is None:
            return result
        ticket = result["ticket"]
        self._audit(
            "approved",
            request_id=request_id,
            alias=ticket["alias"],
            operation_id=ticket["operation_id"],
            status="running",
            decided_by=decided_by.strip(),
        )
        task = asyncio.create_task(self._run_approved(ticket), name=f"control-{request_id}")
        self._inflight[request_id] = task
        task.add_done_callback(lambda _t, rid=request_id: self._inflight.pop(rid, None))
        return result

    async def reject(self, request_id: str, *, decided_by: str, decision_note: str | None = None) -> dict[str, Any]:
        if type(request_id) is not str or not request_id or type(decided_by) is not str or not decided_by.strip():
            return {"ok": False, "reason": "invalid_params", "ticket": None}
        await self.expire_due()
        now = str(self._now_epoch())
        result = await self._store.txn_reject(
            request_id,
            decided_by=decided_by.strip(),
            now=now,
            decision_note=decision_note,
        )
        if result["reason"] == "clock_anomaly":
            self._audit("clock_anomaly", request_id=request_id)
            return result
        if result["reason"] == "expired":
            self._audit("expired", request_id=request_id, status="expired")
            return result
        if result["ok"]:
            self._notify_ticket_waiters(request_id)
            self._audit(
                "rejected",
                request_id=request_id,
                decided_by=decided_by.strip(),
                status="rejected",
            )
        return result

    async def expire(self, request_id: str) -> dict[str, Any]:
        now = str(self._now_epoch())
        result = await self._store.txn_expire(request_id, now=now)
        if result["reason"] == "clock_anomaly":
            self._audit("clock_anomaly", request_id=request_id)
        elif result["ok"]:
            ticket = result["ticket"] or {}
            self._notify_ticket_waiters(request_id)
            self._audit(
                "expired",
                request_id=request_id,
                alias=ticket.get("alias"),
                status="expired",
            )
        return result

    async def acknowledge(
        self,
        request_id: str,
        *,
        acked_by: str,
        decision_note: str | None = None,
    ) -> dict[str, Any]:
        if type(request_id) is not str or not request_id or type(acked_by) is not str or not acked_by.strip():
            return {"ok": False, "reason": "invalid_params", "ticket": None}
        current = await self._store.get_control(request_id)
        if current is not None and current.get("readback_error") and not (type(decision_note) is str and decision_note.strip()):
            return {"ok": False, "reason": "note_required", "ticket": current}
        now = str(self._now_epoch())
        result = await self._store.txn_acknowledge(
            request_id,
            acked_by=acked_by.strip(),
            now=now,
            decision_note=decision_note,
        )
        if result["ok"]:
            self._notify_ticket_waiters(request_id)
            self._audit(
                "acknowledged",
                request_id=request_id,
                acked_by=acked_by.strip(),
                status="acknowledged",
            )
        return result

    async def recover_running(self) -> list[dict[str, Any]]:
        """启动时把遗留 running 记为 uncertain / gateway_restarted。"""

        now = str(self._now_epoch())
        recovered: list[dict[str, Any]] = []
        for ticket in await self._store.list_running():
            result = await self._store.txn_recover_running(
                ticket["request_id"],
                now=now,
            )
            if result["ok"] and result["ticket"] is not None:
                recovered.append(result["ticket"])
                self._notify_ticket_waiters(ticket["request_id"])
                self._audit(
                    "uncertain",
                    request_id=ticket["request_id"],
                    alias=ticket["alias"],
                    error="gateway_restarted",
                    status="uncertain",
                )
        return recovered

    async def wait_inflight(self, request_id: str | None = None) -> None:
        if request_id is not None:
            task = self._inflight.get(request_id)
            if task is not None:
                await task
            return
        tasks = list(self._inflight.values())
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def begin_shutdown(self) -> None:
        """收尾：不再批准新单，只等已经 running 的命令。"""

        self._shutting_down = True

    async def wait_inflight_shutdown(self) -> None:
        """stdin 关闭或信号后的等待。

        字节已写入：剩余等待从写入时刻起算（执行路径本身按 timeout_seconds 计算）。
        尚未写入：最多再等 ssh_connect_timeout_seconds，然后记 send_failed。
        """

        self.begin_shutdown()
        connect_timeout = float(self._loaded.gateway.ssh_connect_timeout_seconds)
        for request_id, task in list(self._inflight.items()):
            ticket = await self._store.get_control(request_id)
            already_written = request_id in self._written_at or (
                ticket is not None and ticket["command_sent"] is True
            )
            if already_written:
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
                continue
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=connect_timeout)
            except asyncio.TimeoutError:
                ticket = await self._store.get_control(request_id)
                still_unsent = ticket is not None and ticket["status"] == "running" and not ticket["command_sent"]
                if still_unsent:
                    task.cancel()
                    try:
                        await task
                    except (asyncio.CancelledError, Exception):
                        pass
                else:
                    try:
                        await task
                    except (asyncio.CancelledError, Exception):
                        pass
            except (asyncio.CancelledError, Exception):
                pass

    async def _run_approved(self, ticket: dict[str, Any]) -> None:
        request_id = ticket["request_id"]
        alias = ticket["alias"]
        self._ssh.begin_control_wait(alias)
        try:
            await self._execute_control(ticket)
        except asyncio.CancelledError:
            current = await self._store.get_control(request_id)
            if (
                current is not None
                and current["status"] == "running"
                and not current["command_sent"]
            ):
                await self._finish_send_failed(
                    request_id,
                    alias,
                    detail="send_failed",
                    now=str(self._now_epoch()),
                )
            raise
        finally:
            self._ssh.end_control_wait(alias)
            self._notify_ticket_waiters(request_id)

    async def _execute_control(self, ticket: dict[str, Any]) -> None:
        request_id = ticket["request_id"]
        alias = ticket["alias"]
        now = str(self._now_epoch())
        dev = self._devices.get(alias)
        if dev is None:
            await self._finish_send_failed(request_id, alias, detail="unknown_device", now=now)
            return
        profile = self._loaded.profiles[dev.profile]
        op = profile.operation(ticket["operation_id"])
        if op is None or op.kind != "control":
            await self._finish_send_failed(request_id, alias, detail="unknown_operation", now=now)
            return

        try:
            bound = json.loads(ticket["params_json"] or "{}")
        except json.JSONDecodeError:
            bound = {}
        if type(bound) is not dict:
            bound = {}
        rendered = render_bound_params(op, bound)
        saved = ticket["command_text"]
        prepared = prepare_command(
            op.command,
            rendered,
            mode=op.mode,
            max_command_chars=self._loaded.gateway.max_command_chars,
            saved_command_text=saved,
        )
        if not prepared.ok or prepared.command_text is None or prepared.command_text != saved:
            detail = prepared.reason if prepared.reason else "command_mismatch"
            await self._finish_send_failed(request_id, alias, detail=detail, now=str(self._now_epoch()))
            return
        command_text = prepared.command_text

        timeout = op.timeout_seconds or self._loaded.gateway.default_command_timeout_seconds

        async def mark_sent() -> None:
            self._written_at[request_id] = time.monotonic()
            await self._store.txn_mark_command_sent(request_id)

        result = await self._ssh.exec_command(
            alias,
            command_text,
            timeout_seconds=timeout,
            lock_wait_seconds=float(self._loaded.gateway.lock_wait_seconds),
            on_bytes_written=mark_sent,
            account="control",
        )

        now = str(self._now_epoch())
        excerpt = _result_excerpt(result.text, result.stderr_text)
        if not result.bytes_written:
            await self._finish_send_failed(
                request_id,
                alias,
                detail=result.error or "send_failed",
                now=now,
            )
            return

        if result.error == "timeout" or (result.error is not None and result.exit_code is None):
            await self._store.txn_finish_control(
                request_id,
                status="uncertain",
                error="timeout",
                command_sent=True,
                result_excerpt=excerpt,
                exit_code=result.exit_code,
                now=now,
                only_if_status="running",
            )
            self._audit(
                "uncertain",
                request_id=request_id,
                alias=alias,
                error="timeout",
                command_sent=True,
                status="uncertain",
            )
            await self._readback(ticket, only_if_status="uncertain")
            return

        if result.exit_code == 0 and result.error is None:
            await self._store.txn_finish_control(
                request_id,
                status="succeeded",
                error=None,
                command_sent=True,
                result_excerpt=excerpt,
                exit_code=0,
                now=now,
                only_if_status="running",
            )
            self._audit(
                "control_finished",
                request_id=request_id,
                alias=alias,
                status="succeeded",
                command_sent=True,
            )
            await self._readback(ticket, only_if_status="succeeded")
            return

        await self._store.txn_finish_control(
            request_id,
            status="failed",
            error="exec_failed",
            command_sent=True,
            result_excerpt=excerpt,
            exit_code=result.exit_code,
            now=now,
            only_if_status="running",
        )
        self._audit(
            "control_finished",
            request_id=request_id,
            alias=alias,
            error="exec_failed",
            command_sent=True,
            status="failed",
        )
        await self._readback(ticket, only_if_status="failed")

    async def _finish_send_failed(
        self,
        request_id: str,
        alias: str,
        *,
        detail: str,
        now: str,
    ) -> None:
        await self._store.txn_finish_control(
            request_id,
            status="failed",
            error="send_failed",
            command_sent=False,
            result_excerpt=detail,
            now=now,
            only_if_status="running",
        )
        self._audit(
            "control_finished",
            request_id=request_id,
            alias=alias,
            error="send_failed",
            detail=detail,
            command_sent=False,
            status="failed",
        )

    async def _readback(self, ticket: dict[str, Any], *, only_if_status: str) -> None:
        alias = ticket["alias"]
        request_id = ticket["request_id"]
        dev = self._devices.get(alias)
        if dev is None:
            return
        profile = self._loaded.profiles[dev.profile]
        status_op = profile.operation(STATUS_ID)
        if status_op is None or not status_op.command:
            await self._store.txn_finish_control(
                request_id,
                status=only_if_status,
                error=(await self._store.get_control(request_id) or {}).get("error"),
                readback_error="unknown_operation",
                now=str(self._now_epoch()),
                only_if_status=only_if_status,
            )
            return
        timeout = status_op.timeout_seconds or self._loaded.gateway.default_command_timeout_seconds
        # 回读不计入 AI 额度；仍占用设备锁（此时控制等待标记仍有效，AI 读保持 busy）。
        result = await self._ssh.exec_command(
            alias,
            status_op.command,
            timeout_seconds=timeout,
            lock_wait_seconds=float(self._loaded.gateway.lock_wait_seconds),
        )
        current = await self._store.get_control(request_id)
        if current is None:
            return
        error = current["error"]
        excerpt = current["result_excerpt"]
        exit_code = current["exit_code"]
        if result.error or result.exit_code not in (0, None):
            await self._store.txn_finish_control(
                request_id,
                status=only_if_status,
                error=error,
                result_excerpt=excerpt,
                exit_code=exit_code,
                readback_error=result.error or "parse_error",
                command_sent=True,
                now=str(self._now_epoch()),
                only_if_status=only_if_status,
            )
            return
        parsed = parse_status(result.text, status_op.format or "kv")
        if not parsed.ok:
            await self._store.txn_finish_control(
                request_id,
                status=only_if_status,
                error=error,
                result_excerpt=excerpt,
                exit_code=exit_code,
                readback_error="parse_error",
                command_sent=True,
                now=str(self._now_epoch()),
                only_if_status=only_if_status,
            )
            return
        readback_json = json.dumps(parsed.snapshot or {}, ensure_ascii=False, separators=(",", ":"))
        await self._store.txn_finish_control(
            request_id,
            status=only_if_status,
            error=error,
            result_excerpt=excerpt,
            exit_code=exit_code,
            readback_json=readback_json,
            readback_error=None,
            command_sent=True,
            now=str(self._now_epoch()),
            only_if_status=only_if_status,
        )


async def run_expiry_loop(
    service: ControlService,
    stop: asyncio.Event,
    *,
    interval: float = 5.0,
    runtime_log: RuntimeLog | None = None,
    on_maintenance: Callable[[], Any] | None = None,
) -> None:
    """轻量过期扫描。工具调用与审批入口也会扫描。容量回收在扫描之后，不堵住审批。"""

    while not stop.is_set():
        try:
            await service.expire_due()
        except Exception as exc:
            if runtime_log is not None:
                # 只记异常类型，不写令牌、命令原文或异常参数。
                runtime_log.write(f"expiry scan failed error={type(exc).__name__}")
        if on_maintenance is not None:
            try:
                maybe = on_maintenance()
                if asyncio.iscoroutine(maybe) or asyncio.isfuture(maybe):
                    await maybe
            except Exception as exc:
                if runtime_log is not None:
                    runtime_log.write(f"capacity maintenance failed error={type(exc).__name__}")
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            continue
