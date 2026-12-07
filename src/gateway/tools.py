"""MCP 工具的业务实现（规格第 10.1–10.6 节）。

只读工具由 ReadService 提供。控制工具的建单与查询由 ControlService 提供，
不在工具调用里执行命令。失败只使用第 10.6 节的 error 枚举。
出口正文已经脱敏。不把设备账号、密钥、真实命令或审批令牌写入返回值。
本模块不监听端口，不提供审批入口。
"""

from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any

from gateway.catalog import LOGS_HISTORY_ID, STATUS_HISTORY_ID, STATUS_ID, LoadedConfig, Operation, ParamSpec
from gateway.logs_history import (
    LOGS_HISTORY_TIME_PARAMS,
    bind_logs_history_times,
    format_logs_history,
    is_logs_history_time_param,
)
from gateway.parse import parse_status
from gateway.redact import redact_text, redact_value
from gateway.ssh_exec import ExecResult, SshManager, decode_output, truncate_output
from gateway.store import Store
from gateway.validate import (
    REASON_FORBIDDEN,
    REASON_INVALID_PARAMS,
    prepare_command,
    render_bool,
    render_int,
    validate_enum_value,
    validate_filter_value,
    validate_int_value,
)

TOOL_ERRORS = frozenset(
    {
        "unknown_device",
        "device_disabled",
        "unknown_operation",
        "invalid_params",
        "forbidden",
        "busy",
        "rate_limited",
        "too_many_requests",
        "stale_data",
        "ssh_failed",
        "timeout",
        "parse_error",
        "not_found",
        # 读操作：命令已写出且设备非零退出。冻结 0.4.8 第 10.6、15 节正式列入读侧
        # exec_failed。不得把空 stdout 做成成功空窗；不得把设备 stderr/stdout 原文回给模型。
        "exec_failed",
    }
)

NowFn = Callable[[], int]


def error_result(code: str, **extra: Any) -> dict[str, Any]:
    if code not in TOOL_ERRORS:
        code = "invalid_params"
    payload = {"error": code}
    payload.update(extra)
    return payload


def public_param(spec: ParamSpec) -> dict[str, Any]:
    body: dict[str, Any] = {"name": spec.name, "type": spec.type}
    if spec.values is not None:
        body["values"] = list(spec.values)
    if spec.min is not None:
        body["min"] = spec.min
    if spec.max is not None:
        body["max"] = spec.max
    if spec.has_default:
        body["default"] = spec.default
    if spec.max_length is not None:
        body["max_length"] = spec.max_length
    return body


class RateLimiter:
    """按设备、按窗口的次数限制。超限不排队。"""

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def allow(self, device: str, kind: str, *, now: float, limit: int) -> bool:
        q = self._events[(device, kind)]
        cutoff = now - 60.0
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


class ReadService:
    """只读工具服务。测试可直接调用，不必经过 MCP stdio。"""

    def __init__(
        self,
        loaded: LoadedConfig,
        store: Store,
        ssh: SshManager,
        *,
        now_fn: NowFn | None = None,
        audit_append: Callable[..., None] | None = None,
    ) -> None:
        self._loaded = loaded
        self._store = store
        self._ssh = ssh
        self._now = now_fn or (lambda: int(time.time()))
        self._audit_append = audit_append
        self._rates = RateLimiter()
        self._devices = {d.alias: d for d in loaded.devices}

    def _audit(self, **fields: Any) -> None:
        if self._audit_append is None:
            return
        safe = {k: v for k, v in fields.items() if k in {"alias", "operation_id", "error", "result"}}
        self._audit_append("read", **safe)

    def _device_or_error(self, alias: Any) -> tuple[Any, dict[str, Any] | None]:
        if type(alias) is not str or not alias:
            return None, error_result("invalid_params")
        device = self._devices.get(alias)
        if device is None:
            return None, error_result("unknown_device")
        if not device.enabled:
            return None, error_result("device_disabled")
        return device, None

    async def list_devices(self) -> dict[str, Any]:
        now = self._now()
        gw = self._loaded.gateway
        items: list[dict[str, Any]] = []
        for device in self._loaded.devices:
            runtime = await self._store.get_runtime(device.alias)
            collected = runtime["collected_at"] if runtime else None
            age = None if collected is None else now - int(collected)
            snapshot_usable = (
                collected is not None
                and runtime is not None
                and runtime.get("snapshot_json")
                and age is not None
                and age <= gw.max_snapshot_age_seconds
            )
            stale = age is not None and age > gw.stale_after_seconds
            items.append(
                {
                    "alias": device.alias,
                    "profile": device.profile,
                    "enabled": device.enabled,
                    "reachable": bool(runtime["reachable"]) if runtime else False,
                    "status_collected_at": collected,
                    "stale": stale,
                    "snapshot_usable": bool(snapshot_usable),
                }
            )
        return {"devices": items}

    async def list_operations(self, device: Any) -> dict[str, Any]:
        dev, err = self._device_or_error(device)
        if err:
            # 未启用也拒绝；不在清单则为 unknown_device
            if type(device) is str and device in self._devices and not self._devices[device].enabled:
                return error_result("device_disabled")
            return err
        profile = self._loaded.profiles[dev.profile]
        ops = []
        for op in profile.operations:
            ops.append(
                {
                    "operation_id": op.id,
                    "kind": op.kind,
                    "source": op.source,
                    "summary": op.summary,
                    "params": [public_param(p) for p in op.params],
                }
            )
        return {"operations": ops}

    async def read_device(
        self,
        device: Any,
        operation_id: Any,
        params: Any = None,
        freshness: Any = None,
    ) -> dict[str, Any]:
        if params is None:
            params = {}
        if type(operation_id) is not str or not operation_id:
            return error_result("invalid_params")
        if type(params) is not dict:
            return error_result("invalid_params")
        dev, err = self._device_or_error(device)
        if err:
            return err
        profile = self._loaded.profiles[dev.profile]
        op = profile.operation(operation_id)
        if op is None or op.kind != "read":
            return error_result("unknown_operation")

        fresh_err = _validate_freshness(op, freshness)
        if fresh_err:
            return fresh_err
        bound, bind_err = _bind_params(op, params, self._loaded, now_ms=self._now() * 1000)
        if bind_err:
            return bind_err

        if op.id == STATUS_HISTORY_ID or op.source == "local":
            return await self._read_history(dev.alias, bound)
        if op.id == STATUS_ID:
            return await self._read_status(dev.alias, op, bound, _freshness_value(op, freshness))
        return await self._read_live_generic(dev.alias, op, bound, _freshness_value(op, freshness))

    async def _rate(self, alias: str, kind: str) -> dict[str, Any] | None:
        gw = self._loaded.gateway
        limit = gw.ssh_reads_per_minute if kind == "ssh" else gw.local_reads_per_minute
        if not self._rates.allow(alias, kind, now=float(self._now()), limit=limit):
            return error_result("rate_limited")
        return None

    async def _read_history(self, alias: str, bound: dict[str, Any]) -> dict[str, Any]:
        limited = await self._rate(alias, "local")
        if limited:
            return limited
        minutes = bound["minutes"]
        result = await self._store.query_status_history(
            alias,
            minutes=minutes,
            now=self._now(),
            history_max_points=self._loaded.gateway.history_max_points,
        )
        points = []
        for point in result.points:
            points.append(
                {
                    "collected_at": point.collected_at,
                    "snapshot": redact_value(point.snapshot),
                }
            )
        self._audit(alias=alias, operation_id=STATUS_HISTORY_ID, result="ok")
        return {
            "operation_id": STATUS_HISTORY_ID,
            "points": points,
            "downsampled": result.downsampled,
            "total_points": result.total_points,
            "returned_points": result.returned_points,
            "truncated": result.truncated,
        }

    async def _read_status(self, alias: str, op: Operation, bound: dict[str, Any], freshness: str) -> dict[str, Any]:
        gw = self._loaded.gateway
        now = self._now()
        if freshness == "cache":
            limited = await self._rate(alias, "local")
            if limited:
                return limited
            runtime = await self._store.get_runtime(alias)
            collected = runtime["collected_at"] if runtime else None
            snapshot_json = runtime["snapshot_json"] if runtime else None
            if collected is None or not snapshot_json:
                self._audit(alias=alias, operation_id=STATUS_ID, error="stale_data")
                return error_result("stale_data")
            age = now - int(collected)
            if age > gw.max_snapshot_age_seconds:
                self._audit(alias=alias, operation_id=STATUS_ID, error="stale_data")
                return error_result("stale_data")
            try:
                snapshot = json.loads(snapshot_json)
            except json.JSONDecodeError:
                return error_result("stale_data")
            excerpt = runtime.get("raw_excerpt") or ""
            self._audit(alias=alias, operation_id=STATUS_ID, result="cache")
            return {
                "operation_id": STATUS_ID,
                "collected_at": int(collected),
                "stale": age > gw.stale_after_seconds,
                "snapshot": redact_value(snapshot) if isinstance(snapshot, dict) else {},
                "raw_excerpt": redact_text(excerpt) if excerpt else "",
            }
        return await self._read_status_live(alias, op)

    async def _read_status_live(self, alias: str, op: Operation) -> dict[str, Any]:
        if not isinstance(op.command, str):
            return error_result("invalid_params")
        prepared = prepare_command(op.command, {}, mode=op.mode or "cli", max_command_chars=self._loaded.gateway.max_command_chars)
        if not prepared.ok or not prepared.command_text:
            self._audit(alias=alias, operation_id=STATUS_ID, error="forbidden")
            return error_result("forbidden")
        result = await self._exec_ai(alias, prepared.command_text, op)
        if result.error == "busy":
            return error_result("busy")
        if result.error == "rate_limited":
            return error_result("rate_limited")
        now = self._now()
        hours = self._loaded.gateway.status_history_hours
        if result.error == "ssh_failed" or (result.error and not result.bytes_written):
            await self._store.record_reachable(alias, False, result.error or "ssh_failed")
            await self._store.prune_history(alias, now, hours)
            self._audit(alias=alias, operation_id=STATUS_ID, error=result.error or "ssh_failed")
            return error_result(result.error or "ssh_failed")
        if result.error:
            await self._store.record_reachable(alias, True, result.error)
            await self._store.prune_history(alias, now, hours)
            self._audit(alias=alias, operation_id=STATUS_ID, error=result.error)
            return error_result("timeout" if result.error == "timeout" else result.error)
        if result.bytes_written and result.exit_code not in (0, None):
            await self._store.record_reachable(alias, True, None)
            await self._store.prune_history(alias, now, hours)
            self._audit(alias=alias, operation_id=STATUS_ID, error="exec_failed")
            # 不把设备 stderr/stdout 原文回给模型
            return error_result("exec_failed")
        parsed = parse_status(result.text, op.format or "kv")
        excerpt = result.text
        if not parsed.ok or parsed.snapshot is None:
            await self._store.record_parse_failure(alias, "parse_error")
            await self._store.prune_history(alias, now, hours)
            self._audit(alias=alias, operation_id=STATUS_ID, error="parse_error")
            return error_result("parse_error", raw_excerpt=redact_text(excerpt))
        if parsed.unrecognized_lines:
            extra = "\n".join(parsed.unrecognized_lines)
            if extra and extra not in excerpt:
                excerpt = excerpt.rstrip("\n") + "\n" + extra
        await self._store.record_success_snapshot(alias, now, parsed.snapshot, excerpt)
        await self._store.prune_history(alias, now, hours)
        self._audit(alias=alias, operation_id=STATUS_ID, result="live")
        return {
            "operation_id": STATUS_ID,
            "collected_at": now,
            "stale": False,
            "snapshot": redact_value(parsed.snapshot),
            "raw_excerpt": redact_text(excerpt),
        }

    async def _read_live_generic(self, alias: str, op: Operation, bound: dict[str, Any], freshness: str) -> dict[str, Any]:
        # logs 等 live_only 读操作
        if freshness != "live":
            return error_result("invalid_params")
        rendered: dict[str, str] = {}
        for spec in op.params:
            if not spec.enters_command():
                continue
            value = bound[spec.name]
            if spec.type == "int":
                rendered[spec.name] = render_int(value)
            elif spec.type == "bool":
                rendered[spec.name] = render_bool(value)
            else:
                rendered[spec.name] = str(value)
        template: str | tuple[str, ...]
        if op.mode == "exec":
            if not isinstance(op.command, tuple):
                return error_result("invalid_params")
            template = op.command
        else:
            if not isinstance(op.command, str):
                return error_result("invalid_params")
            template = op.command
        prepared = prepare_command(
            template,
            rendered,
            mode=op.mode or "cli",
            max_command_chars=self._loaded.gateway.max_command_chars,
        )
        if not prepared.ok or not prepared.command_text:
            code = "forbidden" if prepared.reason == REASON_FORBIDDEN else "invalid_params"
            self._audit(alias=alias, operation_id=op.id, error=code)
            return error_result(code)
        result = await self._exec_ai(alias, prepared.command_text, op, keep_tail=(op.id == LOGS_HISTORY_ID))
        if result.error == "busy":
            return error_result("busy")
        if result.error == "rate_limited":
            return error_result("rate_limited")
        if result.error == "ssh_failed" or (result.error and not result.bytes_written):
            self._audit(alias=alias, operation_id=op.id, error=result.error or "ssh_failed")
            return error_result(result.error or "ssh_failed")
        if result.error:
            self._audit(alias=alias, operation_id=op.id, error="timeout")
            return error_result("timeout" if result.error == "timeout" else result.error)
        if result.bytes_written and result.exit_code not in (0, None):
            self._audit(alias=alias, operation_id=op.id, error="exec_failed")
            # 不把设备 stderr（可能含命令或路径）原样暴露给模型
            return error_result("exec_failed")
        if op.id == LOGS_HISTORY_ID:
            return self._finish_logs_history(alias, op, bound, result)
        log_text = result.text
        if result.stderr_text:
            if log_text and not log_text.endswith("\n"):
                log_text += "\n"
            log_text += result.stderr_text
        text, truncated, lines_requested, meta = _format_log_output(
            log_text,
            result.truncated,
            bound,
            self._loaded.gateway.max_output_bytes,
        )
        payload: dict[str, Any] = {
            "operation_id": op.id,
            "lines_requested": lines_requested,
            "lines_returned": len(text.splitlines()) if text else 0,
            "truncated": truncated,
            "text": redact_text(text),
        }
        payload.update(meta)
        self._audit(alias=alias, operation_id=op.id, result="ok")
        return payload

    def _finish_logs_history(
        self, alias: str, op: Operation, bound: dict[str, Any], result: ExecResult
    ) -> dict[str, Any]:
        formatted = format_logs_history(
            result.text,
            since_utc=int(bound["since_utc"]),
            until_utc=int(bound["until_utc"]),
            lines_requested=int(bound["lines"]),
            max_output_bytes=self._loaded.gateway.max_output_bytes,
            contains=bound["contains"] if type(bound.get("contains")) is str else None,
            already_truncated=result.truncated,
        )
        if formatted == "parse_error":
            self._audit(alias=alias, operation_id=op.id, error="parse_error")
            return error_result("parse_error")
        payload: dict[str, Any] = {
            "operation_id": LOGS_HISTORY_ID,
            "lines_requested": int(bound["lines"]),
            "lines_returned": formatted.lines_returned,
            "truncated": formatted.truncated,
            "text": redact_text(formatted.text),
            "since_utc": formatted.since_utc,
            "until_utc": formatted.until_utc,
            "coverage": "unknown",
        }
        if formatted.truncated:
            if formatted.next_until_utc is None:
                self._audit(alias=alias, operation_id=op.id, error="parse_error")
                return error_result("parse_error")
            payload["next_until_utc"] = formatted.next_until_utc
        if formatted.lines_before_filter is not None:
            payload["lines_before_filter"] = formatted.lines_before_filter
            payload["lines_after_filter"] = formatted.lines_after_filter
        self._audit(alias=alias, operation_id=op.id, result="ok")
        return payload

    async def _exec_ai(self, alias: str, command: str, op: Operation, *, keep_tail: bool = False) -> ExecResult:
        timeout = op.timeout_seconds or self._loaded.gateway.default_command_timeout_seconds
        running = await self._store.running_control_aliases()

        def on_start() -> str | None:
            gw = self._loaded.gateway
            if not self._rates.allow(
                alias, "ssh", now=float(self._now()), limit=gw.ssh_reads_per_minute
            ):
                return "rate_limited"
            return None

        result = await self._ssh.exec_command(
            alias,
            command,
            timeout_seconds=timeout,
            lock_wait_seconds=float(self._loaded.gateway.default_command_timeout_seconds),
            running_aliases=running,
            on_start=on_start,
            keep_tail=keep_tail,
        )
        if result.error == "rate_limited":
            self._audit(alias=alias, operation_id=op.id, error="rate_limited")
        return result

    async def refresh_for_approval(self, alias: str) -> dict[str, Any]:
        """审批页实时刷新。使用独立额度，不占用 AI 的 SSH 读次数。"""

        if type(alias) is not str or not alias:
            return error_result("invalid_params")
        device = self._devices.get(alias)
        if device is None:
            return error_result("unknown_device")
        if not device.enabled:
            return error_result("device_disabled")
        profile = self._loaded.profiles[device.profile]
        op = profile.operation(STATUS_ID)
        if op is None or not isinstance(op.command, str):
            return error_result("unknown_operation")
        prepared = prepare_command(
            op.command,
            {},
            mode=op.mode or "cli",
            max_command_chars=self._loaded.gateway.max_command_chars,
        )
        if not prepared.ok or not prepared.command_text:
            return error_result("forbidden")
        timeout = op.timeout_seconds or self._loaded.gateway.default_command_timeout_seconds

        def on_start() -> str | None:
            gw = self._loaded.gateway
            if not self._rates.allow(
                alias,
                "approval",
                now=float(self._now()),
                limit=gw.approval_refresh_per_minute,
            ):
                return "rate_limited"
            return None

        result = await self._ssh.exec_command(
            alias,
            prepared.command_text,
            timeout_seconds=timeout,
            lock_wait_seconds=float(self._loaded.gateway.lock_wait_seconds),
            on_start=on_start,
        )
        now = self._now()
        hours = self._loaded.gateway.status_history_hours
        if result.error == "rate_limited":
            return error_result("rate_limited")
        if result.error == "busy":
            return error_result("busy")
        if result.error == "ssh_failed" or (result.error and not result.bytes_written):
            await self._store.record_reachable(alias, False, result.error or "ssh_failed")
            await self._store.prune_history(alias, now, hours)
            return error_result(result.error or "ssh_failed")
        if result.error:
            await self._store.record_reachable(alias, True, result.error)
            await self._store.prune_history(alias, now, hours)
            return error_result("timeout" if result.error == "timeout" else result.error)
        if result.bytes_written and result.exit_code not in (0, None):
            await self._store.record_reachable(alias, True, None)
            await self._store.prune_history(alias, now, hours)
            return error_result("exec_failed")
        parsed = parse_status(result.text, op.format or "kv")
        excerpt = result.text
        if not parsed.ok or parsed.snapshot is None:
            await self._store.record_parse_failure(alias, "parse_error")
            await self._store.prune_history(alias, now, hours)
            return error_result("parse_error", raw_excerpt=redact_text(excerpt))
        await self._store.record_success_snapshot(alias, now, parsed.snapshot, excerpt)
        await self._store.prune_history(alias, now, hours)
        return {
            "operation_id": STATUS_ID,
            "collected_at": now,
            "stale": False,
            "snapshot": redact_value(parsed.snapshot),
            "raw_excerpt": redact_text(excerpt),
        }


def _freshness_value(op: Operation, freshness: Any) -> str:
    if freshness is None:
        if op.freshness == "live_only":
            return "live"
        return "cache"
    return freshness


def _validate_freshness(op: Operation, freshness: Any) -> dict[str, Any] | None:
    if freshness is None:
        return None
    if type(freshness) is not str:
        return error_result("invalid_params")
    if op.freshness is None:
        return error_result("invalid_params")
    if freshness not in {"cache", "live"}:
        return error_result("invalid_params")
    if op.freshness == "live_only" and freshness != "live":
        return error_result("invalid_params")
    if op.freshness == "cache_or_live" and freshness not in {"cache", "live"}:
        return error_result("invalid_params")
    return None


def _bind_params(
    op: Operation,
    raw: dict[str, Any],
    loaded: LoadedConfig,
    *,
    now_ms: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    allowed = {spec.name for spec in op.params}
    if any(key not in allowed for key in raw.keys()):
        return {}, error_result("invalid_params")
    bound: dict[str, Any] = {}
    for spec in op.params:
        if is_logs_history_time_param(op.id, spec.name) and spec.name not in raw:
            # 互斥时间参数按组合规则可选，省略不得当成 0。
            continue
        if spec.name in raw:
            value = raw[spec.name]
        elif spec.has_default:
            value = spec.default
        elif spec.name == "lines" and spec.type == "int":
            value = loaded.gateway.log_default_lines
        elif spec.type == "gateway_filter":
            # 规格示例未给 default；未传则不做筛选。
            continue
        else:
            return {}, error_result("invalid_params")
        if spec.type == "int":
            assert spec.min is not None and spec.max is not None
            ok, _reason = validate_int_value(value, min_value=spec.min, max_value=spec.max)
            if not ok:
                return {}, error_result("invalid_params")
        elif spec.type == "enum":
            ok, _reason = validate_enum_value(value, spec.values or ())
            if not ok:
                return {}, error_result("invalid_params")
        elif spec.type == "gateway_filter":
            ok, _reason = validate_filter_value(value, max_length=spec.max_length or 0)
            if not ok:
                return {}, error_result("invalid_params")
        elif spec.type == "bool":
            if type(value) is not bool:
                return {}, error_result("invalid_params")
        else:
            return {}, error_result("invalid_params")
        bound[spec.name] = value
    if op.id == LOGS_HISTORY_ID:
        if now_ms is None:
            return {}, error_result("invalid_params")
        combined, reason = bind_logs_history_times(op.params, raw, bound, now_ms=now_ms)
        if combined is None:
            return {}, error_result("invalid_params")
        return combined, None
    return bound, None


def _format_log_output(
    text: str,
    already_truncated: bool,
    bound: dict[str, Any],
    max_output_bytes: int,
) -> tuple[str, bool, int, dict[str, Any]]:
    lines_requested = int(bound.get("lines") or 0)
    contains = bound.get("contains")
    lines = text.splitlines()
    meta: dict[str, Any] = {}
    if type(contains) is str:
        before = len(lines)
        lines = [line for line in lines if contains in line]
        meta["lines_before_filter"] = before
        meta["lines_after_filter"] = len(lines)
        text = "\n".join(lines)
        if text:
            text += "\n"
    raw = text.encode("utf-8")
    clipped, cut = truncate_output(raw, max_output_bytes)
    text = decode_output(clipped)
    return text, already_truncated or cut, lines_requested, meta
