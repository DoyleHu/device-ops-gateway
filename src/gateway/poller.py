"""状态轮询（规格第 12 节）。

控制优先：设备存在 running 单据或控制正在等锁时，轮询不开始新的命令。
锁只在 exec 期间持有，睡眠时不持有。连接失败时 reachable=false，不写假历史。
成功轮询不逐条写审计。轮询失败不建控制单。
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import Any

from gateway.catalog import STATUS_ID, LoadedConfig, Operation
from gateway.parse import parse_status
from gateway.ssh_exec import ExecResult, SshManager
from gateway.store import Store

NowFn = Callable[[], int]

# 规格第 12 节、第 21.5 节：近乎非阻塞探测。不得改为 default_command_timeout_seconds。
POLL_LOCK_WAIT_SECONDS = 0.05


class Poller:
    """对已启用设备周期采集 status。"""

    def __init__(
        self,
        loaded: LoadedConfig,
        store: Store,
        ssh: SshManager,
        *,
        now_fn: NowFn | None = None,
        on_failed_poll: Callable[[str, str], None] | None = None,
        on_successful_poll: Callable[[str], None] | None = None,
        on_maintenance: Callable[[], Any] | None = None,
    ) -> None:
        self._loaded = loaded
        self._store = store
        self._ssh = ssh
        self._now = now_fn or (lambda: int(time.time()))
        self._on_failed_poll = on_failed_poll
        self._on_successful_poll = on_successful_poll
        self._on_maintenance = on_maintenance
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()

    def stop_accepting(self) -> None:
        self._stop.set()

    async def start(self) -> None:
        if self._task is None:
            self._stop.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        interval = self._loaded.gateway.poll_interval_seconds
        try:
            while not self._stop.is_set():
                await self.poll_all()
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=interval)
                except asyncio.TimeoutError:
                    continue
        except asyncio.CancelledError:
            return

    async def poll_all(self) -> None:
        if self._stop.is_set():
            return
        running = await self._store.running_control_aliases()
        aliases = [
            device.alias
            for device in self._loaded.devices
            if device.enabled and not self._ssh.should_skip_poll(device.alias, running)
        ]
        if aliases:
            # 不同设备并发轮询；每设备仍只有一条连接，锁内串行 exec。
            results = await asyncio.gather(*(self.poll_device(alias) for alias in aliases), return_exceptions=True)
            for alias, item in zip(aliases, results):
                if isinstance(item, asyncio.CancelledError):
                    raise item
                if isinstance(item, Exception):
                    await self._fail(alias, "poll_error")
        if self._on_maintenance is not None:
            maybe = self._on_maintenance()
            if asyncio.iscoroutine(maybe) or asyncio.isfuture(maybe):
                await maybe

    async def poll_device(self, alias: str) -> None:
        device = next(d for d in self._loaded.devices if d.alias == alias)
        if not device.enabled:
            return
        running = await self._store.running_control_aliases()
        if self._ssh.should_skip_poll(alias, running):
            return
        profile = self._loaded.profiles[device.profile]
        op = profile.operation(STATUS_ID)
        if op is None or not isinstance(op.command, str):
            await self._fail(alias, "missing_status")
            return
        timeout = op.timeout_seconds or self._loaded.gateway.default_command_timeout_seconds
        result = await self._ssh.exec_command(
            alias,
            op.command,
            timeout_seconds=timeout,
            # 短等待：拿不到同一把设备锁则跳过本轮，避免长读挡住其他设备的 poll_all 收尾。
            lock_wait_seconds=POLL_LOCK_WAIT_SECONDS,
        )
        if result.error == "busy":
            # 等不到设备锁则跳过本轮，不记为连接失败，也不写假历史。
            return
        await self._apply_status_result(alias, op, result)

    async def _apply_status_result(self, alias: str, op: Operation, result: ExecResult) -> None:
        now = self._now()
        hours = self._loaded.gateway.status_history_hours
        if result.error == "ssh_failed" or (result.error and not result.bytes_written):
            await self._store.record_reachable(alias, False, result.error or "ssh_failed")
            await self._store.prune_history(alias, now, hours)
            await self._fail(alias, result.error or "ssh_failed")
            return
        if result.error:
            await self._store.record_reachable(alias, True, result.error)
            await self._store.prune_history(alias, now, hours)
            await self._fail(alias, result.error)
            return
        raw = result.text
        parsed = parse_status(raw, op.format or "kv")
        if not parsed.ok or parsed.snapshot is None:
            await self._store.record_parse_failure(alias, "parse_error")
            await self._store.prune_history(alias, now, hours)
            await self._fail(alias, "parse_error")
            return
        excerpt = raw
        if parsed.unrecognized_lines:
            extra = "\n".join(parsed.unrecognized_lines)
            if extra and extra not in raw:
                excerpt = raw.rstrip("\n") + "\n" + extra
        await self._store.record_success_snapshot(alias, now, parsed.snapshot, excerpt)
        await self._store.prune_history(alias, now, hours)
        if self._on_successful_poll is not None:
            self._on_successful_poll(alias)

    async def _fail(self, alias: str, reason: str) -> None:
        if self._on_failed_poll is not None:
            self._on_failed_poll(alias, reason)
