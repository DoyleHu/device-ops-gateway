"""运行循环：拿锁、打开数据库与审计、启动轮询与审批 HTTP。

默认（非服务）模式：终端保持运行；管道或空设备在 stdio 上提供 MCP，等到 EOF 再收尾。
服务模式（--service）：不靠标准输入保活，不在自己的 stdin/stdout 上提供 MCP；
只在 SIGINT/SIGTERM 或停止服务时收尾。
两种模式都在拿到锁之后于 data_dir/gateway.sock 接受转接。不为 MCP 监听网络端口。
审批 HTTP 只绑定 approval_listen。
"""

from __future__ import annotations

import asyncio
import signal
import sys
import time
from pathlib import Path

from gateway.approval import ControlService, run_expiry_loop
from gateway.capacity import CapacityGuardian, PollErrorLimiter, write_poll_decisions
from gateway.approve_http import ApprovalHttpServer
from gateway.audit import AuditLog
from gateway.catalog import LoadedConfig
from gateway.errors import AuditError, ConfigError, InstanceLockHeld
from gateway.forward_server import ForwardSocketServer
from gateway.instance_lock import InstanceLock
from gateway.mcp_stdio import build_mcp_server, dispatch_tool
from gateway.poller import Poller
from gateway.runtime_log import RuntimeLog
from gateway.ssh_exec import SshManager
from gateway.store import Store
from gateway.token import load_or_create_token, token_fingerprint
from gateway.tools import ReadService


def _prepare_data_dir(path: str) -> Path:
    data_dir = Path(path)
    if not data_dir.is_absolute():
        raise ConfigError("data_dir 在当前系统上必须是可打开的绝对路径")
    try:
        data_dir.mkdir(mode=0o700, exist_ok=True)
    except OSError as exc:
        raise ConfigError("无法创建或打开 data_dir") from exc
    if not data_dir.is_dir():
        raise ConfigError("data_dir 必须是目录")
    return data_dir


async def _wait_for_shutdown(stop: asyncio.Event, *, service: bool) -> None:
    loop = asyncio.get_running_loop()

    def _request_stop(*_args: object) -> None:
        stop.set()

    try:
        loop.add_signal_handler(signal.SIGINT, _request_stop)
        loop.add_signal_handler(signal.SIGTERM, _request_stop)
    except NotImplementedError:
        # 无 add_signal_handler 的事件循环（极少）仍可靠 stdin / 外部 stop。
        pass

    if service or sys.stdin.isatty():
        await stop.wait()
        return

    # 非服务模式的管道或空设备：必须先进入服务循环，再等待 EOF。空设备会立刻给出 EOF。
    async def _read_stdin_eof() -> None:
        await asyncio.to_thread(sys.stdin.read)
        stop.set()

    reader = asyncio.create_task(_read_stdin_eof())
    try:
        await stop.wait()
    finally:
        reader.cancel()
        try:
            await reader
        except asyncio.CancelledError:
            pass


async def async_serve(
    loaded: LoadedConfig,
    *,
    stop: asyncio.Event | None = None,
    service: bool = False,
) -> int:
    try:
        data_dir = _prepare_data_dir(loaded.gateway.data_dir)
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    lock = InstanceLock(data_dir / "gateway.lock")
    try:
        lock.acquire()
    except InstanceLockHeld as exc:
        print(str(exc), file=sys.stderr)
        return 1

    runtime_log = RuntimeLog(data_dir, retain_days=loaded.gateway.audit_retain_days)
    store: Store | None = None
    audit: AuditLog | None = None
    ssh: SshManager | None = None
    poller: Poller | None = None
    expiry_task: asyncio.Task[None] | None = None
    expiry_stop: asyncio.Event | None = None
    control: ControlService | None = None
    http_server: ApprovalHttpServer | None = None
    forwarder: ForwardSocketServer | None = None
    stop_event = stop or asyncio.Event()
    try:
        store = await Store.open(data_dir)
        audit = AuditLog(data_dir, retain_days=loaded.gateway.audit_retain_days)
        audit.open_and_recover()
        ssh = SshManager(loaded.devices, loaded.gateway)

        limiter = PollErrorLimiter(
            loaded.gateway.repeated_error_log_interval_seconds,
            now_fn=lambda: int(time.time()),
        )
        guardian = CapacityGuardian(
            data_dir,
            loaded.gateway,
            store,
            audit,
            runtime_log,
        )
        maintenance_lock = asyncio.Lock()

        def on_failed_poll(alias: str, reason: str) -> None:
            # 失败轮询按 (alias, reason) 限流后写审计与运行日志；不写地址、密钥、命令正文。
            write_poll_decisions(limiter.note_failure(alias, reason), audit, runtime_log)

        def on_successful_poll(alias: str) -> None:
            write_poll_decisions(limiter.note_success(alias), audit, runtime_log)

        async def run_maintenance() -> None:
            async with maintenance_lock:
                await guardian.run_daily_retention()
                await guardian.reclaim_if_needed()

        control = ControlService(
            loaded,
            store,
            ssh,
            audit_append=audit.append,
        )
        await control.recover_running()
        # 启动时若已超限，先回收再进入服务循环。不得因此拒绝启动或关掉审批入口。
        await run_maintenance()
        expiry_stop = asyncio.Event()
        expiry_task = asyncio.create_task(
            run_expiry_loop(
                control,
                expiry_stop,
                runtime_log=runtime_log,
                on_maintenance=run_maintenance,
            )
        )
        token = load_or_create_token(data_dir)
        runtime_log.write(f"approval token fingerprint={token_fingerprint(token)}")
        poller = Poller(
            loaded,
            store,
            ssh,
            on_failed_poll=on_failed_poll,
            on_successful_poll=on_successful_poll,
            on_maintenance=run_maintenance,
        )
        await poller.start()
        reads = ReadService(
            loaded,
            store,
            ssh,
            audit_append=audit.append,
        )
        http_server = ApprovalHttpServer(
            loaded,
            store,
            control,
            reads,
            token,
            runtime_log=runtime_log,
        )
        await http_server.start()

        async def _forward_dispatch(method: str, params: dict) -> dict:
            return await dispatch_tool(reads, control, method, params)

        forwarder = ForwardSocketServer(data_dir, _forward_dispatch)
        await forwarder.start()

        if service or sys.stdin.isatty():
            # 服务模式或终端单独启动：不占用 stdio 做 MCP。
            await _wait_for_shutdown(stop_event, service=service)
        else:
            mcp = build_mcp_server(reads, control)
            mcp_task = asyncio.create_task(mcp.run_stdio_async())

            async def _stop_when_requested() -> None:
                await stop_event.wait()
                mcp_task.cancel()

            watcher = asyncio.create_task(_stop_when_requested())
            try:
                await mcp_task
            except asyncio.CancelledError:
                pass
            finally:
                stop_event.set()
                watcher.cancel()
                try:
                    await watcher
                except asyncio.CancelledError:
                    pass

        if forwarder is not None:
            await forwarder.stop()
        poller.stop_accepting()
        control.begin_shutdown()
        await control.wait_inflight_shutdown()
        expiry_stop.set()
        expiry_task.cancel()
        try:
            await expiry_task
        except asyncio.CancelledError:
            pass
        await http_server.stop()
        await poller.stop()
        await ssh.close_all()
        audit.close()
        await store.close()
        return 0
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except AuditError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        if forwarder is not None:
            await forwarder.stop()
        if control is not None:
            control.begin_shutdown()
            await control.wait_inflight_shutdown()
        if http_server is not None:
            await http_server.stop()
        if expiry_stop is not None:
            expiry_stop.set()
        if expiry_task is not None:
            expiry_task.cancel()
            try:
                await expiry_task
            except asyncio.CancelledError:
                pass
        if poller is not None:
            await poller.stop()
        if ssh is not None:
            await ssh.close_all()
        if store is not None:
            try:
                await store.close()
            except Exception:
                pass
        lock.release()


def serve(
    loaded: LoadedConfig,
    *,
    stop: asyncio.Event | None = None,
    service: bool = False,
) -> int:
    """同步入口。供 server.main 调用。"""

    return asyncio.run(async_serve(loaded, stop=stop, service=service))
