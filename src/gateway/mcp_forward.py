"""MCP 转接进程入口（规格第 7 节）。

对 AI 只提供 MCP stdio。经 data_dir/gateway.sock 上的内部私有协议把五个工具
调用转给已运行的完整网关。不获取 gateway.lock，不打开审批入口，不开始轮询，
也不在失败时启动一份完整网关。
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any

from gateway.catalog import load_config
from gateway.errors import ConfigError
from gateway.forward_protocol import (
    PROTOCOL_VERSION,
    ForwardProtocolError,
    read_message,
    socket_path,
    write_message,
)
from gateway.mcp_stdio import build_mcp_server_from_dispatch
from gateway.paths import configure_workspace_root

NOT_RUNNING = "常驻网关未运行"


class ForwardClient:
    """连接完整网关套接字并转发工具调用。"""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._id = 0
        self._write_lock = asyncio.Lock()
        self._reader_task: asyncio.Task[None] | None = None

    async def connect(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(NOT_RUNNING)
        try:
            self._reader, self._writer = await asyncio.open_unix_connection(path=str(self.path))
        except OSError as exc:
            raise ConnectionRefusedError(NOT_RUNNING) from exc
        self._reader_task = asyncio.create_task(self._read_loop())

    async def close(self) -> None:
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                pass
            self._reader_task = None
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
        self._fail_pending(ConnectionError(NOT_RUNNING))

    def _fail_pending(self, exc: BaseException) -> None:
        pending = list(self._pending.items())
        self._pending.clear()
        for _mid, fut in pending:
            if not fut.done():
                fut.set_exception(exc)

    async def _read_loop(self) -> None:
        assert self._reader is not None
        try:
            while True:
                message = await read_message(self._reader)
                mid = str(message.get("id", ""))
                fut = self._pending.pop(mid, None)
                if fut is None or fut.done():
                    continue
                if message.get("ok") is True:
                    result = message.get("result")
                    if not isinstance(result, dict):
                        fut.set_exception(ForwardProtocolError("invalid result"))
                    else:
                        fut.set_result(result)
                else:
                    error = message.get("error") or "forward failed"
                    fut.set_exception(ForwardProtocolError(str(error)))
        except (asyncio.IncompleteReadError, ConnectionError, ForwardProtocolError, OSError) as exc:
            self._fail_pending(exc)
        except asyncio.CancelledError:
            raise

    async def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if self._writer is None:
            raise ConnectionError(NOT_RUNNING)
        async with self._write_lock:
            self._id += 1
            mid = str(self._id)
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[dict[str, Any]] = loop.create_future()
            self._pending[mid] = fut
            try:
                await write_message(
                    self._writer,
                    {
                        "v": PROTOCOL_VERSION,
                        "id": mid,
                        "method": method,
                        "params": params or {},
                    },
                )
            except Exception:
                self._pending.pop(mid, None)
                raise
        return await fut


async def _run(sock: Path) -> int:
    client = ForwardClient(sock)
    try:
        await client.connect()
    except (FileNotFoundError, ConnectionRefusedError, OSError):
        print(NOT_RUNNING, file=sys.stderr)
        return 1
    try:
        mcp = build_mcp_server_from_dispatch(client.call)
        await mcp.run_stdio_async()
        return 0
    finally:
        await client.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gateway.mcp_forward",
        description="MCP 转接进程：stdio 对 AI，私有套接字对常驻网关。不持有单实例锁。",
    )
    parser.add_argument(
        "--config-dir",
        required=True,
        help="配置目录的绝对路径，必须在工作区之外。用于定位 data_dir/gateway.sock。",
    )
    parser.add_argument(
        "--workspace-root",
        default=None,
        help=(
            "必填的 Agent 工作区根，必须是当前系统可打开的绝对路径。"
            "也可使用环境变量 GATEWAY_WORKSPACE_ROOT；启动参数优先。"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 1
    try:
        configure_workspace_root(args.workspace_root, use_env=True)
        loaded = load_config(args.config_dir)
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    sock = socket_path(loaded.gateway.data_dir)
    return asyncio.run(_run(sock))


if __name__ == "__main__":
    raise SystemExit(main())
