"""完整网关侧的 Unix 套接字服务，接受转接进程的私有协议调用。"""

from __future__ import annotations

import asyncio
import os
import stat
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

from gateway.forward_protocol import (
    FORWARD_METHODS,
    PROTOCOL_VERSION,
    ForwardProtocolError,
    read_message,
    socket_path,
    write_message,
)


class ForwardSocketServer:
    """在 data_dir/gateway.sock 上接受本机连接。必须在持有单实例锁之后启动。"""

    def __init__(
        self,
        data_dir: str | Path,
        dispatch: Callable[[str, dict[str, Any]], Coroutine[Any, Any, dict[str, Any]]],
    ) -> None:
        self.path = socket_path(data_dir)
        self._dispatch = dispatch
        self._server: asyncio.AbstractServer | None = None
        self._accepting = False
        self._writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> None:
        if self.path.exists() or self.path.is_symlink():
            try:
                self.path.unlink()
            except OSError:
                pass
        old_umask = os.umask(0o177)
        try:
            self._server = await asyncio.start_unix_server(self._handle, path=str(self.path))
        finally:
            os.umask(old_umask)
        try:
            os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        self._accepting = True

    async def stop(self) -> None:
        self._accepting = False
        server = self._server
        self._server = None
        if server is not None:
            server.close()
            for writer in list(self._writers):
                try:
                    writer.close()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2)
            except (asyncio.TimeoutError, Exception):
                pass
        try:
            if self.path.exists() or self.path.is_symlink():
                self.path.unlink()
        except OSError:
            pass

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        write_lock = asyncio.Lock()
        inflight: set[asyncio.Task[None]] = set()
        try:
            while self._accepting:
                try:
                    message = await read_message(reader)
                except (asyncio.IncompleteReadError, ConnectionError, ForwardProtocolError, OSError):
                    break
                if not self._accepting:
                    break
                task = asyncio.create_task(self._process(message, writer, write_lock))
                inflight.add(task)
                task.add_done_callback(inflight.discard)
            # 客户端断开后取消这次等待；单据本身由常驻网关继续执行。
            for task in list(inflight):
                task.cancel()
            if inflight:
                await asyncio.gather(*inflight, return_exceptions=True)
        finally:
            self._writers.discard(writer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _process(
        self,
        message: dict[str, Any],
        writer: asyncio.StreamWriter,
        write_lock: asyncio.Lock,
    ) -> None:
        msg_id = message.get("id", "")
        method = message.get("method")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        try:
            if method not in FORWARD_METHODS:
                reply = {"v": PROTOCOL_VERSION, "id": msg_id, "ok": False, "error": "unknown method"}
            else:
                result = await self._dispatch(str(method), params)
                reply = {"v": PROTOCOL_VERSION, "id": msg_id, "ok": True, "result": result}
        except Exception:
            reply = {"v": PROTOCOL_VERSION, "id": msg_id, "ok": False, "error": "internal error"}
        try:
            async with write_lock:
                await write_message(writer, reply)
        except Exception:
            pass
