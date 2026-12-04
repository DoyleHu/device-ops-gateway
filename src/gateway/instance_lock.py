"""单实例锁（规格第 7 节）。

操作系统排他文件锁，进程退出后由系统释放。文件里写入 pid 和 UTC 启动时刻。
拿不到锁时由调用方把对方 pid 打到 stderr，该行不含令牌和设备输出。
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from gateway.errors import InstanceLockHeld

if os.name == "posix":
    import fcntl


def _read_pid(fd: int) -> int | None:
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        data = os.read(fd, 4096).decode("utf-8", errors="replace")
    except OSError:
        return None
    for line in data.splitlines():
        if line.startswith("pid="):
            raw = line[4:].strip()
            if raw.isdigit():
                return int(raw)
    return None


class InstanceLock:
    """``data_dir/gateway.lock`` 上的排他锁。"""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd: int | None = None

    def acquire(self) -> None:
        self.path.parent.mkdir(mode=0o700, exist_ok=True)
        if not self.path.parent.is_dir():
            raise RuntimeError("data_dir 不可用")
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if os.name == "posix":
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:  # pragma: no cover - 本环境为 POSIX
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except (BlockingIOError, OSError) as exc:
            pid = _read_pid(fd)
            os.close(fd)
            raise InstanceLockHeld(pid) from exc
        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            payload = f"pid={os.getpid()}\nstarted_at_utc={started}\n".encode("utf-8")
            os.write(fd, payload)
            os.fsync(fd)
        except OSError:
            os.close(fd)
            raise
        self._fd = fd

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            if os.name == "posix":
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> InstanceLock:
        self.acquire()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()
