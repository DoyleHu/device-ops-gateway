"""SSH 长连接与每命令一个 exec 通道（规格第 12 节）。

每台设备最多一条 SSH 连接。每条命令单独开 exec 通道，不请求终端，
不启动交互 shell。只使用密钥并校验指纹。不读取、不展示密钥内容。
设备锁只在一条命令的 exec 期间持有。
读、轮询、审批页刷新和回读使用只读账号；批准后的控制执行使用控制账号。
当前连接身份与本次操作所需不同时，在同一把设备锁下先断开再重连，
不得并行打开第二条连接。
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import asyncssh

from gateway.config import DeviceConfig, GatewayConfig
from gateway.iana_tz import BoardTimezoneStderrFilter

HandshakeHook = Callable[[str], None]


def fingerprints_match(actual: str, expected: str) -> bool:
    """比较 SHA256 指纹，忽略前缀大小写与 Base64 填充。"""

    def norm(value: str) -> str:
        text = value.strip()
        lower = text.casefold()
        if lower.startswith("sha256:"):
            body = text[7:]
        else:
            body = text
        return "SHA256:" + body.rstrip("=")

    return norm(actual) == norm(expected)


def truncate_output(data: bytes, max_output_bytes: int) -> tuple[bytes, bool]:
    """读到上限后停，并退回最后一个换行；第一行超长时只保留前缀。"""

    truncated = len(data) >= max_output_bytes
    if len(data) > max_output_bytes:
        data = data[:max_output_bytes]
        truncated = True
    if not truncated:
        return data, False
    nl = data.rfind(b"\n")
    if nl < 0:
        return data, True
    return data[: nl + 1], True


def truncate_output_keep_tail(
    data: bytes,
    max_output_bytes: int,
    *,
    already_truncated: bool = False,
) -> tuple[bytes, bool]:
    """保留靠近末尾的字节（较新的行），丢掉可能残缺的首行。

    ``already_truncated`` 用于调用方已把缓冲滚到恰好 ``max_output_bytes`` 的情况：
    此时长度等于上限，仍可能从一行中间切开，必须丢掉残缺首行。
    """

    truncated = already_truncated or len(data) > max_output_bytes
    if len(data) > max_output_bytes:
        data = data[-max_output_bytes:]
    if not truncated:
        return data, False
    nl = data.find(b"\n")
    if nl < 0:
        return data, True
    data = data[nl + 1 :]
    return data, True


def decode_output(data: bytes) -> str:
    """UTF-8 解码，非法序列替换。这一步不脱敏。"""

    return data.decode("utf-8", errors="replace")


@dataclass
class ExecResult:
    """一次 exec 的结果。text 是未脱敏的 stdout 原文。"""

    text: str
    truncated: bool
    exit_code: int | None
    error: str | None
    bytes_written: bool
    stderr_text: str = ""


@dataclass
class _DeviceState:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    conn: asyncssh.SSHClientConnection | None = None
    conn_username: str | None = None
    conn_identity_file: str | None = None
    last_used: float = 0.0
    control_waiting: int = 0
    handshake_count: int = 0
    exec_attempts: int = 0
    idle_task: asyncio.Task[None] | None = None
    open_count: int = 0


class FingerprintClient(asyncssh.SSHClient):
    """只按配置中的指纹接受主机密钥。"""

    def __init__(self, expected: str) -> None:
        super().__init__()
        self._expected = expected

    def validate_host_public_key(self, host: str, addr: str, port: int, key: asyncssh.SSHKey) -> bool:
        actual = key.get_fingerprint("sha256")
        return fingerprints_match(actual, self._expected)


# 同一把主机密钥可能对应多种算法名（例如 RSA 的 rsa-sha2-256 与 ssh-rsa）。
# 按组探明，以便找到与已登记指纹匹配的那一把，而不是写死优先某种算法。
_HOST_KEY_ALG_GROUPS: tuple[tuple[str, ...], ...] = (
    (
        "rsa-sha2-256",
        "rsa-sha2-512",
        "ssh-rsa-sha224@ssh.com",
        "ssh-rsa-sha256@ssh.com",
        "ssh-rsa-sha384@ssh.com",
        "ssh-rsa-sha512@ssh.com",
        "ssh-rsa",
    ),
    ("ssh-ed25519",),
    ("ssh-ed448",),
    ("ecdsa-sha2-nistp256",),
    ("ecdsa-sha2-nistp384",),
    ("ecdsa-sha2-nistp521",),
    ("ecdsa-sha2-1.3.132.0.10",),
    ("sk-ssh-ed25519@openssh.com",),
    (
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
    ),
    ("ssh-dss",),
)


class SshManager:
    """每设备一条长连接，每命令一个 exec 通道。"""

    def __init__(
        self,
        devices: tuple[DeviceConfig, ...],
        gateway: GatewayConfig,
        *,
        handshake_hook: HandshakeHook | None = None,
    ) -> None:
        self._devices = {d.alias: d for d in devices}
        self._gateway = gateway
        self._states: dict[str, _DeviceState] = {d.alias: _DeviceState() for d in devices}
        self._handshake_hook = handshake_hook
        self._closed = False
        self.max_open_connections = 0

    def begin_control_wait(self, alias: str) -> None:
        self._states[alias].control_waiting += 1

    def end_control_wait(self, alias: str) -> None:
        state = self._states[alias]
        if state.control_waiting > 0:
            state.control_waiting -= 1

    def is_control_waiting(self, alias: str) -> bool:
        state = self._states.get(alias)
        return bool(state and state.control_waiting > 0)

    def should_skip_poll(self, alias: str, running_aliases: set[str]) -> bool:
        return alias in running_aliases or self.is_control_waiting(alias)

    def handshake_count(self, alias: str) -> int:
        return self._states[alias].handshake_count

    def exec_attempts(self, alias: str) -> int:
        """已开始的 SSH 执行次数（含连接尝试）。缓存命中不得增加此计数。"""

        return self._states[alias].exec_attempts

    def is_connected(self, alias: str) -> bool:
        conn = self._states[alias].conn
        return conn is not None and not conn.is_closed()

    async def close_all(self) -> None:
        self._closed = True
        for state in self._states.values():
            if state.idle_task is not None:
                state.idle_task.cancel()
                state.idle_task = None
            if state.conn is not None:
                state.conn.close()
                try:
                    await state.conn.wait_closed()
                except Exception:
                    pass
                state.conn = None

    async def exec_command(
        self,
        alias: str,
        command: str,
        *,
        timeout_seconds: int,
        lock_wait_seconds: float | None = None,
        running_aliases: set[str] | None = None,
        on_start: Callable[[], str | None] | None = None,
        on_bytes_written: Callable[[], Awaitable[None]] | None = None,
        account: str = "read",
        keep_tail: bool = False,
    ) -> ExecResult:
        """在已登记命令上执行。这不是给模型的自由 CLI。

        ``on_start`` 在已获得设备锁、即将连接或 exec 时调用。
        返回错误码则不发起 SSH（用于限流记账点）。
        ``on_bytes_written`` 在命令字节已写入、等待输出之前调用（控制单记录 command_sent）。
        ``account`` 为 ``read``（默认）或 ``control``。读、轮询、审批刷新和回读必须用 ``read``；
        只有批准后的控制执行用 ``control``。
        """

        if account not in {"read", "control"}:
            return ExecResult("", False, None, "ssh_failed", False)
        device = self._devices[alias]
        state = self._states[alias]
        if running_aliases is not None and self.should_skip_poll(alias, running_aliases):
            return ExecResult("", False, None, "busy", False)
        if lock_wait_seconds is None:
            async with state.lock:
                return await self._start_locked(
                    device, state, command, timeout_seconds, on_start, on_bytes_written, account,
                    keep_tail=keep_tail,
                )
        try:
            await asyncio.wait_for(state.lock.acquire(), timeout=lock_wait_seconds)
        except asyncio.TimeoutError:
            return ExecResult("", False, None, "busy", False)
        try:
            return await self._start_locked(
                device, state, command, timeout_seconds, on_start, on_bytes_written, account,
                keep_tail=keep_tail,
            )
        finally:
            state.lock.release()

    def _credentials_for(self, device: DeviceConfig, account: str) -> tuple[str, str] | None:
        """返回本次操作应使用的用户名与密钥路径。不把路径写进日志。"""

        if account == "control":
            if not device.control_username or not device.control_identity_file:
                return None
            return device.control_username, device.control_identity_file
        return device.username, device.identity_file

    async def _start_locked(
        self,
        device: DeviceConfig,
        state: _DeviceState,
        command: str,
        timeout_seconds: int,
        on_start: Callable[[], str | None] | None,
        on_bytes_written: Callable[[], Awaitable[None]] | None,
        account: str,
        *,
        keep_tail: bool = False,
    ) -> ExecResult:
        if on_start is not None:
            blocked = on_start()
            if blocked:
                return ExecResult("", False, None, blocked, False)
        creds = self._credentials_for(device, account)
        if creds is None:
            return ExecResult("", False, None, "ssh_failed", False)
        state.exec_attempts += 1
        return await self._exec_locked(
            device, state, command, timeout_seconds, on_bytes_written, creds, keep_tail=keep_tail
        )

    async def _exec_locked(
        self,
        device: DeviceConfig,
        state: _DeviceState,
        command: str,
        timeout_seconds: int,
        on_bytes_written: Callable[[], Awaitable[None]] | None,
        creds: tuple[str, str],
        *,
        keep_tail: bool = False,
    ) -> ExecResult:
        try:
            conn = await self._ensure_connected(device, state, username=creds[0], identity_file=creds[1])
        except asyncio.TimeoutError:
            return ExecResult("", False, None, "ssh_failed", False)
        except asyncssh.Error:
            await self._drop(state)
            return ExecResult("", False, None, "ssh_failed", False)
        except OSError:
            await self._drop(state)
            return ExecResult("", False, None, "ssh_failed", False)

        process = None
        written = False
        try:
            process = await conn.create_process(
                command,
                request_pty=False,
                term_type=None,
                encoding=None,
            )
            try:
                process.stdin.write_eof()
            except Exception:
                pass
            written = True
            if on_bytes_written is not None:
                await on_bytes_written()
            raw, err_raw, truncated, exit_code, error = await self._collect(
                process, timeout_seconds, keep_tail=keep_tail
            )
        except asyncssh.Error:
            await self._drop(state)
            return ExecResult("", False, None, "ssh_failed" if not written else "timeout", written)
        finally:
            if process is not None:
                process.close()
                try:
                    await asyncio.wait_for(process.wait(), timeout=1)
                except Exception:
                    pass
        state.last_used = time.monotonic()
        self._arm_idle(device.alias, state)
        text = decode_output(raw)
        stderr_text = decode_output(err_raw)
        return ExecResult(text, truncated, exit_code, error, written, stderr_text)

    async def _collect(
        self,
        process: asyncssh.SSHClientProcess[bytes],
        timeout_seconds: int,
        *,
        keep_tail: bool = False,
    ) -> tuple[bytes, bytes, bool, int | None, str | None]:
        """并行有界读取 stdout 与 stderr。

        默认 stdout 与 stderr 共用 ``max_output_bytes``。
        ``keep_tail`` 为真时（logs-history / status-history）：stdout 单独受
        ``max_output_bytes`` 约束并保留靠近末尾的行；stderr 读到结束，只保留整行
        合法的 ``board_timezone=<IANA 时区名>``，其余 stderr 丢弃，不占用 stdout
        的 ``max_output_bytes``（规格第 10.3、12 节）。
        """

        limit = self._gateway.max_output_bytes
        out_buf = bytearray()
        err_buf = bytearray()
        tz_stderr = BoardTimezoneStderrFilter() if keep_tail else None
        deadline = time.monotonic() + max(timeout_seconds, 0)
        truncated = False
        error: str | None = None
        budget = asyncio.Lock()

        async def read_stdout(stream: object) -> None:
            nonlocal truncated, error
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        error = "timeout"
                        return
                    if keep_tail:
                        read_size = 8192
                    else:
                        async with budget:
                            room = limit - (len(out_buf) + len(err_buf))
                            if room <= 0:
                                truncated = True
                                return
                        read_size = room
                    try:
                        chunk = await asyncio.wait_for(stream.read(read_size), timeout=remaining)
                    except (BrokenPipeError, ConnectionError, asyncssh.Error):
                        return
                    except asyncio.TimeoutError:
                        error = "timeout"
                        return
                    if not chunk:
                        return
                    async with budget:
                        if keep_tail:
                            out_buf.extend(chunk)
                            if len(out_buf) > limit:
                                truncated = True
                                del out_buf[:-limit]
                            continue
                        room = limit - (len(out_buf) + len(err_buf))
                        if room <= 0:
                            truncated = True
                            return
                        if len(chunk) > room:
                            out_buf.extend(chunk[:room])
                            truncated = True
                            return
                        out_buf.extend(chunk)
            except asyncio.CancelledError:
                raise

        async def read_stderr(stream: object) -> None:
            nonlocal truncated, error
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        error = "timeout"
                        return
                    if keep_tail:
                        read_size = 8192
                    else:
                        async with budget:
                            room = limit - (len(out_buf) + len(err_buf))
                            if room <= 0:
                                truncated = True
                                return
                        read_size = room
                    try:
                        chunk = await asyncio.wait_for(stream.read(read_size), timeout=remaining)
                    except (BrokenPipeError, ConnectionError, asyncssh.Error):
                        return
                    except asyncio.TimeoutError:
                        error = "timeout"
                        return
                    if not chunk:
                        return
                    if keep_tail:
                        assert tz_stderr is not None
                        tz_stderr.feed(chunk)
                        continue
                    async with budget:
                        room = limit - (len(out_buf) + len(err_buf))
                        if room <= 0:
                            truncated = True
                            return
                        if len(chunk) > room:
                            err_buf.extend(chunk[:room])
                            truncated = True
                            return
                        err_buf.extend(chunk)
            except asyncio.CancelledError:
                raise

        readers = [
            asyncio.create_task(read_stdout(process.stdout)),
            asyncio.create_task(read_stderr(process.stderr)),
        ]
        try:
            await asyncio.wait(readers)
        finally:
            for task in readers:
                if not task.done():
                    task.cancel()
            for task in readers:
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        if keep_tail:
            # 滚动后长度可能恰好等于上限，仍须丢掉可能残缺的首行
            stdout_data, was_cut = truncate_output_keep_tail(
                bytes(out_buf), limit, already_truncated=truncated
            )
            assert tz_stderr is not None
            stderr_data = tz_stderr.finish()
            truncated = truncated or was_cut
        else:
            combined = bytes(out_buf) + bytes(err_buf)
            data, was_cut = truncate_output(combined, limit)
            truncated = truncated or was_cut
            stdout_data = data[: len(out_buf)] if len(data) >= len(out_buf) else data
            stderr_data = data[len(out_buf) :] if len(data) > len(out_buf) else b""

        exit_code: int | None = None
        if error != "timeout":
            remaining = deadline - time.monotonic()
            try:
                await asyncio.wait_for(process.wait(), timeout=max(remaining, 0.01))
                exit_code = process.exit_status
            except asyncio.TimeoutError:
                error = "timeout"
        if error == "timeout":
            try:
                process.terminate()
            except Exception:
                pass
        return stdout_data, stderr_data, truncated, exit_code, error

    def _connect_kwargs(
        self,
        device: DeviceConfig,
        *,
        username: str,
        identity_file: str,
        expected: str,
        server_host_key_algs: list[str] | None = None,
    ) -> dict[str, object]:
        """登录连接的公共参数。不读用户 SSH config，以免改用其它账号或密钥。"""

        kwargs: dict[str, object] = {
            "host": device.host,
            "port": device.port,
            "username": username,
            "client_keys": [identity_file],
            "known_hosts": ([], [], []),
            "client_factory": lambda: FingerprintClient(expected),
            "login_timeout": self._gateway.ssh_connect_timeout_seconds,
            "keepalive_interval": self._gateway.ssh_keepalive_seconds,
            "preferred_auth": ["publickey"],
            "agent_path": None,
            "password": None,
            "passphrase": None,
            "config": None,
        }
        if server_host_key_algs is not None:
            kwargs["server_host_key_algs"] = server_host_key_algs
        return kwargs

    async def _matching_host_key_algs(
        self,
        device: DeviceConfig,
        expected: str,
        deadline: float,
    ) -> list[str]:
        """向服务器按算法组探明主机密钥，返回与已登记指纹匹配的那一组算法。

        不能从 SHA256 指纹反推算法，所以要按组询问服务器实际出示的钥匙，
        而不是写死优先 ed25519。探查只做到密钥交换，不登录，也不把密钥写入日志。
        """

        for group in _HOST_KEY_ALG_GROUPS:
            left = deadline - time.monotonic()
            if left <= 0:
                raise asyncio.TimeoutError
            try:
                key = await asyncio.wait_for(
                    asyncssh.get_server_host_key(
                        device.host,
                        port=device.port,
                        server_host_key_algs=list(group),
                        config=None,
                    ),
                    timeout=left,
                )
            except (asyncio.TimeoutError, asyncssh.Error, OSError):
                continue
            if key is None:
                continue
            actual = key.get_fingerprint("sha256")
            if fingerprints_match(actual, expected):
                return list(group)
        return []

    async def _ensure_connected(
        self,
        device: DeviceConfig,
        state: _DeviceState,
        *,
        username: str,
        identity_file: str,
    ) -> asyncssh.SSHClientConnection:
        if state.conn is not None and not state.conn.is_closed():
            if state.conn_username == username and state.conn_identity_file == identity_file:
                return state.conn
            # 身份不同：先断开现有连接，再以所需身份重连。不得并行打开第二条。
            await self._drop(state)
        elif state.conn is not None:
            await self._drop(state)
        if state.conn is not None or state.open_count != 0:
            # 防御：此函数必须在 conn 为空时才发起新登录。
            await self._drop(state)
        expected = device.host_key_fingerprint
        timeout = float(self._gateway.ssh_connect_timeout_seconds)
        deadline = time.monotonic() + timeout

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0:
                raise asyncio.TimeoutError
            return left

        async def _login(*, server_host_key_algs: list[str] | None = None) -> asyncssh.SSHClientConnection:
            return await asyncio.wait_for(
                asyncssh.connect(**self._connect_kwargs(
                    device,
                    username=username,
                    identity_file=identity_file,
                    expected=expected,
                    server_host_key_algs=server_host_key_algs,
                )),
                timeout=remaining(),
            )

        try:
            conn = await _login()
        except asyncssh.HostKeyNotVerifiable:
            algs = await self._matching_host_key_algs(device, expected, deadline)
            if not algs:
                raise
            conn = await _login(server_host_key_algs=algs)
        if state.conn is not None:
            # 登录完成前不得已经另有连接。
            try:
                conn.close()
                await conn.wait_closed()
            except Exception:
                pass
            raise OSError("refused second SSH connection")
        state.conn = conn
        state.conn_username = username
        state.conn_identity_file = identity_file
        state.open_count = 1
        self.max_open_connections = max(self.max_open_connections, 1)
        state.handshake_count += 1
        state.last_used = time.monotonic()
        if self._handshake_hook:
            self._handshake_hook(device.alias)
        self._arm_idle(device.alias, state)
        return conn

    def _arm_idle(self, alias: str, state: _DeviceState) -> None:
        if state.idle_task is not None:
            state.idle_task.cancel()

        async def _idle() -> None:
            try:
                await asyncio.sleep(self._gateway.ssh_idle_close_seconds)
            except asyncio.CancelledError:
                return
            if self._closed:
                return
            # 关闭前以非阻塞方式获取同一把设备锁；拿不到则重新装定空闲计时。
            try:
                await asyncio.wait_for(state.lock.acquire(), timeout=0.001)
            except asyncio.TimeoutError:
                if not self._closed:
                    self._arm_idle(alias, state)
                return
            except asyncio.CancelledError:
                return
            try:
                if self._closed:
                    return
                if time.monotonic() - state.last_used < self._gateway.ssh_idle_close_seconds:
                    return
                state.idle_task = None
                await self._drop(state)
            finally:
                if state.lock.locked():
                    state.lock.release()

        state.idle_task = asyncio.create_task(_idle())

    async def _drop(self, state: _DeviceState) -> None:
        if state.idle_task is not None:
            state.idle_task.cancel()
            state.idle_task = None
        if state.conn is not None:
            try:
                state.conn.close()
                await state.conn.wait_closed()
            except Exception:
                pass
            state.conn = None
        state.conn_username = None
        state.conn_identity_file = None
        state.open_count = 0
