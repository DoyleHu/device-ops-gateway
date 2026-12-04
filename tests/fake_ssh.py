"""本地假 SSH 服务，仅供测试。监听 127.0.0.1，不使用真实设备地址或生产密钥。"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh


@dataclass
class FakeSshRecorder:
    handshakes: int = 0
    pty_requests: int = 0
    shell_requests: int = 0
    exec_commands: list[str] = field(default_factory=list)
    responses: dict[str, bytes] = field(default_factory=dict)
    default_response: bytes = b"temp=25\nstatus=ok\n"
    leftover: bytes = b""
    stderr_responses: dict[str, bytes] = field(default_factory=dict)
    hang_commands: set[str] = field(default_factory=set)
    delays: dict[str, float] = field(default_factory=dict)
    exit_codes: dict[str, int] = field(default_factory=dict)
    refuse_auth: bool = False
    auth_usernames: list[str] = field(default_factory=list)


class _Server(asyncssh.SSHServer):
    def __init__(self, recorder: FakeSshRecorder) -> None:
        self._recorder = recorder

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._recorder.handshakes += 1

    def begin_auth(self, username: str) -> bool:
        self._recorder.auth_usernames.append(username)
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        return not self._recorder.refuse_auth

    def password_auth_supported(self) -> bool:
        return False


async def _handle_process(process: asyncssh.SSHServerProcess, recorder: FakeSshRecorder) -> None:
    if process.term_type:
        recorder.pty_requests += 1
    command = process.command
    try:
        if command is None:
            recorder.shell_requests += 1
            data = await process.stdin.read()
            payload = b"LEFTOVER:" + recorder.leftover + (data if isinstance(data, (bytes, bytearray)) else str(data).encode())
            recorder.leftover = b"LEFTOVER:"
            process.stdout.write(payload.decode("utf-8", errors="replace"))
            process.exit(0)
            return
        cmd = str(command)
        recorder.exec_commands.append(cmd)
        if cmd in recorder.hang_commands:
            await asyncio.Future()
            return
        delay = recorder.delays.get(cmd, 0.0)
        if delay:
            await asyncio.sleep(delay)
        raw = recorder.responses.get(cmd, recorder.default_response)
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        process.stdout.write(text)
        err = recorder.stderr_responses.get(cmd)
        if err:
            err_text = err.decode("utf-8", errors="replace") if isinstance(err, (bytes, bytearray)) else str(err)
            process.stderr.write(err_text)
        process.exit(int(recorder.exit_codes.get(cmd, 0)))
    finally:
        process.close()
        await process.wait_closed()


def _write_key(path: Path, key: asyncssh.SSHKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    key.write_private_key(str(path))
    os.chmod(path, 0o600)


@dataclass
class FakeSshServer:
    host: str
    port: int
    fingerprint: str
    client_key_path: Path
    client_control_key_path: Path
    host_key_path: Path
    fingerprints: dict[str, str]
    recorder: FakeSshRecorder
    listener: asyncssh.SSHAcceptor

    async def close(self) -> None:
        self.listener.close()
        await self.listener.wait_closed()


async def start_fake_ssh(
    tmp_path: Path,
    *,
    responses: dict[str, bytes] | None = None,
    stderr_responses: dict[str, bytes] | None = None,
    host_key_algs: tuple[str, ...] = ("ssh-ed25519",),
    fingerprint_alg: str | None = None,
) -> FakeSshServer:
    recorder = FakeSshRecorder(responses=responses or {}, stderr_responses=stderr_responses or {})
    if not host_key_algs:
        raise ValueError("host_key_algs must not be empty")
    ssh_dir = tmp_path / "ssh"
    host_key_paths: list[str] = []
    fingerprints: dict[str, str] = {}
    first_path: Path | None = None
    for index, alg in enumerate(host_key_algs):
        key = asyncssh.generate_private_key(alg)
        path = ssh_dir / f"host_key_{index}_{alg.replace('/', '_').replace('@', '_')}"
        _write_key(path, key)
        host_key_paths.append(str(path))
        fingerprints[alg] = key.get_fingerprint("sha256")
        if first_path is None:
            first_path = path
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key_path = ssh_dir / "client_key"
    _write_key(client_key_path, client_key)
    client_control_key = asyncssh.generate_private_key("ssh-ed25519")
    client_control_key_path = ssh_dir / "client_control_key"
    _write_key(client_control_key_path, client_control_key)
    chosen_alg = fingerprint_alg or ("ssh-ed25519" if "ssh-ed25519" in fingerprints else host_key_algs[0])
    fingerprint = fingerprints[chosen_alg]
    host_key_path = first_path
    assert host_key_path is not None

    def server_factory() -> _Server:
        return _Server(recorder)

    async def process_factory(process: asyncssh.SSHServerProcess) -> None:
        await _handle_process(process, recorder)

    listener = await asyncssh.listen(
        host="127.0.0.1",
        port=0,
        server_host_keys=host_key_paths,
        server_factory=server_factory,
        process_factory=process_factory,
        line_editor=False,
    )
    port = listener.sockets[0].getsockname()[1]
    return FakeSshServer(
        host="127.0.0.1",
        port=int(port),
        fingerprint=fingerprint,
        client_key_path=client_key_path,
        client_control_key_path=client_control_key_path,
        host_key_path=host_key_path,
        fingerprints=fingerprints,
        recorder=recorder,
        listener=listener,
    )
