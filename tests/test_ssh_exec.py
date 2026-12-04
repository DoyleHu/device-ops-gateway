"""假 SSH：长连接、每命令一个 exec 通道、无终端、会话不串命令。"""

from __future__ import annotations

import asyncio

from pathlib import Path

import pytest

from gateway.catalog import load_config
from gateway.ssh_exec import SshManager, truncate_output, truncate_output_keep_tail
from tests.conftest import write_loopback_config
from tests.fake_ssh import start_fake_ssh


def test_truncate_output_rewinds_to_newline() -> None:
    data, truncated = truncate_output(b"abc\ndef\nGHI", 11)
    assert truncated is True
    assert data == b"abc\ndef\n"


def test_truncate_output_keeps_prefix_when_first_line_too_long() -> None:
    data, truncated = truncate_output(b"abcdefghij", 5)
    assert truncated is True
    assert data == b"abcde"


def test_keep_tail_exact_limit_after_roll_drops_incomplete_first_line() -> None:
    """滚到恰好 max_output_bytes 且从行中切开时，必须丢掉残缺首行。"""

    limit = 65536
    torn = b"maining=0 serial=0"  # 半行残片，其后才是换行
    line = b"2026-12-04T07:00:00.000Z " + b"X" * 200 + b"\n"
    prefix = torn + b"\n"
    extra = (limit - len(prefix)) % len(line)
    prefix = torn + (b"Z" * extra) + b"\n"
    n = (limit - len(prefix)) // len(line)
    rolled = prefix + line * n
    assert len(rolled) == limit
    assert not rolled.startswith(b"2026-")
    kept, cut = truncate_output_keep_tail(rolled, limit, already_truncated=True)
    assert cut is True
    assert kept.startswith(line)
    assert b"maining=0" not in kept
    assert len(kept) == n * len(line)


def test_keep_tail_exact_limit_complete_window_is_not_cut() -> None:
    """长度恰好为上限、且并非滚动截断的完整正文，不得丢掉首行或误标截断。"""

    limit = 65536
    line = b"2026-12-04T07:00:00.000Z " + b"X" * 230 + b"\n"
    assert limit % len(line) == 0
    data = line * (limit // len(line))
    assert len(data) == limit
    kept, cut = truncate_output_keep_tail(data, limit)
    assert cut is False
    assert kept == data


@pytest.mark.asyncio
async def test_multiple_reads_reuse_connection_and_isolated_exec(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path,
        responses={"status --output kv": b"temp=1\n", "log show app --lines 1": b"line-one\n"},
    )
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
        )
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            first = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=5)
            second = await ssh.exec_command("line-a-controller", "log show app --lines 1", timeout_seconds=5)
            assert first.error is None
            assert first.text.startswith("temp=1")
            assert second.error is None
            assert "line-one" in second.text
            assert "LEFTOVER" not in second.text
            assert "temp=1" not in second.text
            assert server.recorder.handshakes == 1
            assert ssh.handshake_count("line-a-controller") == 1
            assert server.recorder.pty_requests == 0
            assert server.recorder.shell_requests == 0
            assert server.recorder.exec_commands == ["status --output kv", "log show app --lines 1"]
        finally:
            await ssh.close_all()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_fingerprint_mismatch_does_not_run_command(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            result = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=5)
            assert result.error == "ssh_failed"
            assert result.bytes_written is False
            assert server.recorder.exec_commands == []
        finally:
            await ssh.close_all()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_idle_close_waits_for_device_lock(tmp_path: Path) -> None:
    from tests.conftest import default_gateway_dict, write_loopback_config
    from gateway.catalog import load_config
    import yaml

    server = await start_fake_ssh(tmp_path)
    try:
        root = tmp_path / "cfgroot"
        # write_loopback_config uses default gateway; override idle close via file
        config_dir = write_loopback_config(
            root,
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
        )
        raw_path = config_dir / "gateway.yaml"
        raw = yaml.safe_load(raw_path.read_text(encoding="utf-8"))
        raw["ssh_idle_close_seconds"] = 1
        raw_path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            result = await ssh.exec_command(
                "line-a-controller",
                "status --output kv",
                timeout_seconds=5,
            )
            assert result.error is None
            state = ssh._states["line-a-controller"]
            assert state.conn is not None
            await state.lock.acquire()
            await asyncio.sleep(1.3)
            assert state.conn is not None
            assert not state.conn.is_closed()
            state.lock.release()
            await asyncio.sleep(1.3)
            assert state.conn is None or state.conn.is_closed()
        finally:
            await ssh.close_all()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_collects_stderr_within_output_budget(tmp_path: Path) -> None:
    from tests.conftest import write_loopback_config
    from gateway.catalog import load_config

    server = await start_fake_ssh(
        tmp_path,
        responses={"status --output kv": b"temp=3\n"},
        stderr_responses={"status --output kv": b"warn=1\n"},
    )
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
        )
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            result = await ssh.exec_command(
                "line-a-controller",
                "status --output kv",
                timeout_seconds=5,
            )
            assert result.error is None
            assert "temp=3" in result.text
            assert "warn=1" in result.stderr_text
        finally:
            await ssh.close_all()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_prefers_host_key_matching_registered_fingerprint(tmp_path: Path) -> None:
    """服务器同时提供会先被默认选中的 rsa 和匹配的 ed25519 时，应连上 ed25519。"""

    server = await start_fake_ssh(
        tmp_path,
        responses={"status --output kv": b"temp=9\n"},
        host_key_algs=("ssh-rsa", "ssh-ed25519"),
        fingerprint_alg="ssh-ed25519",
    )
    try:
        assert server.fingerprints["ssh-rsa"] != server.fingerprints["ssh-ed25519"]
        assert server.fingerprint == server.fingerprints["ssh-ed25519"]
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
        )
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            result = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=8)
            assert result.error is None
            assert "temp=9" in result.text
            assert server.recorder.exec_commands == ["status --output kv"]
        finally:
            await ssh.close_all()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_multi_host_keys_all_mismatch_still_ssh_failed(tmp_path: Path) -> None:
    """多种主机密钥都与已登记指纹不符时，仍应 ssh_failed，且不得执行命令。"""

    server = await start_fake_ssh(
        tmp_path,
        host_key_algs=("ssh-rsa", "ssh-ed25519"),
        fingerprint_alg="ssh-ed25519",
    )
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            result = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=8)
            assert result.error == "ssh_failed"
            assert result.bytes_written is False
            assert server.recorder.exec_commands == []
        finally:
            await ssh.close_all()
    finally:
        await server.close()



@pytest.mark.asyncio
async def test_identity_switch_reconnects_under_lock_and_never_opens_two(tmp_path: Path) -> None:

    server = await start_fake_ssh(
        tmp_path,
        responses={
            "status --output kv": b"temp=1\n",
            "motion speed 10": b"ok=1\n",
        },
    )
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
            control_identity_file=server.client_control_key_path,
        )
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            first = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=5, account="read")
            second = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=5, account="read")
            assert first.error is None
            assert second.error is None
            assert ssh.handshake_count("line-a-controller") == 1
            assert server.recorder.auth_usernames == ["ops-read"]

            control = await ssh.exec_command(
                "line-a-controller", "motion speed 10", timeout_seconds=5, account="control"
            )
            assert control.error is None
            assert ssh.handshake_count("line-a-controller") == 2
            assert server.recorder.auth_usernames == ["ops-read", "ops-control"]
            assert ssh.max_open_connections == 1

            back = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=5, account="read")
            assert back.error is None
            assert ssh.handshake_count("line-a-controller") == 3
            assert server.recorder.auth_usernames == ["ops-read", "ops-control", "ops-read"]
            assert ssh.max_open_connections == 1
            state = ssh._states["line-a-controller"]
            assert state.open_count == 1
            assert state.conn_username == "ops-read"
        finally:
            await ssh.close_all()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_read_account_is_default_and_does_not_use_control_key(tmp_path: Path) -> None:

    server = await start_fake_ssh(tmp_path, responses={"status --output kv": b"temp=4\n"})
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
            control_identity_file=server.client_control_key_path,
        )
        loaded = load_config(config_dir)
        ssh = SshManager(loaded.devices, loaded.gateway)
        try:
            result = await ssh.exec_command("line-a-controller", "status --output kv", timeout_seconds=5)
            assert result.error is None
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
        finally:
            await ssh.close_all()
    finally:
        await server.close()
