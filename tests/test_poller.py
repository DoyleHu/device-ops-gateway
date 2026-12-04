"""轮询让路、解析失败不覆盖快照、历史写入。"""

from __future__ import annotations

from pathlib import Path

import pytest

from gateway.catalog import load_config
from gateway.poller import Poller
from gateway.ssh_exec import SshManager
from gateway.store import Store
from tests.conftest import write_loopback_config
from tests.fake_ssh import start_fake_ssh


@pytest.mark.asyncio
async def test_poller_writes_snapshot_and_reuses_connection(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path, responses={"status --output kv": b"temp=25\nstatus=ok\n"}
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
        store = await Store.open(Path(loaded.gateway.data_dir))
        ssh = SshManager(loaded.devices, loaded.gateway)
        poller = Poller(loaded, store, ssh, now_fn=lambda: 1_700_000_100)
        try:
            await poller.poll_device("line-a-controller")
            await poller.poll_device("line-a-controller")
            runtime = await store.get_runtime("line-a-controller")
            assert runtime is not None
            assert runtime["reachable"] is True
            assert "temp" in runtime["snapshot_json"]
            history = await store.query_status_history(
                "line-a-controller",
                minutes=60,
                now=1_700_000_100,
                history_max_points=1000,
            )
            assert history.total_points == 2
            assert ssh.handshake_count("line-a-controller") == 1
            assert server.recorder.handshakes == 1
            assert server.recorder.pty_requests == 0
            # 轮询只使用读账号，不出现控制账号；同一设备不并行第二条连接。
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
            assert ssh.max_open_connections == 1
            assert ssh._states["line-a-controller"].open_count == 1
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_poller_skips_when_control_waiting(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
        )
        loaded = load_config(config_dir)
        store = await Store.open(Path(loaded.gateway.data_dir))
        ssh = SshManager(loaded.devices, loaded.gateway)
        poller = Poller(loaded, store, ssh)
        ssh.begin_control_wait("line-a-controller")
        try:
            await poller.poll_all()
            assert server.recorder.exec_commands == []
            assert server.recorder.handshakes == 0
        finally:
            ssh.end_control_wait("line-a-controller")
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_parse_failure_does_not_overwrite_snapshot(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path, responses={"status --output kv": b"temp=25\nstatus=ok\n"}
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
        store = await Store.open(Path(loaded.gateway.data_dir))
        ssh = SshManager(loaded.devices, loaded.gateway)
        poller = Poller(loaded, store, ssh, now_fn=lambda: 1_700_000_100)
        try:
            await poller.poll_device("line-a-controller")
            server.recorder.responses["status --output kv"] = b"???? not a status line"
            await poller.poll_device("line-a-controller")
            runtime = await store.get_runtime("line-a-controller")
            assert runtime is not None
            assert "temp" in runtime["snapshot_json"]
            assert runtime["last_error"] == "parse_error"
            history = await store.query_status_history(
                "line-a-controller",
                minutes=60,
                now=1_700_000_100,
                history_max_points=1000,
            )
            assert history.total_points == 1
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
            assert ssh.max_open_connections == 1
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_poller_skips_locked_device_and_polls_others(tmp_path: Path) -> None:
    from tests.conftest import write_config_tree

    server = await start_fake_ssh(tmp_path)
    try:
        root = tmp_path / "two"

        from tests.conftest import device_dict

        devices = [
            device_dict(
                alias="line-a-controller",
                host=server.host,
                port=server.port,
                identity_file=server.client_key_path,
                control_identity_file=server.client_control_key_path,
                host_key_fingerprint=server.fingerprint,
            ),
            device_dict(
                alias="line-b-controller",
                host=server.host,
                port=server.port,
                identity_file=server.client_key_path,
                control_identity_file=server.client_control_key_path,
                host_key_fingerprint=server.fingerprint,
            ),
        ]
        config_dir = write_config_tree(root, devices=devices)
        loaded = load_config(config_dir)
        store = await Store.open(Path(loaded.gateway.data_dir))
        ssh = SshManager(loaded.devices, loaded.gateway)
        poller = Poller(loaded, store, ssh, now_fn=lambda: 1_700_000_100)
        try:
            await ssh._states["line-a-controller"].lock.acquire()
            await poller.poll_all()
            runtime_b = await store.get_runtime("line-b-controller")
            runtime_a = await store.get_runtime("line-a-controller")
            assert runtime_b is not None
            assert "temp" in (runtime_b["snapshot_json"] or "")
            assert runtime_a is None or not runtime_a.get("snapshot_json")
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
            assert ssh.max_open_connections == 1
            assert ssh._states["line-b-controller"].open_count == 1
        finally:
            if ssh._states["line-a-controller"].lock.locked():
                ssh._states["line-a-controller"].lock.release()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()
