"""0.4.9：无后台状态轮询；按需 status 更新短缓存，不写本地历史。"""

from __future__ import annotations

from pathlib import Path

import pytest

from gateway.catalog import load_config
from gateway.ssh_exec import SshManager
from gateway.store import Store
from gateway.tools import ReadService
from tests.conftest import write_config_tree, write_loopback_config
from tests.fake_ssh import start_fake_ssh


@pytest.mark.asyncio
async def test_live_status_updates_short_cache_without_local_history(tmp_path: Path) -> None:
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
        service = ReadService(loaded, store, ssh, now_fn=lambda: 1_700_000_100)
        try:
            first = await service.read_device("line-a-controller", "status", freshness="live")
            second = await service.read_device("line-a-controller", "status", freshness="live")
            assert first["snapshot"]["temp"] == "25"
            assert second["snapshot"]["temp"] == "25"
            runtime = await store.get_runtime("line-a-controller")
            assert runtime is not None
            assert runtime["reachable"] is True
            assert "temp" in runtime["snapshot_json"]
            cur = await store.raw_connection.execute("SELECT COUNT(*) FROM status_history")
            row = await cur.fetchone()
            assert int(row[0]) == 0
            assert ssh.handshake_count("line-a-controller") == 1
            assert server.recorder.handshakes == 1
            assert server.recorder.auth_usernames == ["ops-read", "ops-read"] or set(
                server.recorder.auth_usernames
            ) == {"ops-read"}
            assert "ops-control" not in server.recorder.auth_usernames
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_ondemand_status_skips_when_control_waiting(tmp_path: Path) -> None:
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
        service = ReadService(loaded, store, ssh)
        ssh.begin_control_wait("line-a-controller")
        try:
            body = await service.read_device("line-a-controller", "status", freshness="live")
            assert body["error"] == "busy"
            assert server.recorder.exec_commands == []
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
        service = ReadService(loaded, store, ssh, now_fn=lambda: 1_700_000_100)
        try:
            ok = await service.read_device("line-a-controller", "status", freshness="live")
            assert "error" not in ok
            server.recorder.responses["status --output kv"] = b"???? not a status line"
            bad = await service.read_device("line-a-controller", "status", freshness="live")
            assert bad["error"] == "parse_error"
            runtime = await store.get_runtime("line-a-controller")
            assert runtime is not None
            assert "temp" in runtime["snapshot_json"]
            assert runtime["last_error"] == "parse_error"
            cur = await store.raw_connection.execute("SELECT COUNT(*) FROM status_history")
            row = await cur.fetchone()
            assert int(row[0]) == 0
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_locked_device_busy_does_not_block_other_device_read(tmp_path: Path) -> None:
    from tests.conftest import device_dict

    server = await start_fake_ssh(
        tmp_path, responses={"status --output kv": b"temp=11\nstatus=ok\n"}
    )
    try:
        root = tmp_path / "two"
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
        service = ReadService(loaded, store, ssh, now_fn=lambda: 1_700_000_100)
        try:
            await ssh._states["line-a-controller"].lock.acquire()
            busy = await service.read_device("line-a-controller", "status", freshness="live")
            ok = await service.read_device("line-b-controller", "status", freshness="live")
            assert busy["error"] == "busy"
            assert ok["snapshot"]["temp"] == "11"
            runtime_b = await store.get_runtime("line-b-controller")
            assert runtime_b is not None
            assert "temp" in (runtime_b["snapshot_json"] or "")
        finally:
            if ssh._states["line-a-controller"].lock.locked():
                ssh._states["line-a-controller"].lock.release()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()
