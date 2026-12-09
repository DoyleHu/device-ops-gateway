"""阶段 2：MCP 只读工具业务（不经控制单据，使用假 SSH / 缓存夹具）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from gateway.catalog import load_config
from gateway.ssh_exec import SshManager
from gateway.store import Store
from gateway.tools import TOOL_ERRORS, ReadService
from tests.conftest import default_gateway_dict, write_loopback_config
from tests.fake_ssh import start_fake_ssh


async def _boot(tmp_path: Path, server, *, gateway_overrides: dict | None = None, enabled: bool = True):
    if gateway_overrides:
        root = tmp_path / "cfgroot"
        from tests.conftest import default_profile_dict, write_config_tree, write_secret

        data_dir = root / "data"
        data_dir.mkdir(parents=True)
        raw = default_gateway_dict(data_dir)
        raw.update(gateway_overrides)
        from tests.conftest import device_dict

        devices = [
            device_dict(
                host=server.host,
                port=server.port,
                identity_file=server.client_key_path,
                control_identity_file=server.client_control_key_path,
                host_key_fingerprint=server.fingerprint,
                enabled=enabled,
            )
        ]
        config_dir = root / "cfg"
        config_dir.mkdir(parents=True)
        (config_dir / "gateway.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        (config_dir / "devices.yaml").write_text(yaml.safe_dump({"devices": devices}, allow_unicode=True), encoding="utf-8")
        profiles = config_dir / "profiles"
        profiles.mkdir()
        (profiles / "controller-v1.yaml").write_text(yaml.safe_dump(default_profile_dict(), allow_unicode=True), encoding="utf-8")
        # write_secret 不是必须，identity 已存在
        _ = write_config_tree
        _ = write_secret
    else:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
            enabled=enabled,
        )
    loaded = load_config(config_dir)
    store = await Store.open(Path(loaded.gateway.data_dir))
    ssh = SshManager(loaded.devices, loaded.gateway)
    now = {"t": 1_700_000_000}

    def now_fn() -> int:
        return now["t"]

    service = ReadService(loaded, store, ssh, now_fn=now_fn)
    return loaded, store, ssh, service, now


@pytest.mark.asyncio
async def test_list_devices_omits_secrets_and_addresses(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.list_devices()
            assert "error" not in body
            item = body["devices"][0]
            assert set(item) == {
                "alias",
                "profile",
                "enabled",
                "reachable",
                "status_collected_at",
                "stale",
                "snapshot_usable",
            }
            dumped = json.dumps(body)
            assert "127.0.0.1" not in dumped
            assert "ops-read" not in dumped
            assert "identity_file" not in dumped
            assert "data_dir" not in dumped
            assert "config_dir" not in dumped
            assert "SHA256:" not in dumped
            assert str(server.client_key_path) not in dumped
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_list_operations_does_not_return_templates(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.list_operations("line-a-controller")
            ids = {op["operation_id"] for op in body["operations"]}
            assert {"status", "logs", "status-history", "set-speed"} <= ids
            dumped = json.dumps(body)
            assert "command" not in dumped
            assert "motion speed" not in dumped
            assert "log show" not in dumped
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_cache_hit_does_not_initiate_ssh(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, now = await _boot(tmp_path, server)
        try:
            await store.record_success_snapshot(
                "line-a-controller",
                now["t"] - 10,
                {"temp": 25, "token": "secret-value"},
                "temp=25\ntoken=secret-value\n",
            )
            before = ssh.exec_attempts("line-a-controller")
            handshakes = server.recorder.handshakes
            body = await service.read_device("line-a-controller", "status")
            assert "error" not in body
            assert body["stale"] is False
            assert body["snapshot"]["temp"] == 25
            assert body["snapshot"]["token"] == "***"
            assert "secret-value" not in json.dumps(body)
            assert ssh.exec_attempts("line-a-controller") == before
            assert server.recorder.handshakes == handshakes
            assert server.recorder.exec_commands == []
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_stale_data_when_cache_exceeds_max_age(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, now = await _boot(tmp_path, server)
        try:
            await store.record_success_snapshot(
                "line-a-controller",
                now["t"] - 400,
                {"temp": 1},
                "temp=1\n",
            )
            body = await service.read_device("line-a-controller", "status")
            assert body == {"error": "stale_data"}
            assert "snapshot" not in body
            assert server.recorder.exec_commands == []
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_unknown_device_and_operation_and_invalid_params_do_not_ssh(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            cases = [
                await service.read_device("no-such-device", "status"),
                await service.read_device("line-a-controller", "not-registered"),
                await service.read_device("line-a-controller", "set-speed", {"speed": 1}),
                await service.read_device("line-a-controller", "logs", {"log_id": "app", "lines": True}),
                await service.read_device("line-a-controller", "status-history", {}, freshness="cache"),
                await service.read_device("line-a-controller", "logs", {"log_id": "app"}, freshness="cache"),
                await service.read_device("line-a-controller", "logs", {"log_id": "app", "extra": 1}),
            ]
            assert cases[0]["error"] == "unknown_device"
            assert cases[1]["error"] == "unknown_operation"
            assert cases[2]["error"] == "unknown_operation"
            assert cases[3]["error"] == "invalid_params"
            assert cases[4]["error"] == "invalid_params"
            assert cases[5]["error"] == "invalid_params"
            assert cases[6]["error"] == "invalid_params"
            assert all(item["error"] in TOOL_ERRORS for item in cases)
            assert server.recorder.exec_commands == []
            assert server.recorder.handshakes == 0
            assert ssh.exec_attempts("line-a-controller") == 0
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_status_history_window_via_ssh(tmp_path: Path) -> None:
    """0.4.9：status-history 经 SSH 查设备；批级 camelCase→snake_case，points 保持 camelCase。"""
    cmd = "m8cli status-history --since 1000 --until 2000 --lines 200"
    payload = (
        b'{"sinceUtc":"1000","untilUtc":"2000","count":1,"truncated":false,'
        b'"points":[{"schemaVersion":1,"wallTimeMs":1500,"operationalModeName":"STOPPED"}]}\n'
    )
    server = await start_fake_ssh(tmp_path, responses={cmd: payload})
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "status-history",
                {"since_utc": 1000, "until_utc": 2000},
            )
            assert "error" not in body
            assert body["since_utc"] == 1000
            assert body["until_utc"] == 2000
            assert body["count"] == 1
            assert body["truncated"] is False
            assert "next_until_utc" not in body
            assert body["points"][0]["wallTimeMs"] == 1500
            assert body["points"][0]["operationalModeName"] == "STOPPED"
            assert cmd in server.recorder.exec_commands
            # 不得回退本地库：本地历史仍为空。
            cur = await store.raw_connection.execute("SELECT COUNT(*) FROM status_history")
            row = await cur.fetchone()
            assert int(row[0]) == 0
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_status_history_at_not_found(tmp_path: Path) -> None:
    cmd = "m8cli status-history --at 123"
    server = await start_fake_ssh(
        tmp_path, responses={cmd: b'{"error":"status_not_found"}\n'}
    )
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller", "status-history", {"at_ms": 123}
            )
            assert body["error"] == "not_found"
            assert cmd in server.recorder.exec_commands
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_status_history_empty_stdout_is_exec_failed(tmp_path: Path) -> None:
    cmd = "m8cli status-history --since 1000 --until 2000 --lines 200"
    server = await start_fake_ssh(tmp_path, responses={cmd: b""})
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "status-history",
                {"since_utc": 1000, "until_utc": 2000},
            )
            assert body["error"] == "exec_failed"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_live_status_and_logs_use_fake_ssh(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path,
        responses={
            "status --output kv": b"temp=9\nstatus=ok\n",
            "log show app --lines 200": b"alpha\nbeta secret=1\ngamma\n",
        },
    )
    try:
        _loaded, store, ssh, service, now = await _boot(tmp_path, server)
        try:
            live = await service.read_device("line-a-controller", "status", freshness="live")
            assert live["snapshot"]["temp"] == "9"
            assert live["stale"] is False
            logs = await service.read_device(
                "line-a-controller",
                "logs",
                {"log_id": "app", "contains": "beta"},
            )
            assert logs["lines_requested"] == 200
            assert logs["lines_before_filter"] == 3
            assert logs["lines_after_filter"] == 1
            assert "beta" in logs["text"]
            assert "secret=1" not in logs["text"]
            assert "***" in logs["text"]
            assert "alpha" not in logs["text"]
            assert ssh.exec_attempts("line-a-controller") == 2
            # 只读工具默认读账号；两次实时读复用同一连接。
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
            assert ssh.max_open_connections == 1
            assert ssh.handshake_count("line-a-controller") == 1
            assert ssh._states["line-a-controller"].open_count == 1
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_control_waiting_live_read_is_busy_without_ssh(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        ssh.begin_control_wait("line-a-controller")
        try:
            body = await service.read_device("line-a-controller", "status", freshness="live")
            assert body["error"] == "busy"
            assert server.recorder.exec_commands == []
            assert ssh.exec_attempts("line-a-controller") == 0
        finally:
            ssh.end_control_wait("line-a-controller")
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_disabled_device_rejected(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server, enabled=False)
        try:
            assert (await service.read_device("line-a-controller", "status"))["error"] == "device_disabled"
            assert (await service.list_operations("line-a-controller"))["error"] == "device_disabled"
            listed = await service.list_devices()
            assert listed["devices"][0]["enabled"] is False
            assert server.recorder.exec_commands == []
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_without_contains_do_not_require_filter(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path,
        responses={"log show app --lines 200": b"alpha\nbeta\n"},
    )
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device("line-a-controller", "logs", {"log_id": "app"})
            assert "error" not in body
            assert body["lines_requested"] == 200
            assert body["lines_returned"] == 2
            assert "alpha" in body["text"]
            assert "lines_before_filter" not in body
            assert "lines_after_filter" not in body
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
            assert ssh.max_open_connections == 1
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_stale_flag_when_cache_older_than_stale_after(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, now = await _boot(tmp_path, server)
        try:
            await store.record_success_snapshot(
                "line-a-controller",
                now["t"] - 200,  # 默认 stale_after_seconds=180
                {"temp": 3},
                "temp=3\n",
            )
            body = await service.read_device("line-a-controller", "status")
            assert body["stale"] is True
            assert body["snapshot"]["temp"] == 3
            assert server.recorder.exec_commands == []
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_parse_error_does_not_overwrite_snapshot(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path,
        responses={
            "status --output kv": (
                b"this is not status\n"
                b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
                b"hidden-key-material\n"
                b"-----END OPENSSH PRIVATE KEY-----\n"
            )
        },
    )
    try:
        _loaded, store, ssh, service, now = await _boot(tmp_path, server)
        try:
            await store.record_success_snapshot(
                "line-a-controller",
                now["t"] - 5,
                {"temp": 7},
                "temp=7\n",
            )
            body = await service.read_device("line-a-controller", "status", freshness="live")
            assert body["error"] == "parse_error"
            assert "hidden-key-material" not in json.dumps(body)
            assert "BEGIN" not in json.dumps(body)
            assert body.get("raw_excerpt")
            cached = await service.read_device("line-a-controller", "status")
            assert cached["snapshot"]["temp"] == 7
            assert "error" not in cached
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_live_read_rate_limited_does_not_ssh(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path,
        responses={"status --output kv": b"temp=1\n"},
    )
    try:
        _loaded, store, ssh, service, _now = await _boot(
            tmp_path, server, gateway_overrides={"ssh_reads_per_minute": 1}
        )
        try:
            first = await service.read_device("line-a-controller", "status", freshness="live")
            assert "error" not in first
            second = await service.read_device("line-a-controller", "status", freshness="live")
            assert second == {"error": "rate_limited"}
            assert len(server.recorder.exec_commands) == 1
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_busy_and_forbidden_do_not_consume_ssh_quota(tmp_path: Path) -> None:
    server = await start_fake_ssh(
        tmp_path,
        responses={"status --output kv": b"temp=2\n"},
    )
    try:
        _loaded, store, ssh, service, _now = await _boot(
            tmp_path, server, gateway_overrides={"ssh_reads_per_minute": 1}
        )
        ssh.begin_control_wait("line-a-controller")
        try:
            busy = await service.read_device("line-a-controller", "status", freshness="live")
            assert busy == {"error": "busy"}
            assert ssh.exec_attempts("line-a-controller") == 0
        finally:
            ssh.end_control_wait("line-a-controller")

        from gateway import tools as tools_mod

        original = tools_mod.prepare_command

        def _forbidden(*_args, **_kwargs):
            from gateway.validate import PrepareCommandResult, REASON_FORBIDDEN

            return PrepareCommandResult(False, None, REASON_FORBIDDEN)

        tools_mod.prepare_command = _forbidden  # type: ignore[assignment]
        try:
            forbidden = await service.read_device("line-a-controller", "status", freshness="live")
            assert forbidden == {"error": "forbidden"}
            assert ssh.exec_attempts("line-a-controller") == 0
        finally:
            tools_mod.prepare_command = original

        live = await service.read_device("line-a-controller", "status", freshness="live")
        assert "error" not in live
        assert live["snapshot"]["temp"] == "2"
        assert ssh.exec_attempts("line-a-controller") == 1
        limited = await service.read_device("line-a-controller", "status", freshness="live")
        assert limited == {"error": "rate_limited"}
        assert ssh.exec_attempts("line-a-controller") == 1
    finally:
        await ssh.close_all()
        await store.close()
        await server.close()
