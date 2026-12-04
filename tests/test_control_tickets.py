"""阶段 3：控制单据、状态机与 MCP 控制工具（临时目录 + 127.0.0.1 假 SSH）。"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
import yaml

from gateway.approval import (
    RESULT_EXCERPT_CHARS,
    ControlService,
    _result_excerpt,
)
from gateway.catalog import load_config
from gateway.ssh_exec import SshManager
from gateway.store import Store, immediate_approve, immediate_expire
from gateway.tools import ReadService
from tests.conftest import default_gateway_dict, default_profile_dict, device_dict
from tests.fake_ssh import start_fake_ssh


def _devices(server, *, extras: list[dict] | None = None, enabled: bool = True) -> list[dict]:
    from tests.conftest import device_dict

    items = [
        device_dict(
            host=server.host,
            port=server.port,
            identity_file=server.client_key_path,
            control_identity_file=server.client_control_key_path,
            host_key_fingerprint=server.fingerprint,
            enabled=enabled,
        )
    ]
    if extras:
        items.extend(extras)
    return items


def _write_tree(
    tmp_path: Path,
    server,
    *,
    gateway_overrides: dict | None = None,
    profile: dict | None = None,
    extras: list[dict] | None = None,
) -> Path:
    root = tmp_path / "cfgroot"
    data_dir = root / "data"
    data_dir.mkdir(parents=True)
    raw = default_gateway_dict(data_dir)
    if gateway_overrides:
        raw.update(gateway_overrides)
    config_dir = root / "cfg"
    config_dir.mkdir(parents=True)
    (config_dir / "gateway.yaml").write_text(
        yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8"
    )
    (config_dir / "devices.yaml").write_text(
        yaml.safe_dump({"devices": _devices(server, extras=extras)}, allow_unicode=True),
        encoding="utf-8",
    )
    profiles = config_dir / "profiles"
    profiles.mkdir()
    body = default_profile_dict() if profile is None else profile
    (profiles / "controller-v1.yaml").write_text(
        yaml.safe_dump(body, allow_unicode=True), encoding="utf-8"
    )
    return config_dir


async def _boot(
    tmp_path: Path,
    server,
    *,
    gateway_overrides: dict | None = None,
    profile: dict | None = None,
    extras: list[dict] | None = None,
):
    config_dir = _write_tree(
        tmp_path,
        server,
        gateway_overrides=gateway_overrides,
        profile=profile,
        extras=extras,
    )
    loaded = load_config(config_dir)
    store = await Store.open(Path(loaded.gateway.data_dir))
    ssh = SshManager(loaded.devices, loaded.gateway)
    now = {"t": 1_700_000_000}

    def now_fn() -> int:
        return now["t"]

    reads = ReadService(loaded, store, ssh, now_fn=now_fn)
    control = ControlService(loaded, store, ssh, now_fn=now_fn)
    return loaded, store, ssh, reads, control, now


def _fast_timeout_profile() -> dict:
    body = default_profile_dict()
    for op in body["operations"]:
        if op["id"] == "set-speed":
            op["timeout_seconds"] = 1
    return body


def _control_execs(recorder) -> list[str]:
    return [cmd for cmd in recorder.exec_commands if cmd.startswith("motion ")]


@pytest.mark.asyncio
async def test_unapproved_request_sends_no_command(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller",
                "set-speed",
                {"speed": 10},
                "raise feed for test",
            )
            assert body["status"] == "pending"
            assert "error" not in body
            assert _control_execs(server.recorder) == []
            got = await control.get_control_request(body["request_id"], wait_seconds=0)
            assert got["status"] == "pending"
            assert got["command_sent"] is None
            assert "command_text" not in got
            assert "motion speed" not in str(got)
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_command_mismatch_sends_zero_commands(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "mismatch case"
            )
            request_id = body["request_id"]
            await store.raw_connection.execute(
                "UPDATE control_requests SET command_text=? WHERE request_id=?",
                ("motion speed 99", request_id),
            )
            await store.raw_connection.commit()
            result = await control.approve(request_id, decided_by="operator-a")
            assert result["ok"]
            await control.wait_inflight(request_id)
            got = await control.get_control_request(request_id)
            assert got["status"] == "failed"
            assert got["error"] == "send_failed"
            assert got["command_sent"] is False
            assert got["retry_allowed"] is True
            assert _control_execs(server.recorder) == []
            assert len(_control_execs(server.recorder)) == 0
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_after_timeout_new_request_is_busy(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    server.recorder.hang_commands.add("motion speed 10")
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(
            tmp_path, server, profile=_fast_timeout_profile()
        )
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "timeout case"
            )
            request_id = body["request_id"]
            await control.approve(request_id, decided_by="operator-a")
            await control.wait_inflight(request_id)
            got = await control.get_control_request(request_id)
            assert got["status"] == "uncertain"
            assert got["error"] == "timeout"
            assert got["command_sent"] is True
            assert got["retry_allowed"] is False
            assert got["needs_human_ack"] is True
            second = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 20}, "should be busy"
            )
            assert second == {"error": "busy", "request_id": request_id}
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_after_connect_failure_new_request_allowed(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    server.recorder.refuse_auth = True
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "connect fail"
            )
            request_id = body["request_id"]
            await control.approve(request_id, decided_by="operator-a")
            await control.wait_inflight(request_id)
            got = await control.get_control_request(request_id)
            assert got["status"] == "failed"
            assert got["error"] == "send_failed"
            assert got["command_sent"] is False
            assert _control_execs(server.recorder) == []
            server.recorder.refuse_auth = False
            second = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 12}, "retry after send_failed"
            )
            assert "error" not in second
            assert second["status"] == "pending"
            assert second["request_id"] != request_id
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_two_connections_race_approve_and_expire_one_winner(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "race case"
            )
            request_id = body["request_id"]
            ticket = await store.get_control(request_id)
            assert ticket is not None
            approve_now = str(int(ticket["requested_at"]) + 1)
            expire_now = ticket["expires_at"]
            conn2 = await store.connect_additional()
            try:
                first, second = await asyncio.gather(
                    immediate_approve(
                        store.raw_connection,
                        request_id,
                        decided_by="operator-a",
                        now=approve_now,
                    ),
                    immediate_expire(conn2, request_id, now=expire_now),
                )
            finally:
                await conn2.close()
            winners = [item for item in (first, second) if item["ok"]]
            assert len(winners) == 1
            final = await store.get_control(request_id)
            assert final is not None
            assert final["status"] in {"running", "expired"}
            if first["ok"]:
                assert final["status"] == "running"
                assert second["ok"] is False
            else:
                assert final["status"] == "expired"
                assert first["ok"] is False
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_ai_read_busy_while_control_waits_for_lock_and_does_not_run_first(
    tmp_path: Path,
) -> None:
    server = await start_fake_ssh(tmp_path)
    server.recorder.delays["status --output kv"] = 0.8
    try:
        _loaded, store, ssh, reads, control, _now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "wait for lock"
            )
            request_id = body["request_id"]

            async def in_progress_read() -> dict:
                return await reads.read_device(
                    "line-a-controller", "status", freshness="live"
                )

            read_task = asyncio.create_task(in_progress_read())
            await asyncio.sleep(0.15)
            approve_task = asyncio.create_task(
                control.approve(request_id, decided_by="operator-a")
            )
            await asyncio.sleep(0.05)
            later_read = await reads.read_device(
                "line-a-controller", "status", freshness="live"
            )
            assert later_read == {"error": "busy"}
            approve_result = await approve_task
            assert approve_result["ok"]
            read_body = await read_task
            assert "error" not in read_body
            await control.wait_inflight(request_id)
            got = await control.get_control_request(request_id)
            assert got["status"] == "succeeded"
            assert got["command_sent"] is True
            control_cmds = _control_execs(server.recorder)
            assert control_cmds == ["motion speed 10"]
            # 后到的 AI 读不得插在控制执行之前发出。
            first_control = server.recorder.exec_commands.index("motion speed 10")
            trailing_status = [
                i
                for i, cmd in enumerate(server.recorder.exec_commands)
                if cmd == "status --output kv" and i < first_control
            ]
            assert trailing_status, "应先有一条进行中的读"
            assert all(i < first_control for i in trailing_status)
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_lock_wait_covers_in_progress_read(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    server.recorder.delays["status --output kv"] = 1.0
    try:
        _loaded, store, ssh, reads, control, _now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 7}, "cover in-progress read"
            )
            request_id = body["request_id"]
            read_task = asyncio.create_task(
                reads.read_device("line-a-controller", "status", freshness="live")
            )
            await asyncio.sleep(0.15)
            result = await control.approve(request_id, decided_by="operator-a")
            assert result["ok"]
            try:
                await control.wait_inflight(request_id)
            finally:
                await read_task
            got = await control.get_control_request(request_id)
            assert got["status"] == "succeeded"
            assert got["command_sent"] is True
            assert "motion speed 7" in server.recorder.exec_commands
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_prepare_reject_returns_forbidden_and_does_not_create_ticket(
    tmp_path: Path,
) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(
            tmp_path, server, gateway_overrides={"max_command_chars": 13}
        )
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 1}, "too long when rendered"
            )
            assert body == {"error": "forbidden"}
            assert await store.count_pending() == 0
            assert await store.get_open_control_for_alias("line-a-controller") is None
            assert _control_execs(server.recorder) == []
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_json_true_is_not_accepted_as_int_control_param(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": True}, "bool as int"
            )
            assert body == {"error": "invalid_params"}
            assert await store.count_pending() == 0
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_open_ticket_blocks_other_params_same_device(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            first = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "first"
            )
            second = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 11}, "second"
            )
            assert second == {"error": "busy", "request_id": first["request_id"]}
            same = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "repeat same params"
            )
            assert same["request_id"] == first["request_id"]
            assert same["status"] == "pending"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_global_pending_cap_returns_too_many_requests(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        extras = [
            device_dict(
                alias="line-b-controller",
                host=server.host,
                port=server.port,
                identity_file=server.client_key_path,
                control_identity_file=server.client_control_key_path,
                host_key_fingerprint=server.fingerprint,
            )
        ]
        _loaded, store, ssh, _reads, control, _now = await _boot(
            tmp_path,
            server,
            gateway_overrides={"max_pending_requests": 1},
            extras=extras,
        )
        try:
            first = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "first device"
            )
            assert "error" not in first
            second = await control.request_control(
                "line-b-controller", "set-speed", {"speed": 10}, "second device"
            )
            assert second == {"error": "too_many_requests"}
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_reject_and_expire_send_no_command(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, now = await _boot(tmp_path, server)
        try:
            first = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "to reject"
            )
            rejected = await control.reject(first["request_id"], decided_by="operator-a")
            assert rejected["ok"]
            got = await control.get_control_request(first["request_id"])
            assert got["status"] == "rejected"
            assert _control_execs(server.recorder) == []

            second = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 11}, "to expire"
            )
            now["t"] = now["t"] + _loaded.gateway.approval_ttl_seconds
            expired = await control.expire(second["request_id"])
            assert expired["ok"]
            got = await control.get_control_request(second["request_id"])
            assert got["status"] == "expired"
            assert _control_execs(server.recorder) == []
            # 过期后可以再申请（与超时 uncertain 的 busy 不同）
            third = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 12}, "after expire"
            )
            assert third["status"] == "pending"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_clock_rollback_query_still_returns_ticket(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "clock case"
            )
            requested = now["t"]
            now["t"] = requested - 30
            got = await control.get_control_request(body["request_id"], wait_seconds=0)
            assert got.get("error") is None
            assert got["status"] == "pending"
            assert got["clock_anomaly"] is True
            assert got["request_id"] == body["request_id"]
            expired = await control.expire(body["request_id"])
            assert expired["ok"] is False
            assert expired["reason"] == "clock_anomaly"
            still = await store.get_control(body["request_id"])
            assert still is not None
            assert still["status"] == "pending"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_leftover_running_recovers_to_uncertain(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "recover case"
            )
            request_id = body["request_id"]
            await store.raw_connection.execute(
                "UPDATE control_requests SET status='running', decided_by=?, decided_at=? WHERE request_id=?",
                ("operator-a", str(_now["t"]), request_id),
            )
            await store.raw_connection.commit()
            recovered = await control.recover_running()
            assert len(recovered) == 1
            got = await control.get_control_request(request_id)
            assert got["status"] == "uncertain"
            assert got["error"] == "gateway_restarted"
            assert got["needs_human_ack"] is True
            assert got["retry_allowed"] is False
            busy = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 11}, "blocked by uncertain"
            )
            assert busy["error"] == "busy"
            acked = await control.acknowledge(request_id, acked_by="operator-a", decision_note="checked")
            assert acked["ok"]
            after = await control.get_control_request(request_id)
            assert after["status"] == "acknowledged"
            again = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 11}, "after ack"
            )
            assert again["status"] == "pending"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_success_and_exec_failed(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            ok_body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "success case"
            )
            await control.approve(ok_body["request_id"], decided_by="operator-a")
            await control.wait_inflight(ok_body["request_id"])
            got = await control.get_control_request(ok_body["request_id"])
            assert got["status"] == "succeeded"
            assert got["command_sent"] is True
            assert got["exit_code"] == 0
            assert got["error"] is None
            assert got["readback"] is not None
            assert got["result_excerpt"] == "temp=25\nstatus=ok\n"
            assert "stderr:" not in got["result_excerpt"]
            assert "command_text" not in got
            assert "motion speed" not in str(got)
            assert server.recorder.exec_commands == ["motion speed 10", "status --output kv"]
            # 批准成功：控制命令认证为控制账号，随后回读为读账号。
            assert server.recorder.auth_usernames == ["ops-control", "ops-read"]
            assert ssh.max_open_connections == 1
            assert ssh._states["line-a-controller"].open_count == 1
            assert ssh._states["line-a-controller"].conn_username == "ops-read"

            server.recorder.exit_codes["motion speed 8"] = 3
            fail_body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 8}, "exec fail"
            )
            await control.approve(fail_body["request_id"], decided_by="operator-a")
            await control.wait_inflight(fail_body["request_id"])
            failed = await control.get_control_request(fail_body["request_id"])
            assert failed["status"] == "failed"
            assert failed["error"] == "exec_failed"
            assert failed["command_sent"] is True
            assert failed["exit_code"] == 3
            assert failed["retry_allowed"] is True
            assert failed["readback"] is not None
            assert failed["result_excerpt"] == "temp=25\nstatus=ok\n"
            assert "stderr:" not in failed["result_excerpt"]
            assert server.recorder.exec_commands == [
                "motion speed 10",
                "status --output kv",
                "motion speed 8",
                "status --output kv",
            ]
            assert server.recorder.auth_usernames == [
                "ops-control",
                "ops-read",
                "ops-control",
                "ops-read",
            ]
            assert ssh.max_open_connections == 1
            assert ssh._states["line-a-controller"].open_count == 1
            assert ssh._states["line-a-controller"].conn_username == "ops-read"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_default_ttl_comes_from_config(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, now = await _boot(tmp_path, server)
        try:
            assert loaded.gateway.approval_ttl_seconds == 180
            body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "ttl check"
            )
            got = await control.get_control_request(body["request_id"], wait_seconds=0)
            assert got["expires_at"] - got["requested_at"] == loaded.gateway.approval_ttl_seconds
            assert got["requested_at"] == now["t"]
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_invalid_reason_and_missing_ticket(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            assert await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, ""
            ) == {"error": "invalid_params"}
            assert await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "x" * 501
            ) == {"error": "invalid_params"}
            assert await control.request_control(
                "line-a-controller", "status", {}, "not a control op"
            ) == {"error": "unknown_operation"}
            assert await control.get_control_request("does-not-exist") == {"error": "not_found"}
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


def test_result_excerpt_keeps_stdout_only_when_stderr_empty() -> None:
    stdout = "device recover ret=0\n"
    assert _result_excerpt(stdout, "") == stdout
    assert _result_excerpt(stdout, None) == stdout  # type: ignore[arg-type]
    assert _result_excerpt("", "") == ""


def test_result_excerpt_includes_stderr_and_stdout() -> None:
    stdout = "device recover ret=1\n"
    stderr = "connect failed\n"
    excerpt = _result_excerpt(stdout, stderr)
    assert excerpt == "device recover ret=1\nstderr:\nconnect failed\n"
    # 标准输出没有换行时补一个，再写 stderr 段。
    assert _result_excerpt("out-only", "err-only") == "out-only\nstderr:\nerr-only"
    assert _result_excerpt("", "err-only") == "stderr:\nerr-only"


def test_result_excerpt_respects_length_limit() -> None:
    stdout = "S" * (RESULT_EXCERPT_CHARS + 50)
    assert _result_excerpt(stdout, "") == stdout[:RESULT_EXCERPT_CHARS]
    long_out = "A" * RESULT_EXCERPT_CHARS
    long_err = "B" * RESULT_EXCERPT_CHARS
    excerpt = _result_excerpt(long_out, long_err)
    assert len(excerpt) <= RESULT_EXCERPT_CHARS
    assert excerpt.startswith("A")
    assert "stderr:\n" in excerpt
    assert "B" in excerpt


@pytest.mark.asyncio
async def test_control_ticket_excerpt_includes_stderr_and_redacts_on_export(
    tmp_path: Path,
) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            ok_body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 10}, "excerpt success"
            )
            await control.approve(ok_body["request_id"], decided_by="operator-a")
            await control.wait_inflight(ok_body["request_id"])
            ok = await control.get_control_request(ok_body["request_id"])
            assert ok["status"] == "succeeded"
            assert ok["result_excerpt"] == "temp=25\nstatus=ok\n"
            assert "stderr:" not in ok["result_excerpt"]

            server.recorder.responses["motion speed 8"] = b"ret=1\n"
            server.recorder.stderr_responses["motion speed 8"] = b"denied\ntoken=not-for-export\n"
            server.recorder.exit_codes["motion speed 8"] = 1
            fail_body = await control.request_control(
                "line-a-controller", "set-speed", {"speed": 8}, "excerpt stderr"
            )
            await control.approve(fail_body["request_id"], decided_by="operator-a")
            await control.wait_inflight(fail_body["request_id"])
            failed = await control.get_control_request(fail_body["request_id"])
            assert failed["status"] == "failed"
            assert failed["error"] == "exec_failed"
            assert failed["exit_code"] == 1
            excerpt = failed["result_excerpt"]
            assert "ret=1" in excerpt
            assert "denied" in excerpt
            assert "stderr:" in excerpt
            assert "token=***" in excerpt
            assert "not-for-export" not in excerpt
            assert "command_text" not in failed
            stored = await store.get_control(fail_body["request_id"])
            assert stored is not None
            assert "not-for-export" in stored["result_excerpt"]
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()
