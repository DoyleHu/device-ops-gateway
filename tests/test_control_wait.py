"""get_control_request 默认等待与 wait_seconds（规格 0.4.5）。"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from gateway.approval import WAIT_SECONDS_MAX, parse_wait_seconds
from gateway.config import GATEWAY_DEFAULTS
from gateway.forward_protocol import socket_path
from gateway.forward_server import ForwardSocketServer
from gateway.mcp_forward import ForwardClient
from gateway.mcp_stdio import build_mcp_server_from_dispatch, dispatch_tool
from tests.fake_ssh import start_fake_ssh
from tests.test_control_tickets import _boot


async def _pending(control, *, reason: str = "wait test"):
    body = await control.request_control(
        "line-a-controller", "set-speed", {"speed": 10}, reason
    )
    assert "error" not in body
    assert body["status"] == "pending"
    return body["request_id"]


@pytest.mark.asyncio
async def test_default_query_waits_until_rejected(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="default wait reject")
            task = asyncio.create_task(control.get_control_request(request_id))
            await asyncio.sleep(0.05)
            assert not task.done()
            snapshot = await control.get_control_request(request_id, wait_seconds=0)
            assert snapshot["status"] == "pending"
            rejected = await control.reject(request_id, decided_by="operator-a")
            assert rejected["ok"]
            got = await asyncio.wait_for(task, timeout=1)
            assert got["status"] == "rejected"
            assert "command_text" not in got
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_wait_seconds_zero_returns_immediately(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="zero wait")
            got = await asyncio.wait_for(
                control.get_control_request(request_id, wait_seconds=0),
                timeout=0.5,
            )
            assert got["status"] == "pending"
            assert got["command_sent"] is None
            assert "command_text" not in got
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_running_does_not_return_early_execution_wakes(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    server.recorder.delays["motion speed 10"] = 0.4
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="running not terminal")
            task = asyncio.create_task(control.get_control_request(request_id))
            await asyncio.sleep(0.05)
            approved = await control.approve(request_id, decided_by="operator-a")
            assert approved["ok"]
            await asyncio.sleep(0.1)
            assert not task.done()
            mid = await control.get_control_request(request_id, wait_seconds=0)
            assert mid["status"] == "running"
            got = await asyncio.wait_for(task, timeout=2)
            assert got["status"] == "succeeded"
            assert got["command_sent"] is True
            assert "command_text" not in got
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_expire_during_wait_returns_immediately(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="expire while waiting")
            task = asyncio.create_task(control.get_control_request(request_id))
            await asyncio.sleep(0.05)
            assert not task.done()
            now["t"] = now["t"] + loaded.gateway.approval_ttl_seconds
            expired = await control.expire_due()
            assert expired
            got = await asyncio.wait_for(task, timeout=1)
            assert got["status"] == "expired"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_wait_timeout_returns_current_status(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="wait budget ends")
            got = await asyncio.wait_for(
                control.get_control_request(request_id, wait_seconds=1),
                timeout=2,
            )
            assert got["status"] == "pending"
            assert "error" not in got or got.get("error") is None
            assert "command_text" not in got
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_terminal_ticket_returns_immediately(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="already rejected")
            assert (await control.reject(request_id, decided_by="operator-a"))["ok"]
            got = await asyncio.wait_for(control.get_control_request(request_id), timeout=0.5)
            assert got["status"] == "rejected"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.parametrize("value", [True, False, -1, 3601, "1", 1.5, 0.0])
def test_parse_wait_seconds_rejects_invalid(value: object) -> None:
    ok, parsed = parse_wait_seconds(value)
    assert ok is False
    assert parsed is None


@pytest.mark.parametrize("value", [0, 1, 180, WAIT_SECONDS_MAX])
def test_parse_wait_seconds_accepts_int(value: int) -> None:
    ok, parsed = parse_wait_seconds(value)
    assert ok is True
    assert parsed == value


def test_parse_wait_seconds_omitted_is_default() -> None:
    ok, parsed = parse_wait_seconds(None)
    assert ok is True
    assert parsed is None


@pytest.mark.asyncio
async def test_invalid_wait_seconds_returns_invalid_params(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="invalid wait")
            for value in (True, False, -1, 3601, "30", 1.5):
                got = await control.get_control_request(request_id, wait_seconds=value)
                assert got == {"error": "invalid_params"}, value
            snapshot = await control.get_control_request(request_id, wait_seconds=0)
            assert snapshot["status"] == "pending"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_dispatch_tool_validates_wait_seconds(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="dispatch wait")
            for value in (True, False, -1, 3601, "30"):
                got = await dispatch_tool(
                    reads,
                    control,
                    "get_control_request",
                    {"request_id": request_id, "wait_seconds": value},
                )
                assert got == {"error": "invalid_params"}, value
            got = await dispatch_tool(
                reads,
                control,
                "get_control_request",
                {"request_id": request_id, "wait_seconds": 0},
            )
            assert got["status"] == "pending"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_cancelled_wait_leaves_ticket_pending(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="cancel wait")
            task = asyncio.create_task(control.get_control_request(request_id))
            await asyncio.sleep(0.05)
            assert not task.done()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            got = await control.get_control_request(request_id, wait_seconds=0)
            assert got["status"] == "pending"
            assert request_id not in control._waiters
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_wait_does_not_block_other_queries(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="nonblocking wait")
            waiter = asyncio.create_task(control.get_control_request(request_id))
            await asyncio.sleep(0.05)
            listed = await asyncio.wait_for(reads.list_devices(), timeout=0.5)
            assert "error" not in listed
            snapshot = await asyncio.wait_for(
                control.get_control_request(request_id, wait_seconds=0),
                timeout=0.5,
            )
            assert snapshot["status"] == "pending"
            assert not waiter.done()
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_forward_disconnect_cancels_wait(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, reads, control, _now = await _boot(tmp_path, server)
        data_dir = Path(loaded.gateway.data_dir)

        async def _dispatch(method: str, params: dict) -> dict:
            return await dispatch_tool(reads, control, method, params)

        forward = ForwardSocketServer(data_dir, _dispatch)
        await forward.start()
        client = ForwardClient(socket_path(data_dir))
        try:
            await client.connect()
            request_id = await _pending(control, reason="forward cancel")
            task = asyncio.create_task(
                client.call("get_control_request", {"request_id": request_id})
            )
            await asyncio.sleep(0.1)
            assert not task.done()
            await client.close()
            with pytest.raises(Exception):
                await asyncio.wait_for(task, timeout=1)
            for _ in range(20):
                if request_id not in control._waiters:
                    break
                await asyncio.sleep(0.05)
            assert request_id not in control._waiters
            got = await control.get_control_request(request_id, wait_seconds=0)
            assert got["status"] == "pending"
        finally:
            await client.close()
            await forward.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_wait_cap_covers_ttl_lock_and_command_timeout(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="cap math")
            ticket = await store.get_control(request_id)
            assert ticket is not None
            expected = (
                loaded.gateway.approval_ttl_seconds
                + loaded.gateway.lock_wait_seconds
                + 10  # set-speed timeout_seconds in the test profile
            )
            assert now["t"] == ticket["requested_at"] or int(ticket["requested_at"]) == now["t"]
            assert control._wait_cap_seconds(ticket) == expected
            assert control._wait_budget_seconds(ticket, None) == expected
            assert control._wait_budget_seconds(ticket, 5) == 5
            assert control._wait_budget_seconds(ticket, 3600) == expected
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()



@pytest.mark.asyncio
async def test_waiter_calls_expire_due_during_wait(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, _reads, control, _now = await _boot(tmp_path, server)
        try:
            request_id = await _pending(control, reason="expire scan in wait")
            calls = {"n": 0}
            original = control.expire_due

            async def wrapped() -> list[dict]:
                calls["n"] += 1
                return await original()

            control.expire_due = wrapped  # type: ignore[method-assign]
            got = await asyncio.wait_for(
                control.get_control_request(request_id, wait_seconds=1),
                timeout=2,
            )
            assert got["status"] == "pending"
            assert calls["n"] >= 2
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


def test_default_approval_ttl_is_180() -> None:
    assert GATEWAY_DEFAULTS["approval_ttl_seconds"] == 180


@pytest.mark.asyncio
async def test_mcp_tool_description_mentions_default_wait() -> None:
    async def _dispatch(method: str, params: dict) -> dict:
        return {}

    mcp = build_mcp_server_from_dispatch(_dispatch)
    listed = await mcp.list_tools()
    tools = {tool.name: tool for tool in listed}
    desc = tools["get_control_request"].description or ""
    assert "默认等到单据结束" in desc
    assert "wait_seconds=0" in desc
    assert "command_text" in desc
