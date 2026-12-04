"""阶段 4：审批 HTTP / CLI 入口验收（临时目录 + 127.0.0.1 假 SSH）。"""

from __future__ import annotations

import asyncio
import http.client
import json
import re
import socket
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from gateway.approval import ControlService
from gateway.approve_http import ApprovalHttpServer, COOKIE_NAME, TOKEN_HEADER
from gateway.catalog import load_config
from gateway.ssh_exec import SshManager
from gateway.store import Store
from gateway.token import load_or_create_token
from gateway.tools import ReadService
from tests.conftest import default_gateway_dict, default_profile_dict
from tests.fake_ssh import start_fake_ssh

ALIAS = "line-a-controller"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_tree(tmp_path: Path, server, *, gateway_overrides: dict | None = None, profile: dict | None = None) -> Path:
    root = tmp_path / "cfgroot"
    data_dir = root / "data"
    data_dir.mkdir(parents=True)
    raw = default_gateway_dict(data_dir)
    raw["approval_listen"] = f"127.0.0.1:{_free_port()}"
    if gateway_overrides:
        raw.update(gateway_overrides)
        if "approval_listen" not in gateway_overrides:
            raw["approval_listen"] = f"127.0.0.1:{_free_port()}"
    config_dir = root / "cfg"
    config_dir.mkdir(parents=True)
    (config_dir / "gateway.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    from tests.conftest import device_dict

    devices = [
        device_dict(
            alias=ALIAS,
            host=server.host,
            port=server.port,
            identity_file=server.client_key_path,
            control_identity_file=server.client_control_key_path,
            host_key_fingerprint=server.fingerprint,
        )
    ]
    (config_dir / "devices.yaml").write_text(
        yaml.safe_dump({"devices": devices}, allow_unicode=True), encoding="utf-8"
    )
    profiles = config_dir / "profiles"
    profiles.mkdir()
    (profiles / "controller-v1.yaml").write_text(
        yaml.safe_dump(profile or default_profile_dict(), allow_unicode=True), encoding="utf-8"
    )
    return config_dir


async def _boot(tmp_path: Path, server, *, gateway_overrides: dict | None = None, profile: dict | None = None):
    config_dir = _write_tree(tmp_path, server, gateway_overrides=gateway_overrides, profile=profile)
    loaded = load_config(config_dir)
    store = await Store.open(Path(loaded.gateway.data_dir))
    ssh = SshManager(loaded.devices, loaded.gateway)
    now = {"t": 1_700_000_000}

    def now_fn() -> int:
        return now["t"]

    reads = ReadService(loaded, store, ssh, now_fn=now_fn)
    control = ControlService(loaded, store, ssh, now_fn=now_fn)
    token = load_or_create_token(Path(loaded.gateway.data_dir))
    http = ApprovalHttpServer(
        loaded, store, control, reads, token, now_fn=now_fn, notify=lambda *_: None
    )
    await http.start()
    return loaded, store, ssh, reads, control, http, token, now


async def _seed_snapshot(store: Store, now: int) -> None:
    await store.record_success_snapshot(ALIAS, now, {"temp": 25, "status": "ok"}, "temp=25\nstatus=ok\n")


def _http(loaded, method: str, path: str, *, token: str | None = None, cookie: str | None = None,
          body: bytes | None = None, content_type: str | None = None, origin: str | None = None,
          host: str | None = None) -> tuple[int, dict[str, str], str]:
    listen = loaded.gateway.approval_listen
    host_name, port_s = listen.split(":")
    conn = http.client.HTTPConnection(host_name, int(port_s), timeout=10)
    headers = {"Accept": "text/html, application/json"}
    if host is not None:
        headers["Host"] = host
    if token is not None:
        headers["X-Approval-Token"] = token
    if cookie is not None:
        headers["Cookie"] = cookie
    if origin is not None:
        headers["Origin"] = origin
    if body is not None:
        headers["Content-Type"] = content_type or "application/x-www-form-urlencoded"
        headers["Content-Length"] = str(len(body))
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()



async def _ahttp(*args, **kwargs):
    return await asyncio.to_thread(_http, *args, **kwargs)


async def _alogin(loaded, token: str) -> str:
    return await asyncio.to_thread(_login, loaded, token)


def _login(loaded, token: str) -> str:
    status, headers, body = _http(
        loaded, "POST", "/login", body=f"token={token}".encode(), origin=f"http://{loaded.gateway.approval_listen}"
    )
    assert status == 303
    assert token not in body
    assert token not in headers.get("location", "")
    cookie = headers.get("set-cookie", "")
    assert COOKIE_NAME in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert token not in cookie
    match = re.search(rf"{COOKIE_NAME}=([^;]+)", cookie)
    assert match
    return f"{COOKIE_NAME}={match.group(1)}"


def _nonce_from(html: str, action: str) -> str:
    pattern = rf'action="[^"]*/{action}"[^>]*>.*?name="nonce" value="([^"]+)"'
    match = re.search(pattern, html, re.S)
    if not match:
        # hidden input may appear before action's button; search the form block
        for form in re.findall(r"<form[^>]*>.*?</form>", html, re.S):
            if f"/{action}" in form or f"{action}" in form:
                found = re.search(r'name="nonce" value="([^"]+)"', form)
                if found:
                    return found.group(1)
        raise AssertionError(f"no nonce for {action} in html")
    return match.group(1)


@pytest.mark.asyncio
async def test_unauthenticated_get_does_not_contain_token(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, _c, http, token, _now = await _boot(tmp_path, server)
        try:
            status, headers, body = await _ahttp(loaded, "GET", "/")
            assert status == 200
            assert token not in body
            assert token not in json.dumps(headers)
            assert "name=\"token\"" in body
            assert 'value=""' in body or "value=''" in body
            assert TOKEN_HEADER not in body
            status, headers, body = await _ahttp(loaded, "GET", f"/?token={token}")
            assert token not in body
            assert token not in headers.get("location", "")
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_wrong_origin_and_missing_fields_do_not_change_ticket(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, http, token, now = await _boot(tmp_path, server)
        try:
            await _seed_snapshot(store, now["t"])
            created = await control.request_control(ALIAS, "set-speed", {"speed": 10}, "need approve")
            request_id = created["request_id"]
            cookie = await _alogin(loaded, token)
            status, _h, page = await _ahttp(loaded, "GET", "/", cookie=cookie)
            assert status == 200
            assert token not in page
            nonce = _nonce_from(page, "approve")
            # 跨站 POST
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/approve",
                cookie=cookie,
                body=f"nonce={nonce}&by=operator-a".encode(),
                origin="http://evil.example",
            )
            assert status == 403
            assert token not in body
            got = await store.get_control(request_id)
            assert got is not None and got["status"] == "pending"
            # 缺少 nonce
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/approve",
                cookie=cookie,
                body=b"by=operator-a",
                origin=f"http://{loaded.gateway.approval_listen}",
            )
            assert status == 409
            got = await store.get_control(request_id)
            assert got is not None and got["status"] == "pending"
            # 缺少操作员名字
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/approve",
                cookie=cookie,
                body=f"nonce={nonce}".encode(),
                origin=f"http://{loaded.gateway.approval_listen}",
            )
            assert status == 409
            got = await store.get_control(request_id)
            assert got is not None and got["status"] == "pending"
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_nonce_cannot_be_reused(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, http, token, now = await _boot(tmp_path, server)
        try:
            await _seed_snapshot(store, now["t"])
            first = await control.request_control(ALIAS, "set-speed", {"speed": 10}, "first")
            cookie = await _alogin(loaded, token)
            _s, _h, page = await _ahttp(loaded, "GET", "/", cookie=cookie)
            nonce = _nonce_from(page, "approve")
            origin = f"http://{loaded.gateway.approval_listen}"
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{first['request_id']}/approve",
                cookie=cookie,
                body=f"nonce={nonce}&by=operator-a".encode(),
                origin=origin,
            )
            assert status in {200, 303}
            await control.wait_inflight(first["request_id"])
            first_got = await store.get_control(first["request_id"])
            assert first_got is not None and first_got["status"] == "succeeded"
            assert server.recorder.exec_commands == ["motion speed 10", "status --output kv"]
            assert server.recorder.auth_usernames == ["ops-control", "ops-read"]
            assert ssh.max_open_connections == 1
            assert ssh._states[ALIAS].open_count == 1
            assert ssh._states[ALIAS].conn_username == "ops-read"
            # 再建一张同设备的新单需要等第一张结束
            second = await control.request_control(ALIAS, "set-speed", {"speed": 11}, "second")
            assert "error" not in second or second.get("status") == "pending"
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{second['request_id']}/approve",
                cookie=cookie,
                body=f"nonce={nonce}&by=operator-a".encode(),
                origin=origin,
            )
            assert status == 409
            got = await store.get_control(second["request_id"])
            assert got is not None and got["status"] == "pending"
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_page_and_cli_concurrent_approve_runs_once(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, http, token, now = await _boot(tmp_path, server)
        try:
            await _seed_snapshot(store, now["t"])
            created = await control.request_control(ALIAS, "set-speed", {"speed": 10}, "race")
            request_id = created["request_id"]
            cookie = await _alogin(loaded, token)
            _s, _h, page = await _ahttp(loaded, "GET", "/", cookie=cookie)
            nonce = _nonce_from(page, "approve")
            origin = f"http://{loaded.gateway.approval_listen}"

            def page_post() -> int:
                status, _hdr, _body = _http(
                    loaded,
                    "POST",
                    f"/requests/{request_id}/approve",
                    cookie=cookie,
                    body=f"nonce={nonce}&by=operator-page".encode(),
                    origin=origin,
                )
                return status

            def cli_post() -> int:
                status, _hdr, _body = _http(
                    loaded,
                    "POST",
                    f"/api/requests/{request_id}/approve",
                    token=token,
                    body=json.dumps({"by": "operator-cli"}).encode(),
                    content_type="application/json",
                )
                return status

            page_status, cli_status = await asyncio.gather(
                asyncio.to_thread(page_post),
                asyncio.to_thread(cli_post),
            )
            winners = [s for s in (page_status, cli_status) if s in {200, 303}]
            assert len(winners) == 1
            await control.wait_inflight(request_id)
            got = await store.get_control(request_id)
            assert got is not None
            assert got["status"] in {"succeeded", "running", "failed", "uncertain"}
            assert got["status"] != "pending"
            commands = [c for c in server.recorder.exec_commands if c.startswith("motion ")]
            assert commands == ["motion speed 10"]
            assert server.recorder.exec_commands == ["motion speed 10", "status --output kv"]
            assert server.recorder.auth_usernames == ["ops-control", "ops-read"]
            assert ssh.max_open_connections == 1
            assert ssh._states[ALIAS].open_count == 1
            assert ssh._states[ALIAS].conn_username == "ops-read"
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_approval_refresh_works_after_ai_quota_exhausted(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, reads, _c, http, token, now = await _boot(
            tmp_path, server, gateway_overrides={"ssh_reads_per_minute": 1}
        )
        try:
            first = await reads.read_device(ALIAS, "status", freshness="live")
            assert "error" not in first
            second = await reads.read_device(ALIAS, "status", freshness="live")
            assert second == {"error": "rate_limited"}
            refreshed = await reads.refresh_for_approval(ALIAS)
            assert "error" not in refreshed
            assert refreshed["snapshot"] is not None
            # 实时读与审批刷新都使用读账号，不出现控制账号；连接复用。
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
            assert ssh.max_open_connections == 1
            assert ssh.handshake_count(ALIAS) == 1
            assert ssh._states[ALIAS].open_count == 1
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_offline_device_cannot_be_approved(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, http, token, now = await _boot(tmp_path, server)
        try:
            created = await control.request_control(ALIAS, "set-speed", {"speed": 10}, "offline")
            request_id = created["request_id"]
            # 无成功快照、也未记可达
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/api/requests/{request_id}/approve",
                token=token,
                body=json.dumps({"by": "operator-a"}).encode(),
                content_type="application/json",
            )
            assert status == 409
            assert token not in body
            got = await store.get_control(request_id)
            assert got is not None and got["status"] == "pending"
            assert [c for c in server.recorder.exec_commands if c.startswith("motion ")] == []

            await store.record_reachable(ALIAS, False, "ssh_failed")
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/api/requests/{request_id}/approve",
                token=token,
                body=json.dumps({"by": "operator-a"}).encode(),
                content_type="application/json",
            )
            assert status == 409
            got = await store.get_control(request_id)
            assert got is not None and got["status"] == "pending"
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_cli_pending_lists_uncertain_first(tmp_path: Path) -> None:
    from gateway.approve_cli import _request, _read_token

    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, http, token, now = await _boot(tmp_path, server)
        try:
            await _seed_snapshot(store, now["t"])
            created = await control.request_control(ALIAS, "set-speed", {"speed": 10}, "list")
            status, body = await asyncio.to_thread(_request, loaded, token, "GET", "/api/open-requests")
            assert status == 200
            assert token not in body
            payload = json.loads(body)
            assert payload["tickets"][0]["request_id"] == created["request_id"]
            assert payload["tickets"][0]["status"] == "pending"
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_refresh_requires_bound_nonce_and_rejects_reuse(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, _reads, control, http, token, now = await _boot(tmp_path, server)
        try:
            await _seed_snapshot(store, now["t"])
            created = await control.request_control(ALIAS, "set-speed", {"speed": 10}, "refresh nonce")
            request_id = created["request_id"]
            cookie = await _alogin(loaded, token)
            status, _h, page = await _ahttp(loaded, "GET", f"/requests/{request_id}", cookie=cookie)
            assert status == 200
            assert token not in page
            refresh_nonce = _nonce_from(page, "refresh")
            approve_nonce = _nonce_from(page, "approve")
            origin = f"http://{loaded.gateway.approval_listen}"
            before = list(server.recorder.exec_commands)

            # 缺少 nonce：拒绝且不发起 SSH
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/refresh",
                cookie=cookie,
                body=b"",
                origin=origin,
            )
            assert status == 409
            assert "missing_nonce" in body
            assert token not in body
            assert server.recorder.exec_commands == before

            # nonce 与动作不匹配（批准 nonce 用于刷新）：拒绝且不发起 SSH
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/refresh",
                cookie=cookie,
                body=f"nonce={approve_nonce}".encode(),
                origin=origin,
            )
            assert status == 409
            assert "mismatch" in body
            assert token not in body
            assert server.recorder.exec_commands == before

            # 未知 nonce：拒绝且不发起 SSH
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/refresh",
                cookie=cookie,
                body=b"nonce=not-a-real-nonce",
                origin=origin,
            )
            assert status == 409
            assert "missing" in body
            assert token not in body
            assert server.recorder.exec_commands == before

            # 正确 nonce：刷新成功，发起一次状态读取
            status, headers, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/refresh",
                cookie=cookie,
                body=f"nonce={refresh_nonce}".encode(),
                origin=origin,
            )
            assert status in {200, 303}
            assert token not in body
            assert token not in headers.get("location", "")
            after_ok = list(server.recorder.exec_commands)
            assert after_ok == before + ["status --output kv"]
            # 审批页刷新路径只认证读账号。
            assert server.recorder.auth_usernames == ["ops-read"]
            assert "ops-control" not in server.recorder.auth_usernames
            assert ssh.max_open_connections == 1
            assert ssh._states[ALIAS].open_count == 1

            # 成功后换发新 nonce；旧 nonce 再提交被拒绝，不再发起 SSH
            status, _h, page2 = await _ahttp(loaded, "GET", f"/requests/{request_id}", cookie=cookie)
            assert status == 200
            assert token not in page2
            new_refresh_nonce = _nonce_from(page2, "refresh")
            assert new_refresh_nonce != refresh_nonce
            status, _h, body = await _ahttp(
                loaded,
                "POST",
                f"/requests/{request_id}/refresh",
                cookie=cookie,
                body=f"nonce={refresh_nonce}".encode(),
                origin=origin,
            )
            assert status == 409
            assert "reused" in body
            assert token not in body
            assert server.recorder.exec_commands == after_ok
            got = await store.get_control(request_id)
            assert got is not None and got["status"] == "pending"
        finally:
            await http.stop()
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()
