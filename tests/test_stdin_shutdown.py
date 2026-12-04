"""stdin 为管道或空设备时进入服务循环；关闭时等待 running 控制。"""

from __future__ import annotations

import socket

import pytest
import subprocess
import sys
import time
from pathlib import Path

import yaml

from tests.conftest import agent_workspace, default_gateway_dict, default_profile_dict, write_loopback_config
from tests.fake_ssh import start_fake_ssh


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_file(path: Path, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.is_file() and path.stat().st_size > 0:
            return
        time.sleep(0.05)
    raise AssertionError(f"未出现文件 {path}")


def _wait_port(host: str, port: int, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"端口未监听 {host}:{port}")


def test_devnull_eof_enters_service_loop_then_exits(tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    from tests.conftest import write_config_tree

    config_dir = write_config_tree(tree)
    # 关闭设备，避免向示例地址发起 SSH。
    devices_yaml = (config_dir / "devices.yaml").read_text(encoding="utf-8")
    (config_dir / "devices.yaml").write_text(
        devices_yaml.replace("enabled: true", "enabled: false"), encoding="utf-8"
    )
    data_dir = tree / "data"
    gw_path = config_dir / "gateway.yaml"
    raw = yaml.safe_load(gw_path.read_text(encoding="utf-8"))
    raw["approval_listen"] = f"127.0.0.1:{_free_port()}"
    gw_path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    ws = agent_workspace(tmp_path)
    argv = [sys.executable, "-m", "gateway", "--config-dir", str(config_dir), "--workspace-root", str(ws)]
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(tmp_path),
    )
    try:
        # 必须先进入服务循环（写出库和令牌）再因 EOF 退出。
        _wait_file(data_dir / "gateway.db", 8)
        _wait_file(data_dir / "approval_token", 8)
        code = proc.wait(timeout=8)
        assert code == 0
        token = (data_dir / "approval_token").read_text(encoding="utf-8").strip()
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
        assert token not in err
        assert token not in out
        assert "-----begin" not in err.casefold()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


@pytest.mark.asyncio
async def test_stdin_close_waits_for_running_control(tmp_path: Path) -> None:
    import asyncio
    import http.client
    import json
    import sqlite3

    from tests.conftest import write_secret

    server = await start_fake_ssh(tmp_path)
    server.recorder.hang_commands.add("motion speed 10")
    try:
        root = tmp_path / "cfgroot"
        profile = default_profile_dict()
        for op in profile["operations"]:
            if op["id"] == "set-speed":
                op["timeout_seconds"] = 2
        config_dir = write_loopback_config(
            root,
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
            enabled=True,
        )
        gw_path = config_dir / "gateway.yaml"
        raw = yaml.safe_load(gw_path.read_text(encoding="utf-8"))
        port = _free_port()
        raw["approval_listen"] = f"127.0.0.1:{port}"
        gw_path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        data_dir = Path(raw["data_dir"])
        (config_dir / "profiles" / "controller-v1.yaml").write_text(
            yaml.safe_dump(profile, allow_unicode=True), encoding="utf-8"
        )
        ws = agent_workspace(tmp_path)
        argv = [sys.executable, "-m", "gateway", "--config-dir", str(config_dir), "--workspace-root", str(ws)]
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(tmp_path),
        )
        try:
            _wait_file(data_dir / "approval_token", 8)
            _wait_port("127.0.0.1", port, 8)
            token = (data_dir / "approval_token").read_text(encoding="utf-8").strip()
            # 插入一张待审单并写入新鲜快照，再经 CLI/HTTP 批准。
            now = int(time.time())
            db = sqlite3.connect(str(data_dir / "gateway.db"))
            db.execute(
                """
                INSERT INTO devices_runtime(alias, reachable, last_error, collected_at, snapshot_json, raw_excerpt)
                VALUES (?, 1, '', ?, ?, ?)
                ON CONFLICT(alias) DO UPDATE SET
                    reachable=1, last_error='', collected_at=excluded.collected_at,
                    snapshot_json=excluded.snapshot_json, raw_excerpt=excluded.raw_excerpt
                """,
                ("line-a-controller", now, '{"temp":25,"status":"ok"}', "temp=25\nstatus=ok\n"),
            )
            db.execute(
                """
                INSERT INTO control_requests(
                    request_id, alias, operation_id, params_json, reason, actor, status,
                    command_text, command_sent, error, result_excerpt, exit_code,
                    readback_json, readback_error, decided_by, acked_by, decision_note,
                    idempotency_key, requested_at, expires_at, decided_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "req-hang-1",
                    "line-a-controller",
                    "set-speed",
                    '{"speed":10}',
                    "stdin wait",
                    "local",
                    "pending",
                    "motion speed 10",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    "idem-hang-1",
                    str(now),
                    str(now + 600),
                    None,
                    None,
                ),
            )
            db.commit()
            db.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                body = json.dumps({"by": "operator-a"}).encode()
                conn.request(
                    "POST",
                    "/api/requests/req-hang-1/approve",
                    body=body,
                    headers={
                        "X-Approval-Token": token,
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                )
                resp = conn.getresponse()
                payload = resp.read().decode("utf-8", errors="replace")
                assert token not in payload
                assert resp.status == 200
            finally:
                conn.close()
            # 命令已发出并在等待时关闭 stdin。
            time.sleep(0.4)
            assert proc.poll() is None
            if proc.stdin:
                proc.stdin.close()
            time.sleep(0.3)
            assert proc.poll() is None, "关闭 stdin 后进程不应立刻消失"
            code = proc.wait(timeout=10)
            assert code == 0
            db = sqlite3.connect(str(data_dir / "gateway.db"))
            row = db.execute(
                "SELECT status, error, command_sent FROM control_requests WHERE request_id=?",
                ("req-hang-1",),
            ).fetchone()
            db.close()
            assert row is not None
            status, error, sent = row
            assert status in {"succeeded", "failed", "uncertain"}
            assert status != "running"
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
            assert token not in err
            assert token not in out
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        await server.close()
