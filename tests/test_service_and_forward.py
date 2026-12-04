"""服务模式保活与 MCP 转接（规格 0.4.5）。"""

from __future__ import annotations

import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from tests.conftest import agent_workspace, write_config_tree, write_loopback_config
from tests.fake_ssh import start_fake_ssh


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_path(path: Path, timeout: float = 8.0, *, socket_ok: bool = False) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists() or (socket_ok and path.is_socket()):
            if socket_ok and path.is_socket():
                return
            if path.is_file() and path.stat().st_size > 0:
                return
        time.sleep(0.05)
    raise AssertionError(f"未出现 {path}")


def _wait_port(host: str, port: int, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"端口未监听 {host}:{port}")


def _disable_devices(config_dir: Path) -> None:
    devices_yaml = (config_dir / "devices.yaml").read_text(encoding="utf-8")
    (config_dir / "devices.yaml").write_text(
        devices_yaml.replace("enabled: true", "enabled: false"), encoding="utf-8"
    )


def _prepare_disabled_config(tmp_path: Path) -> tuple[Path, Path, Path, int]:
    tree = tmp_path / "tree"
    config_dir = write_config_tree(tree)
    _disable_devices(config_dir)
    data_dir = tree / "data"
    port = _free_port()
    gw_path = config_dir / "gateway.yaml"
    raw = yaml.safe_load(gw_path.read_text(encoding="utf-8"))
    raw["approval_listen"] = f"127.0.0.1:{port}"
    gw_path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    ws = agent_workspace(tmp_path)
    return config_dir, data_dir, ws, port


def _start_gateway(
    config_dir: Path,
    ws: Path,
    cwd: Path,
    *extra: str,
    stdin=subprocess.DEVNULL,
) -> subprocess.Popen:
    argv = [
        sys.executable,
        "-m",
        "gateway",
        "--config-dir",
        str(config_dir),
        "--workspace-root",
        str(ws),
        *extra,
    ]
    return subprocess.Popen(
        argv,
        stdin=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(cwd),
    )


def _tcp_listen_ports(pid: int) -> set[int]:
    inodes: set[str] = set()
    fd_dir = Path(f"/proc/{pid}/fd")
    if fd_dir.is_dir():
        for entry in fd_dir.iterdir():
            try:
                target = os.readlink(entry)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inodes.add(target[len("socket:[") : -1])
    ports: set[int] = set()
    for name in ("tcp", "tcp6"):
        path = Path(f"/proc/{pid}/net/{name}")
        if not path.is_file():
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            # st == 0A means LISTEN; inode is field 9
            if parts[3] != "0A" or parts[9] not in inodes:
                continue
            local = parts[1]
            if ":" not in local:
                continue
            port_hex = local.rsplit(":", 1)[1]
            ports.add(int(port_hex, 16))
    return ports


def _stop(proc: subprocess.Popen, *, sig: int = signal.SIGTERM, timeout: float = 8.0) -> int:
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            return int(proc.wait(timeout=timeout))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            raise AssertionError("进程在信号后未退出，已 SIGKILL")
    return int(proc.returncode)


def test_service_mode_keeps_running_on_devnull_until_sigterm(tmp_path: Path) -> None:
    config_dir, data_dir, ws, port = _prepare_disabled_config(tmp_path)
    proc = _start_gateway(config_dir, ws, tmp_path, "--service", stdin=subprocess.DEVNULL)
    try:
        _wait_path(data_dir / "gateway.lock")
        _wait_path(data_dir / "gateway.sock", socket_ok=True)
        _wait_path(data_dir / "approval_token")
        _wait_port("127.0.0.1", port)
        time.sleep(1.0)
        assert proc.poll() is None, "服务模式在空 stdin 下不应退出"
        sock = data_dir / "gateway.sock"
        mode = stat.S_IMODE(sock.stat().st_mode)
        assert mode == 0o600
        assert sock.is_socket()
        listen_ports = _tcp_listen_ports(proc.pid)
        assert port in listen_ports
        # 除审批页外，不应再为 MCP 监听其它 TCP 端口。
        assert listen_ports == {port}
        code = _stop(proc, sig=signal.SIGTERM, timeout=8)
        assert code == 0
        assert not sock.exists()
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


def test_service_mode_ignores_closed_stdin(tmp_path: Path) -> None:
    config_dir, data_dir, ws, port = _prepare_disabled_config(tmp_path)
    proc = _start_gateway(config_dir, ws, tmp_path, "--service", stdin=subprocess.PIPE)
    try:
        _wait_path(data_dir / "gateway.sock", socket_ok=True)
        _wait_port("127.0.0.1", port)
        assert proc.stdin is not None
        proc.stdin.close()
        time.sleep(1.0)
        assert proc.poll() is None, "服务模式关闭 stdin 后不应退出"
        code = _stop(proc, sig=signal.SIGTERM, timeout=8)
        assert code == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_forwarder_fails_without_resident_and_does_not_take_lock(tmp_path: Path) -> None:
    config_dir, data_dir, ws, _port = _prepare_disabled_config(tmp_path)
    lock = data_dir / "gateway.lock"
    sock = data_dir / "gateway.sock"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "gateway.mcp_forward",
            "--config-dir",
            str(config_dir),
            "--workspace-root",
            str(ws),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(tmp_path),
        timeout=8,
        check=False,
    )
    assert result.returncode != 0
    err = result.stderr.decode("utf-8", errors="replace")
    out = result.stdout.decode("utf-8", errors="replace")
    assert "常驻网关未运行" in err
    assert "-----begin" not in err.casefold()
    assert "token" not in err.casefold()
    assert "token" not in out.casefold()
    # 转接失败后，完整网关应仍能拿到锁。
    proc = _start_gateway(config_dir, ws, tmp_path, "--service", stdin=subprocess.DEVNULL)
    try:
        _wait_path(lock)
        _wait_path(sock, socket_ok=True)
        assert proc.poll() is None
    finally:
        _stop(proc, sig=signal.SIGTERM, timeout=8)


@pytest.mark.asyncio
async def test_forwarder_relays_tools_to_resident(tmp_path: Path) -> None:
    import asyncio
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    server = await start_fake_ssh(tmp_path)
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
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
        ws = agent_workspace(tmp_path)
        resident = _start_gateway(config_dir, ws, tmp_path, "--service", stdin=subprocess.DEVNULL)
        try:
            _wait_path(data_dir / "gateway.sock", socket_ok=True, timeout=12)
            _wait_port("127.0.0.1", port, 12)
            stderr_path = tmp_path / "forward-stderr.txt"
            errlog = stderr_path.open("w", encoding="utf-8")
            params = StdioServerParameters(
                command=sys.executable,
                args=[
                    "-m",
                    "gateway.mcp_forward",
                    "--config-dir",
                    str(config_dir),
                    "--workspace-root",
                    str(ws),
                ],
                cwd=str(tmp_path),
            )
            try:
                async with stdio_client(params, errlog=errlog) as (read, write):
                    async with ClientSession(read, write) as session:
                        await asyncio.wait_for(session.initialize(), timeout=15)
                        listed = await asyncio.wait_for(session.list_tools(), timeout=10)
                        names = sorted(tool.name for tool in listed.tools)
                        assert names == [
                            "get_control_request",
                            "list_devices",
                            "list_operations",
                            "read_device",
                            "request_control",
                        ]
                        result = await asyncio.wait_for(session.call_tool("list_devices", {}), timeout=10)
                        payload = _tool_payload(result)
                        dumped = json.dumps(payload)
                        assert "error" not in payload
                        assert "127.0.0.1" not in dumped
                        assert "identity_file" not in dumped
                        assert "ops-read" not in dumped
                        created = await asyncio.wait_for(
                            session.call_tool(
                                "request_control",
                                {
                                    "device": "line-a-controller",
                                    "operation_id": "set-speed",
                                    "params": {"speed": 10},
                                    "reason": "forward integration check",
                                },
                            ),
                            timeout=10,
                        )
                        created_payload = _tool_payload(created)
                        created_dump = json.dumps(created_payload)
                        assert "command_text" not in created_dump
                        assert "motion speed" not in created_dump
                        assert "error" not in created_payload
            finally:
                errlog.close()
            text = stderr_path.read_text(encoding="utf-8", errors="replace")
            lower = text.casefold()
            token = (data_dir / "approval_token").read_text(encoding="utf-8").strip()
            assert token not in text
            assert "token" not in lower
            assert "identity_file" not in lower
            assert "-----begin" not in lower
            assert "motion speed" not in text
        finally:
            _stop(resident, sig=signal.SIGTERM, timeout=8)
    finally:
        await server.close()


def _tool_payload(result) -> object:
    if getattr(result, "structuredContent", None):
        return result.structuredContent
    if getattr(result, "structured_content", None):
        return result.structured_content
    parts = []
    for item in getattr(result, "content", []) or []:
        text = getattr(item, "text", None)
        if text:
            parts.append(text)
    joined = "".join(parts)
    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        return joined
