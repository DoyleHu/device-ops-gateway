"""测试夹具。配置与密钥都放在临时目录（工作区外），不使用真实设备地址或密钥内容。"""

from __future__ import annotations

import os
from pathlib import Path
import pytest
import yaml

from gateway.config import GATEWAY_DEFAULTS
from gateway.paths import configure_workspace_root


def write_secret(path: Path) -> Path:
    """写入占位密钥文件并设为 0600。测试不读取其内容，网关也不得读取内容。"""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"placeholder-not-a-real-key\n")
    os.chmod(path, 0o600)
    return path


def device_dict(
    *,
    alias: str = "line-a-controller",
    host: str = "192.0.2.10",
    port: int = 22,
    username: str = "ops-read",
    identity_file: str | Path,
    host_key_fingerprint: str = "SHA256:TESTFINGERPRINT",
    profile: str = "controller-v1",
    enabled: bool = True,
    control_username: str = "ops-control",
    control_identity_file: str | Path,
    aliases: list[str] | None = None,
    expected_timezone: str | None = None,
) -> dict:
    """构造一条符合第 8.2 节字段的设备记录。"""

    item = {
        "alias": alias,
        "host": host,
        "port": port,
        "username": username,
        "identity_file": str(identity_file),
        "control_username": control_username,
        "control_identity_file": str(control_identity_file),
        "host_key_fingerprint": host_key_fingerprint,
        "profile": profile,
        "enabled": enabled,
    }
    if aliases is not None:
        item["aliases"] = aliases
    if expected_timezone is not None:
        item["expected_timezone"] = expected_timezone
    return item


def default_gateway_dict(data_dir: Path, **overrides) -> dict:
    raw = dict(GATEWAY_DEFAULTS)
    raw["data_dir"] = str(data_dir)
    raw.update(overrides)
    return raw


def default_profile_dict() -> dict:
    return {
        "name": "controller-v1",
        "operations": [
            {
                "id": "status",
                "kind": "read",
                "source": "ssh",
                "summary": "当前状态",
                "mode": "cli",
                "command": "status --output kv",
                "format": "kv",
                "freshness": "cache_or_live",
                "timeout_seconds": 10,
            },
            {
                "id": "logs",
                "kind": "read",
                "source": "ssh",
                "summary": "读取指定日志的末尾",
                "mode": "cli",
                "command": "log show {log_id} --lines {lines}",
                "freshness": "live_only",
                "timeout_seconds": 15,
                "params": [
                    {"name": "log_id", "type": "enum", "values": ["app", "kernel"]},
                    {"name": "lines", "type": "int", "min": 1, "max": 500, "default": 200},
                    {"name": "contains", "type": "gateway_filter", "max_length": 64},
                ],
            },
            {
                "id": "logs-history",
                "kind": "read",
                "source": "ssh",
                "summary": "按时间查询指定日志（测试示例，不是生产命令）",
                "mode": "cli",
                "command": "log show {log_id} --since {since_utc} --until {until_utc} --lines {lines}",
                "freshness": "live_only",
                "timeout_seconds": 15,
                "params": [
                    {"name": "log_id", "type": "enum", "values": ["app", "kernel"]},
                    {"name": "minutes", "type": "int", "min": 1, "max": 43200},
                    {"name": "since_utc", "type": "int", "min": 0, "max": 4102444800000},
                    {"name": "until_utc", "type": "int", "min": 0, "max": 4102444800000},
                    {"name": "lines", "type": "int", "min": 1, "max": 500, "default": 200},
                    {"name": "contains", "type": "gateway_filter", "max_length": 64},
                    {"name": "return_logs_after_timezone_error", "type": "bool", "default": False},
                ],
            },
            {
                "id": "status-history",
                "kind": "read",
                "source": "ssh",
                "summary": "按时间或单点查询设备已落库状态（测试示例，不是生产命令）",
                "mode": "cli",
                "command": [
                    "m8cli status-history --since {since_utc} --until {until_utc} --lines {lines}",
                    "m8cli status-history --at {at_ms}",
                ],
                "freshness": "live_only",
                "timeout_seconds": 15,
                "params": [
                    {"name": "minutes", "type": "int", "min": 1, "max": 43200},
                    {"name": "since_utc", "type": "int", "min": 0, "max": 4102444800000},
                    {"name": "until_utc", "type": "int", "min": 0, "max": 4102444800000},
                    {"name": "lines", "type": "int", "min": 1, "max": 500, "default": 200},
                    {"name": "at_ms", "type": "int", "min": 0, "max": 4102444800000},
                ],
            },
            {
                "id": "set-speed",
                "kind": "control",
                "source": "ssh",
                "summary": "设置进给速度",
                "mode": "cli",
                "command": "motion speed {speed}",
                "timeout_seconds": 10,
                "params": [{"name": "speed", "type": "int", "min": 1, "max": 100}],
            },
        ],
    }


def write_config_tree(
    root: Path,
    *,
    gateway: dict | None = None,
    devices: list[dict] | None = None,
    profile: dict | None = None,
    profile_name: str = "controller-v1.yaml",
    key_name: str = "device.key",
) -> Path:
    """在临时根目录写出一份可加载的配置树，返回 config_dir。"""

    config_dir = root / "cfg"
    data_dir = root / "data"
    secrets = root / "secrets"
    config_dir.mkdir(parents=True)
    data_dir.mkdir(parents=True)
    key_path = write_secret(secrets / key_name)
    control_key_path = write_secret(secrets / "device-control.key")

    gw = default_gateway_dict(data_dir) if gateway is None else gateway
    (config_dir / "gateway.yaml").write_text(
        yaml.safe_dump(gw, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )

    if devices is None:
        devices = [
            device_dict(identity_file=key_path, control_identity_file=control_key_path)
        ]
    (config_dir / "devices.yaml").write_text(
        yaml.safe_dump({"devices": devices}, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )

    profiles_dir = config_dir / "profiles"
    profiles_dir.mkdir()
    body = default_profile_dict() if profile is None else profile
    (profiles_dir / profile_name).write_text(
        yaml.safe_dump(body, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return config_dir


@pytest.fixture
def config_root(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture
def valid_config_dir(tmp_path: Path) -> Path:
    return write_config_tree(tmp_path)


@pytest.fixture(autouse=True)
def reset_workspace_root(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """每个用例设置独立的强制工作区根，并清除外部环境变量。"""

    monkeypatch.delenv("GATEWAY_WORKSPACE_ROOT", raising=False)
    root = tmp_path_factory.mktemp("agent-ws")
    configure_workspace_root(str(root), use_env=False)
    yield root
    configure_workspace_root(None, use_env=False, required=False)


def agent_workspace(tmp_path: Path) -> Path:
    """与测试配置树分开的工作区根，供 CLI / 子进程启动使用。"""

    root = tmp_path / "agent-workspace"
    root.mkdir(exist_ok=True)
    return root


def write_loopback_config(
    root: Path,
    host: str,
    port: int,
    identity_file: Path,
    fingerprint: str,
    *,
    enabled: bool = True,
    control_identity_file: Path | None = None,
) -> Path:
    """写出指向环回假 SSH 的配置树。"""

    if control_identity_file is None:
        import asyncssh

        control_identity_file = identity_file.parent / "client_control_key"
        if not control_identity_file.is_file():
            key = asyncssh.generate_private_key("ssh-ed25519")
            key.write_private_key(str(control_identity_file))
            os.chmod(control_identity_file, 0o600)
    devices = [
        device_dict(
            host=host,
            port=port,
            identity_file=identity_file,
            control_identity_file=control_identity_file,
            host_key_fingerprint=fingerprint,
            enabled=enabled,
        )
    ]
    return write_config_tree(root, devices=devices)
