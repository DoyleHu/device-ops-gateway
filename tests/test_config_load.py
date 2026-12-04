"""阶段 0 配置加载与启动失败条件（规格第 17、18 节）。"""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest
import yaml

from gateway.catalog import load_config
from gateway.config import GATEWAY_DEFAULTS, parse_gateway_yaml
from gateway.errors import ConfigError
from gateway.paths import repository_root
from gateway.server import main
from tests.conftest import agent_workspace, default_gateway_dict, write_config_tree, write_secret


def test_valid_config_dir_loads(valid_config_dir: Path) -> None:
    loaded = load_config(valid_config_dir)
    assert loaded.config_dir == valid_config_dir
    assert loaded.gateway.data_dir.endswith("/data") or loaded.gateway.data_dir.endswith("\\data")
    assert "line-a-controller" in {d.alias for d in loaded.devices}
    assert "controller-v1" in loaded.profiles
    profile = loaded.profiles["controller-v1"]
    ids = {op.id for op in profile.operations}
    assert "status" in ids
    assert "status-history" in ids
    history = profile.operation("status-history")
    assert history is not None
    assert history.source == "local"
    assert history.kind == "read"
    minutes = history.params[0]
    assert minutes.name == "minutes"
    assert minutes.max == loaded.gateway.status_history_hours * 60
    assert minutes.default == 60


def test_cli_valid_config_exits_zero(valid_config_dir: Path) -> None:
    assert main(["--config-dir", str(valid_config_dir), "--workspace-root", str(agent_workspace(valid_config_dir.parent)), "--validate-config"]) == 0


def test_cli_missing_config_dir_fails() -> None:
    assert main([]) != 0


def test_config_dir_relative_path_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "cfg").mkdir()
    (tmp_path / "ws").mkdir()
    with pytest.raises(ConfigError, match="绝对路径"):
        load_config("cfg")
    assert main(["--config-dir", "cfg", "--workspace-root", str(tmp_path / "ws")]) != 0


def test_data_dir_relative_path_rejected(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path, gateway=default_gateway_dict(tmp_path / "data"))
    raw = default_gateway_dict(tmp_path / "data")
    raw["data_dir"] = "relative-data"
    (config_dir / "gateway.yaml").write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ConfigError, match="绝对路径"):
        load_config(config_dir)


def test_identity_file_relative_path_rejected(tmp_path: Path) -> None:
    key = write_secret(tmp_path / "secrets" / "device.key")
    devices = [
        {
            "alias": "line-a-controller",
            "host": "192.0.2.10",
            "port": 22,
            "username": "ops-read",
            "identity_file": "secrets/device.key",
            "host_key_fingerprint": "SHA256:TESTFINGERPRINT",
            "profile": "controller-v1",
            "enabled": True,
        }
    ]
    config_dir = write_config_tree(tmp_path, devices=devices)
    with pytest.raises(ConfigError, match="绝对路径"):
        load_config(config_dir)
    _ = key


def test_config_dir_inside_repository_rejected() -> None:
    repo_cfg = repository_root() / "config"
    with pytest.raises(ConfigError, match="工作区"):
        load_config(repo_cfg)


def test_gateway_yaml_config_dir_key_rejected(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["config_dir"] = str(tmp_path / "cfg")
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="config_dir"):
        load_config(config_dir)
    assert main(["--config-dir", str(config_dir), "--workspace-root", str(agent_workspace(tmp_path))]) == 1


@pytest.mark.parametrize("key", ["max_inflight_per_device", "approval_token"])
def test_gateway_yaml_forbidden_keys_rejected(tmp_path: Path, key: str) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw[key] = 1 if key == "max_inflight_per_device" else "secret"
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match=key):
        load_config(config_dir)


def test_gateway_yaml_unknown_field_rejected(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["unexpected_field"] = 1
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="未知字段"):
        load_config(config_dir)


def test_stale_after_inequality_rejected(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["poll_interval_seconds"] = 30
    raw["stale_after_seconds"] = 89  # 小于 3 * 30
    raw["max_snapshot_age_seconds"] = 300
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="stale_after_seconds"):
        load_config(config_dir)


def test_max_snapshot_age_must_exceed_stale_after(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["poll_interval_seconds"] = 30
    raw["stale_after_seconds"] = 90
    raw["max_snapshot_age_seconds"] = 90
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="max_snapshot_age_seconds"):
        load_config(config_dir)


def test_lock_wait_shorter_than_connect_plus_max_read_timeout_rejected(tmp_path: Path) -> None:
    # 连接 10 秒 + 读操作最长 timeout 15 秒 = 25，lock_wait=24 应失败。
    raw = default_gateway_dict(tmp_path / "data")
    raw["ssh_connect_timeout_seconds"] = 10
    raw["lock_wait_seconds"] = 24
    raw["default_command_timeout_seconds"] = 15
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="lock_wait_seconds"):
        load_config(config_dir)


def test_lock_wait_equal_to_minimum_is_accepted(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["ssh_connect_timeout_seconds"] = 10
    raw["lock_wait_seconds"] = 25  # 10 + logs 的 15
    config_dir = write_config_tree(tmp_path, gateway=raw)
    loaded = load_config(config_dir)
    assert loaded.gateway.lock_wait_seconds == 25


def test_log_default_lines_exceeding_max_rejected(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["log_default_lines"] = 600
    raw["log_max_lines"] = 500
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="log_default_lines"):
        load_config(config_dir)


def test_approval_listen_non_loopback_rejected(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["approval_listen"] = "0.0.0.0:8765"
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="环回"):
        load_config(config_dir)


def test_missing_data_dir_rejected() -> None:
    raw = dict(GATEWAY_DEFAULTS)
    with pytest.raises(ConfigError, match="data_dir"):
        parse_gateway_yaml(raw)


def test_string_integer_not_coerced() -> None:
    raw = dict(GATEWAY_DEFAULTS)
    raw["data_dir"] = "/tmp/device-ops-data-test-not-used"
    raw["approval_ttl_seconds"] = "600"
    with pytest.raises(ConfigError, match="整数"):
        parse_gateway_yaml(raw)


def test_load_does_not_open_network_connections(valid_config_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*_args, **_kwargs):
        raise AssertionError("阶段 0 不得发起网络连接")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    load_config(valid_config_dir)
    assert main(["--config-dir", str(valid_config_dir), "--workspace-root", str(agent_workspace(valid_config_dir.parent)), "--validate-config"]) == 0


def test_identity_file_group_readable_rejected(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    # 找出刚写入的密钥并放宽权限
    key = next((tmp_path / "secrets").glob("*"))
    os.chmod(key, 0o640)
    with pytest.raises(ConfigError, match="0600"):
        load_config(config_dir)


def test_cli_missing_workspace_root_fails(valid_config_dir: Path) -> None:
    from gateway.paths import configure_workspace_root

    configure_workspace_root(None, use_env=False, required=False)
    assert main(["--config-dir", str(valid_config_dir), "--validate-config"]) == 1


def test_posix_rejects_windows_drive_data_dir_and_identity(tmp_path: Path) -> None:
    raw = default_gateway_dict(tmp_path / "data")
    raw["data_dir"] = "D:/gateway-data"
    config_dir = write_config_tree(tmp_path, gateway=raw)
    with pytest.raises(ConfigError, match="可打开的绝对路径"):
        load_config(config_dir)

    key_windows = "D:/keys/device.key"
    devices = [
        {
            "alias": "line-a-controller",
            "host": "192.0.2.10",
            "port": 22,
            "username": "ops-read",
            "identity_file": key_windows,
            "host_key_fingerprint": "SHA256:TESTFINGERPRINT",
            "profile": "controller-v1",
            "enabled": True,
        }
    ]
    config_dir2 = write_config_tree(tmp_path / "idtree", devices=devices)
    with pytest.raises(ConfigError, match="可打开的绝对路径"):
        load_config(config_dir2)


def test_missing_identity_file_is_unopenable(tmp_path: Path) -> None:
    missing = tmp_path / "secrets" / "missing.key"
    devices = [
        {
            "alias": "line-a-controller",
            "host": "192.0.2.10",
            "port": 22,
            "username": "ops-read",
            "identity_file": str(missing),
            "host_key_fingerprint": "SHA256:TESTFINGERPRINT",
            "profile": "controller-v1",
            "enabled": True,
        }
    ]
    config_dir = write_config_tree(tmp_path, devices=devices)
    with pytest.raises(ConfigError, match="identity_file"):
        load_config(config_dir)


def test_prepare_data_dir_failures_are_config_errors(tmp_path: Path) -> None:
    from gateway.runtime import _prepare_data_dir

    with pytest.raises(ConfigError, match="可打开的绝对路径"):
        _prepare_data_dir("D:/gateway-data")

    as_file = tmp_path / "blocked"
    as_file.write_text("not-a-dir", encoding="utf-8")
    with pytest.raises(ConfigError, match="data_dir|无法创建"):
        _prepare_data_dir(str(as_file))

    parent = tmp_path / "parent-is-file"
    parent.write_text("x", encoding="utf-8")
    with pytest.raises(ConfigError, match="无法创建或打开 data_dir"):
        _prepare_data_dir(str(parent / "data"))


@pytest.mark.asyncio
async def test_async_serve_prepare_data_dir_error_exits_cleanly(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from gateway.runtime import async_serve

    blocked = tmp_path / "blocked-data"
    blocked.write_text("not-a-directory", encoding="utf-8")
    raw = default_gateway_dict(blocked)
    config_dir = write_config_tree(tmp_path, gateway=raw)
    loaded = load_config(config_dir)
    code = await async_serve(loaded)
    assert code == 1
    captured = capsys.readouterr()
    err = captured.err
    assert "Traceback" not in err
    assert "无法创建或打开 data_dir" in err or "data_dir" in err
    assert captured.out == "" or "Traceback" not in captured.out


def test_control_fields_required_when_profile_has_control(tmp_path: Path) -> None:
    # 默认 profile 含 set-speed；不写控制字段应失败。
    key = write_secret(tmp_path / "secrets" / "device.key")
    devices = [
        {
            "alias": "line-a-controller",
            "host": "192.0.2.10",
            "port": 22,
            "username": "ops-read",
            "identity_file": str(key),
            "host_key_fingerprint": "SHA256:TESTFINGERPRINT",
            "profile": "controller-v1",
            "enabled": True,
        }
    ]
    config_dir = write_config_tree(tmp_path, devices=devices)
    with pytest.raises(ConfigError, match="control_username"):
        load_config(config_dir)


def test_control_fields_optional_for_read_only_profile(tmp_path: Path) -> None:
    from tests.conftest import default_profile_dict

    profile = default_profile_dict()
    profile["operations"] = [op for op in profile["operations"] if op["kind"] != "control"]
    key = write_secret(tmp_path / "secrets" / "device.key")
    devices = [
        {
            "alias": "line-a-controller",
            "host": "192.0.2.10",
            "port": 22,
            "username": "ops-read",
            "identity_file": str(key),
            "host_key_fingerprint": "SHA256:TESTFINGERPRINT",
            "profile": "controller-v1",
            "enabled": True,
        }
    ]
    config_dir = write_config_tree(tmp_path, devices=devices, profile=profile)
    loaded = load_config(config_dir)
    device = next(d for d in loaded.devices if d.alias == "line-a-controller")
    assert device.username == "ops-read"
    assert device.control_username is None
    assert device.control_identity_file is None


def test_control_username_without_key_rejected(tmp_path: Path) -> None:
    key = write_secret(tmp_path / "secrets" / "device.key")
    devices = [
        {
            "alias": "line-a-controller",
            "host": "192.0.2.10",
            "port": 22,
            "username": "ops-read",
            "identity_file": str(key),
            "control_username": "ops-control",
            "host_key_fingerprint": "SHA256:TESTFINGERPRINT",
            "profile": "controller-v1",
            "enabled": True,
        }
    ]
    config_dir = write_config_tree(tmp_path, devices=devices)
    with pytest.raises(ConfigError, match="必须同时配置"):
        load_config(config_dir)


def test_control_same_username_or_key_rejected(tmp_path: Path) -> None:
    from tests.conftest import device_dict

    key = write_secret(tmp_path / "secrets" / "device.key")
    control = write_secret(tmp_path / "secrets" / "device-control.key")
    same_user = device_dict(
        identity_file=key,
        control_identity_file=control,
        control_username="ops-read",
    )
    config_dir = write_config_tree(tmp_path / "same-user", devices=[same_user])
    with pytest.raises(ConfigError, match="控制账号必须与只读账号不同"):
        load_config(config_dir)

    same_key = device_dict(identity_file=key, control_identity_file=key)
    config_dir2 = write_config_tree(tmp_path / "same-key", devices=[same_key])
    with pytest.raises(ConfigError, match="控制密钥不得与只读密钥相同"):
        load_config(config_dir2)


def test_control_root_username_rejected(tmp_path: Path) -> None:
    from tests.conftest import device_dict

    key = write_secret(tmp_path / "secrets" / "device.key")
    control = write_secret(tmp_path / "secrets" / "other.key")
    devices = [device_dict(identity_file=key, control_identity_file=control, control_username="root")]
    config_dir = write_config_tree(tmp_path, devices=devices)
    with pytest.raises(ConfigError, match="root"):
        load_config(config_dir)


def test_unknown_device_field_still_rejected(tmp_path: Path) -> None:
    from tests.conftest import device_dict

    key = write_secret(tmp_path / "secrets" / "device.key")
    control = write_secret(tmp_path / "secrets" / "device-control.key")
    raw = device_dict(identity_file=key, control_identity_file=control)
    raw["unexpected_device_field"] = "nope"
    config_dir = write_config_tree(tmp_path, devices=[raw])
    with pytest.raises(ConfigError, match="未知字段"):
        load_config(config_dir)


def test_valid_config_loads_control_fields(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    device = next(iter(loaded.devices))
    assert device.username == "ops-read"
    assert device.control_username == "ops-control"
    assert device.control_identity_file is not None
    assert device.control_identity_file != device.identity_file
    assert device.control_identity_file.endswith("device-control.key")
