"""profile / 目录启动校验：保留名、参数类型、禁止命令、日志上限。"""

from __future__ import annotations

from pathlib import Path

import pytest

from gateway.catalog import load_config
from gateway.errors import ConfigError
from gateway.validate import is_json_int, validate_int_value
from tests.conftest import default_profile_dict, write_config_tree


def _write_profile(tmp_path: Path, mutate) -> Path:
    profile = default_profile_dict()
    mutate(profile)
    return write_config_tree(tmp_path, profile=profile)


def test_status_output_kv_profile_loads(tmp_path: Path) -> None:
    profile = default_profile_dict()
    status = next(op for op in profile["operations"] if op["id"] == "status")
    status["command"] = "status --output kv"
    config_dir = write_config_tree(tmp_path, profile=profile)
    loaded = load_config(config_dir)
    assert loaded.profiles["controller-v1"].operation("status").command == "status --output kv"


def test_status_format_kv_passes_forbidden_list_on_startup(tmp_path: Path) -> None:
    profile = default_profile_dict()
    status = next(op for op in profile["operations"] if op["id"] == "status")
    status["command"] = "status --format kv"
    config_dir = write_config_tree(tmp_path, profile=profile)
    loaded = load_config(config_dir)
    assert loaded.profiles["controller-v1"].operation("status").command == "status --format kv"


@pytest.mark.parametrize(
    "command",
    [
        "format disk",
        "hardreboot",
        "factoryreset",
        "warmreset",
        "stopwatchdog",
        "e-stop",
        "reset-counter",
        "motion home; rm",
    ],
)
def test_forbidden_or_semicolon_template_fails_startup(tmp_path: Path, command: str) -> None:
    def mutate(profile: dict) -> None:
        profile["operations"].append(
            {
                "id": "bad-op",
                "kind": "control",
                "source": "ssh",
                "summary": "非法示例",
                "mode": "cli",
                "command": command,
                "timeout_seconds": 5,
                "params": [],
            }
        )

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError):
        load_config(config_dir)


def test_control_string_param_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        profile["operations"].append(
            {
                "id": "set-label",
                "kind": "control",
                "source": "ssh",
                "summary": "非法字符串参数",
                "mode": "cli",
                "command": "label {text}",
                "timeout_seconds": 5,
                "params": [{"name": "text", "type": "string"}],
            }
        )

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="控制参数"):
        load_config(config_dir)


def test_int_param_without_max_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        speed = next(op for op in profile["operations"] if op["id"] == "set-speed")
        speed["params"] = [{"name": "speed", "type": "int", "min": 1}]

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="min 和 max"):
        load_config(config_dir)


def test_int_param_without_min_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        speed = next(op for op in profile["operations"] if op["id"] == "set-speed")
        speed["params"] = [{"name": "speed", "type": "int", "max": 100}]

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="min 和 max"):
        load_config(config_dir)


def test_true_cannot_be_used_as_int() -> None:
    """规格把「true 被送去当整数」与启动失败条件并列；该校验是请求参数级，不是 profile 启动项。"""

    assert is_json_int(True) is False
    ok, _reason = validate_int_value(True, min_value=1, max_value=100)
    assert ok is False


def test_int_default_true_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        speed = next(op for op in profile["operations"] if op["id"] == "set-speed")
        speed["params"] = [{"name": "speed", "type": "int", "min": 1, "max": 100, "default": True}]

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="整数"):
        load_config(config_dir)


def test_log_max_greater_than_log_max_lines_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        logs = next(op for op in profile["operations"] if op["id"] == "logs")
        for param in logs["params"]:
            if param["name"] == "lines":
                param["max"] = 1000
                param["default"] = 200

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="log_max_lines"):
        load_config(config_dir)


def test_status_history_local_source_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        # 去掉默认 SSH status-history，再声明非法 local。
        profile["operations"] = [op for op in profile["operations"] if op["id"] != "status-history"]
        profile["operations"].append(
            {
                "id": "status-history",
                "kind": "read",
                "source": "local",
                "summary": "非法声明",
                "mode": "cli",
                "command": "unused",
                "freshness": "live_only",
            }
        )

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="source 必须是 ssh"):
        load_config(config_dir)


def test_missing_status_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        profile["operations"] = [op for op in profile["operations"] if op["id"] != "status"]

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="status"):
        load_config(config_dir)


def test_placeholder_must_match_command_params(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        speed = next(op for op in profile["operations"] if op["id"] == "set-speed")
        speed["command"] = "motion speed"

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="占位符"):
        load_config(config_dir)


def test_gateway_filter_must_not_enter_command(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        logs = next(op for op in profile["operations"] if op["id"] == "logs")
        logs["command"] = "log show {log_id} --lines {lines} --contains {contains}"

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="占位符"):
        load_config(config_dir)


def test_root_username_rejected(tmp_path: Path) -> None:
    from tests.conftest import write_secret

    key = write_secret(tmp_path / "secrets" / "device.key")
    devices = [
        {
            "alias": "line-a-controller",
            "host": "192.0.2.10",
            "port": 22,
            "username": "root",
            "identity_file": str(key),
            "host_key_fingerprint": "SHA256:TESTFINGERPRINT",
            "profile": "controller-v1",
            "enabled": True,
        }
    ]
    config_dir = write_config_tree(tmp_path, devices=devices)
    with pytest.raises(ConfigError, match="root"):
        load_config(config_dir)

def test_non_status_read_keeps_freshness(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    profile = loaded.profiles["controller-v1"]
    assert profile.operation("status").freshness == "cache_or_live"
    assert profile.operation("logs").freshness == "live_only"
    assert profile.operation("status-history").freshness == "live_only"
    assert profile.operation("set-speed").freshness is None


def test_exec_multitoken_forbidden_command_fails_startup(tmp_path: Path) -> None:
    def mutate(profile: dict) -> None:
        profile["operations"].append(
            {
                "id": "add-addr",
                "kind": "read",
                "source": "ssh",
                "summary": "示例跨元素命令",
                "mode": "exec",
                "command": ["ip", "addr", "add"],
                "freshness": "live_only",
                "timeout_seconds": 10,
            }
        )

    config_dir = _write_profile(tmp_path, mutate)
    with pytest.raises(ConfigError, match="禁止"):
        load_config(config_dir)
