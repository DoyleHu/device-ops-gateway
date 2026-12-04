"""工作区根必须强制传入：--workspace-root 与 GATEWAY_WORKSPACE_ROOT（启动参数优先）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from gateway.catalog import load_config
from gateway.errors import ConfigError
from gateway.paths import (
    WORKSPACE_ROOT_ENV,
    configure_workspace_root,
    extra_workspace_root,
    repository_root,
    workspace_roots,
)
from gateway.server import main
from tests.conftest import write_config_tree


def test_missing_workspace_root_rejects_startup(tmp_path: Path) -> None:
    configure_workspace_root(None, use_env=False, required=False)
    assert extra_workspace_root() is None
    config_dir = write_config_tree(tmp_path)
    with pytest.raises(ConfigError, match="GATEWAY_WORKSPACE_ROOT|工作区根"):
        load_config(config_dir)
    assert main(["--config-dir", str(config_dir), "--validate-config"]) == 1


def test_workspace_root_via_argument_rejects_paths_under_it(tmp_path: Path) -> None:
    ws = tmp_path / "agent-workspace"
    outside = tmp_path / "outside"
    ws.mkdir()
    config_inside = write_config_tree(ws / "tree")
    config_outside = write_config_tree(outside / "tree")
    configure_workspace_root(str(ws), use_env=False)
    with pytest.raises(ConfigError, match="工作区"):
        load_config(config_inside)
    loaded = load_config(config_outside)
    assert loaded.config_dir == config_outside


def test_workspace_root_rejects_data_dir_and_identity_under_it(tmp_path: Path) -> None:
    ws = tmp_path / "agent-workspace"
    ws.mkdir()
    outside = tmp_path / "outside"
    # 配置目录在工作区外，但 data_dir 在工作区内
    from tests.conftest import default_gateway_dict, write_secret
    import yaml

    config_dir = outside / "cfg"
    data_dir = ws / "data"
    config_dir.mkdir(parents=True)
    data_dir.mkdir(parents=True)
    key = write_secret(outside / "secrets" / "device.key")
    raw = default_gateway_dict(data_dir)
    (config_dir / "gateway.yaml").write_text(yaml.safe_dump(raw), encoding="utf-8")
    (config_dir / "devices.yaml").write_text(
        yaml.safe_dump(
            {
                "devices": [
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
            }
        ),
        encoding="utf-8",
    )
    from tests.conftest import default_profile_dict

    profiles = config_dir / "profiles"
    profiles.mkdir()
    (profiles / "controller-v1.yaml").write_text(
        yaml.safe_dump(default_profile_dict()), encoding="utf-8"
    )

    configure_workspace_root(str(ws), use_env=False)
    with pytest.raises(ConfigError, match="工作区"):
        load_config(config_dir)


def test_workspace_root_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "agent-workspace"
    ws.mkdir()
    config_dir = write_config_tree(ws / "tree")
    monkeypatch.setenv(WORKSPACE_ROOT_ENV, str(ws))
    configure_workspace_root(None, use_env=True)
    with pytest.raises(ConfigError, match="工作区"):
        load_config(config_dir)


def test_cli_overrides_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    via_env = tmp_path / "env-ws"
    via_cli = tmp_path / "cli-ws"
    via_env.mkdir()
    via_cli.mkdir()
    # 配置落在 env 根下、CLI 根之外：若启动参数优先，应当通过。
    config_dir = write_config_tree(via_env / "tree")
    monkeypatch.setenv(WORKSPACE_ROOT_ENV, str(via_env))
    assert main(["--config-dir", str(config_dir), "--workspace-root", str(via_cli), "--validate-config"]) == 0
    # 配置落在 CLI 根下：即使 env 指向别处，也应当拒绝。
    config_in_cli = write_config_tree((tmp_path / "cli-tree"))
    # put tree under via_cli
    config_in_cli = write_config_tree(via_cli / "tree")
    assert main(["--config-dir", str(config_in_cli), "--workspace-root", str(via_cli), "--validate-config"]) == 1


def test_relative_workspace_root_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ws").mkdir()
    config_dir = write_config_tree(tmp_path / "tree")
    assert main(["--config-dir", str(config_dir), "--workspace-root", "ws", "--validate-config"]) == 1


def test_cli_validate_config_with_workspace_root_outside(tmp_path: Path) -> None:
    ws = tmp_path / "agent-workspace"
    ws.mkdir()
    config_dir = write_config_tree(tmp_path / "outside")
    assert main(["--config-dir", str(config_dir), "--workspace-root", str(ws), "--validate-config"]) == 0


def test_empty_workspace_root_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_dir = write_config_tree(tmp_path / "tree")
    assert main(["--config-dir", str(config_dir), "--workspace-root", "", "--validate-config"]) == 1
    assert main(["--config-dir", str(config_dir), "--workspace-root", "   ", "--validate-config"]) == 1
    monkeypatch.setenv(WORKSPACE_ROOT_ENV, "")
    assert main(["--config-dir", str(config_dir), "--validate-config"]) == 1
    monkeypatch.setenv(WORKSPACE_ROOT_ENV, "   ")
    assert main(["--config-dir", str(config_dir), "--validate-config"]) == 1


def test_posix_rejects_windows_drive_workspace_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_dir = write_config_tree(tmp_path / "tree")
    assert main(["--config-dir", str(config_dir), "--workspace-root", "D:/agent-ws", "--validate-config"]) == 1
    with pytest.raises(ConfigError, match="可打开的绝对路径"):
        configure_workspace_root("D:/agent-ws", use_env=False)
    monkeypatch.setenv(WORKSPACE_ROOT_ENV, "D:/agent-ws")
    with pytest.raises(ConfigError, match="可打开的绝对路径"):
        configure_workspace_root(None, use_env=True)
