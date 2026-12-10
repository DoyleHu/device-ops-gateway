"""0.4.10：expected_timezone、读 bool、logs-history 时区核对与内存命中。

不对真机发令；假 SSH 在 127.0.0.1。不读取密钥内容。
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from gateway.catalog import RETURN_LOGS_AFTER_TIMEZONE_ERROR, load_config
from gateway.errors import ConfigError
from gateway.iana_tz import (
    evaluate_timezone_check,
    extract_board_timezone,
    is_valid_iana_timezone,
)
from gateway.ssh_exec import SshManager
from gateway.store import Store
from gateway.tools import ReadService
from tests.conftest import (
    default_gateway_dict,
    default_profile_dict,
    device_dict,
    write_config_tree,
    write_loopback_config,
    write_secret,
)
from tests.fake_ssh import start_fake_ssh


def iso(ms: int) -> str:
    seconds, milli = divmod(ms, 1000)
    stamp = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{milli:03d}Z"


def hist_line(ms: int, body: str = "event") -> str:
    return f"{iso(ms)} {body}\n"


async def _boot_with_device(
    tmp_path: Path,
    server,
    *,
    expected_timezone: str | None = None,
    profile: dict | None = None,
    gateway_overrides: dict | None = None,
):
    root = tmp_path / "cfgroot"
    data_dir = root / "data"
    data_dir.mkdir(parents=True)
    raw = default_gateway_dict(data_dir)
    if gateway_overrides:
        raw.update(gateway_overrides)
    device = device_dict(
        host=server.host,
        port=server.port,
        identity_file=server.client_key_path,
        control_identity_file=server.client_control_key_path,
        host_key_fingerprint=server.fingerprint,
    )
    if expected_timezone is not None:
        device["expected_timezone"] = expected_timezone
    config_dir = root / "cfg"
    config_dir.mkdir(parents=True)
    (config_dir / "gateway.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    (config_dir / "devices.yaml").write_text(
        yaml.safe_dump({"devices": [device]}, allow_unicode=True), encoding="utf-8"
    )
    profiles = config_dir / "profiles"
    profiles.mkdir()
    body = default_profile_dict() if profile is None else profile
    (profiles / "controller-v1.yaml").write_text(
        yaml.safe_dump(body, allow_unicode=True), encoding="utf-8"
    )
    loaded = load_config(config_dir)
    store = await Store.open(Path(loaded.gateway.data_dir))
    ssh = SshManager(loaded.devices, loaded.gateway)
    now = {"t": 1_700_000_000}

    def now_fn() -> int:
        return now["t"]

    service = ReadService(loaded, store, ssh, now_fn=now_fn)
    return loaded, store, ssh, service, now


def test_is_valid_iana_timezone_accepts_and_rejects() -> None:
    assert is_valid_iana_timezone("Asia/Shanghai")
    assert is_valid_iana_timezone("UTC")
    assert not is_valid_iana_timezone(":Asia/Shanghai")
    assert not is_valid_iana_timezone("CST-8")
    assert not is_valid_iana_timezone("UTC+8")
    assert not is_valid_iana_timezone("CST")
    assert not is_valid_iana_timezone("")
    assert not is_valid_iana_timezone(None)


def test_extract_board_timezone_rules() -> None:
    assert extract_board_timezone("board_timezone=Asia/Shanghai\n") == "Asia/Shanghai"
    assert extract_board_timezone("noise\nboard_timezone=UTC\n") == "UTC"
    assert extract_board_timezone("board_timezone=CST-8\n") is None
    assert extract_board_timezone("") is None
    assert (
        extract_board_timezone("board_timezone=Asia/Shanghai\nboard_timezone=Asia/Shanghai\n")
        == "Asia/Shanghai"
    )
    assert (
        extract_board_timezone("board_timezone=Asia/Shanghai\nboard_timezone=UTC\n") is None
    )


def test_evaluate_timezone_check() -> None:
    assert evaluate_timezone_check("Asia/Shanghai", "Asia/Shanghai") == "matched"
    assert evaluate_timezone_check("Asia/Shanghai", "America/Los_Angeles") == "mismatched"
    assert evaluate_timezone_check("Asia/Shanghai", "Asia/Chongqing") == "mismatched"
    assert evaluate_timezone_check(None, "Asia/Shanghai") == "unverifiable"
    assert evaluate_timezone_check("Asia/Shanghai", None) == "unverifiable"
    assert evaluate_timezone_check(None, None) == "unverifiable"


def test_expected_timezone_omitted_loads(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    assert loaded.devices[0].expected_timezone is None


def test_expected_timezone_invalid_rejects_startup(tmp_path: Path) -> None:
    secrets = tmp_path / "secrets"
    key = write_secret(secrets / "device.key")
    control = write_secret(secrets / "device-control.key")
    devices = [device_dict(identity_file=key, control_identity_file=control)]
    devices[0]["expected_timezone"] = "CST-8"
    config_dir = write_config_tree(tmp_path, devices=devices)
    with pytest.raises(ConfigError, match="expected_timezone"):
        load_config(config_dir)


def test_read_bool_param_loads(tmp_path: Path) -> None:
    profile = default_profile_dict()
    logs = next(op for op in profile["operations"] if op["id"] == "logs")
    logs["params"].append({"name": "verbose", "type": "bool", "default": False})
    # 未写占位符：启动成功，该 bool 不进入命令（已接受残差）。
    config_dir = write_config_tree(tmp_path, profile=profile)
    loaded = load_config(config_dir)
    op = loaded.profiles["controller-v1"].operation("logs")
    assert op is not None
    spec = next(p for p in op.params if p.name == "verbose")
    assert spec.type == "bool"
    assert spec.enters_command() is False


def test_return_logs_param_does_not_enter_command(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    op = loaded.profiles["controller-v1"].operation("logs-history")
    assert op is not None
    spec = next(p for p in op.params if p.name == RETURN_LOGS_AFTER_TIMEZONE_ERROR)
    assert spec.type == "bool"
    assert spec.enters_command() is False
    assert spec.has_default and spec.default is False


def test_return_logs_in_template_rejects(tmp_path: Path) -> None:
    profile = default_profile_dict()
    hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
    hist["command"] = (
        "log show {log_id} --since {since_utc} --until {until_utc} "
        "--lines {lines} --confirm {return_logs_after_timezone_error}"
    )
    config_dir = write_config_tree(tmp_path, profile=profile)
    with pytest.raises(ConfigError, match="return_logs_after_timezone_error"):
        load_config(config_dir)


@pytest.mark.asyncio
async def test_list_devices_includes_expected_timezone(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path, server, expected_timezone="America/Los_Angeles"
        )
        try:
            body = await service.list_devices()
            item = body["devices"][0]
            assert item["expected_timezone"] == "America/Los_Angeles"
            assert ssh.exec_attempts("line-a-controller") == 0
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_list_devices_omits_expected_timezone_when_unset(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(tmp_path, server)
        try:
            body = await service.list_devices()
            assert "expected_timezone" not in body["devices"][0]
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_unregistered_no_ssh_without_confirm(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "minutes": 5},
                freshness="live",
            )
            assert body == {
                "error": "timezone_check_failed",
                "timezone_check": "unverifiable",
            }
            assert "text" not in body
            assert server.recorder.exec_commands == []
            assert ssh.exec_attempts("line-a-controller") == 0
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_mismatched_without_confirm(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1_700_000_000_000, 1_700_000_000_500
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = hist_line(since, "ok").encode("utf-8")
    server.recorder.stderr_responses[cmd] = b"board_timezone=Asia/Shanghai\n"
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path, server, expected_timezone="America/Los_Angeles"
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until},
                freshness="live",
            )
            assert body["error"] == "timezone_check_failed"
            assert body["timezone_check"] == "mismatched"
            assert "text" not in body
            assert len(server.recorder.exec_commands) == 1
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_unverifiable_no_board_line(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1_700_000_000_000, 1_700_000_000_500
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = hist_line(since, "ok").encode("utf-8")
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path, server, expected_timezone="Asia/Shanghai"
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until},
                freshness="live",
            )
            assert body["error"] == "timezone_check_failed"
            assert body["timezone_check"] == "unverifiable"
            assert "text" not in body
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_conflicting_board_lines_unverifiable(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1_700_000_000_000, 1_700_000_000_500
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = hist_line(since, "ok").encode("utf-8")
    server.recorder.stderr_responses[cmd] = (
        b"board_timezone=Asia/Shanghai\nboard_timezone=UTC\n"
    )
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path, server, expected_timezone="Asia/Shanghai"
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until},
                freshness="live",
            )
            assert body["error"] == "timezone_check_failed"
            assert body["timezone_check"] == "unverifiable"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_matched_success(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1_700_000_000_000, 1_700_000_000_500
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = hist_line(since, "ok").encode("utf-8")
    server.recorder.stderr_responses[cmd] = b"board_timezone=America/Los_Angeles\n"
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path, server, expected_timezone="America/Los_Angeles"
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until},
                freshness="live",
            )
            assert "error" not in body
            assert body["timezone_check"] == "matched"
            assert "ok" in body["text"]
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_confirm_returns_success_without_error(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1_700_000_000_000, 1_700_000_000_500
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = hist_line(since, "kept").encode("utf-8")
    server.recorder.stderr_responses[cmd] = b"board_timezone=Asia/Shanghai\n"
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path, server, expected_timezone="America/Los_Angeles"
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {
                    "log_id": "app",
                    "since_utc": since,
                    "until_utc": until,
                    "return_logs_after_timezone_error": True,
                },
                freshness="live",
            )
            assert "error" not in body
            assert body["timezone_check"] == "mismatched"
            assert "kept" in body["text"]
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_memory_hit_same_minutes_no_second_ssh(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    # now_fn 秒 → 毫秒窗口由 minutes 换算
    try:
        _loaded, store, ssh, service, now = await _boot_with_device(
            tmp_path, server, expected_timezone="America/Los_Angeles"
        )
        until = now["t"] * 1000
        since = until - 5 * 60 * 1000
        cmd = f"log show app --since {since} --until {until} --lines 200"
        server.recorder.responses[cmd] = hist_line(since, "batch-one").encode("utf-8")
        server.recorder.stderr_responses[cmd] = b"board_timezone=Asia/Shanghai\n"
        try:
            first = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "minutes": 5},
                freshness="live",
            )
            assert first["error"] == "timezone_check_failed"
            assert first["timezone_check"] == "mismatched"
            assert len(server.recorder.exec_commands) == 1
            attempts = ssh.exec_attempts("line-a-controller")

            # 推进时钟；若按确认时刻重算 minutes，窗口会变，不应命中。
            now["t"] = now["t"] + 120
            second = await service.read_device(
                "line-a-controller",
                "logs-history",
                {
                    "log_id": "app",
                    "minutes": 5,
                    "return_logs_after_timezone_error": True,
                },
                freshness="live",
            )
            assert "error" not in second
            assert second["timezone_check"] == "mismatched"
            assert second["since_utc"] == since
            assert second["until_utc"] == until
            assert "batch-one" in second["text"]
            assert len(server.recorder.exec_commands) == 1
            assert ssh.exec_attempts("line-a-controller") == attempts
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_confirm_minutes_after_absolute_withheld_misses(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1_700_000_000_000, 1_700_000_000_500
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = hist_line(since, "abs").encode("utf-8")
    server.recorder.stderr_responses[cmd] = b"board_timezone=Asia/Shanghai\n"
    try:
        _loaded, store, ssh, service, now = await _boot_with_device(
            tmp_path, server, expected_timezone="America/Los_Angeles"
        )
        try:
            first = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until},
                freshness="live",
            )
            assert first["error"] == "timezone_check_failed"
            # 确认用 minutes，扣下用绝对时间：不命中，会再 SSH。
            until2 = now["t"] * 1000
            since2 = until2 - 5 * 60 * 1000
            cmd2 = f"log show app --since {since2} --until {until2} --lines 200"
            server.recorder.responses[cmd2] = hist_line(since2, "mins").encode("utf-8")
            server.recorder.stderr_responses[cmd2] = b"board_timezone=Asia/Shanghai\n"
            second = await service.read_device(
                "line-a-controller",
                "logs-history",
                {
                    "log_id": "app",
                    "minutes": 5,
                    "return_logs_after_timezone_error": True,
                },
                freshness="live",
            )
            assert "error" not in second
            assert "mins" in second["text"]
            assert len(server.recorder.exec_commands) == 2
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_history_exec_failed_not_timezone_error(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1_700_000_000_000, 1_700_000_000_500
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = b""
    server.recorder.exit_codes[cmd] = 1
    server.recorder.stderr_responses[cmd] = b"board_timezone=Asia/Shanghai\n"
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path, server, expected_timezone="Asia/Shanghai"
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until},
                freshness="live",
            )
            assert body["error"] == "exec_failed"
            assert "timezone_check" not in body
            # 失败输出不得扣内存供确认后当成功返回
            confirm = await service.read_device(
                "line-a-controller",
                "logs-history",
                {
                    "log_id": "app",
                    "since_utc": since,
                    "until_utc": until,
                    "return_logs_after_timezone_error": True,
                },
                freshness="live",
            )
            assert confirm["error"] == "exec_failed"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_stdout_truncated_still_reads_board_timezone(tmp_path: Path) -> None:
    """stdout 达到 max_output_bytes 时，stderr 时区行仍用于核对。"""

    server = await start_fake_ssh(tmp_path)
    start = 1_700_000_000_000
    until = start + 2000
    # 构造略大于 4096 的 stdout，配合缩小的 max_output_bytes。
    lines = []
    ms = start
    while True:
        lines.append(hist_line(ms, "x" * 80))
        ms += 1
        if sum(len(x.encode()) for x in lines) > 5000:
            break
    text = "".join(lines)
    cmd = f"log show app --since {start} --until {until} --lines 500"
    server.recorder.responses[cmd] = text.encode("utf-8")
    server.recorder.stderr_responses[cmd] = b"board_timezone=Asia/Shanghai\n"
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path,
            server,
            expected_timezone="Asia/Shanghai",
            gateway_overrides={"max_output_bytes": 4096},
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": start, "until_utc": until, "lines": 500},
                freshness="live",
            )
            # 截断后仍应能核对 matched，而不是因丢 stderr 变成 unverifiable。
            assert "error" not in body, body
            assert body["timezone_check"] == "matched"
            assert body["truncated"] is True
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_bool_json_true_not_accepted_as_int(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    from gateway.tools import _bind_params

    op = loaded.profiles["controller-v1"].operation("logs-history")
    assert op is not None
    _bound, err = _bind_params(
        op, {"log_id": "app", "minutes": True}, loaded, now_ms=1_700_000_000_000
    )
    assert err is not None
    assert err["error"] == "invalid_params"


@pytest.mark.asyncio
async def test_stderr_prefix_over_max_output_still_keeps_board_timezone(tmp_path: Path) -> None:
    """stderr 开头的其他内容超过 max_output_bytes 时，后面的时区行仍用于核对。"""

    server = await start_fake_ssh(tmp_path)
    start = 1_700_000_000_000
    until = start + 1000
    cmd = f"log show app --since {start} --until {until} --lines 200"
    server.recorder.responses[cmd] = hist_line(start, "ok").encode("utf-8")
    junk = b"diagnostic-noise\n" * 400
    assert len(junk) > 4096
    server.recorder.stderr_responses[cmd] = junk + b"board_timezone=Asia/Shanghai\n"
    try:
        _loaded, store, ssh, service, _now = await _boot_with_device(
            tmp_path,
            server,
            expected_timezone="Asia/Shanghai",
            gateway_overrides={"max_output_bytes": 4096},
        )
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": start, "until_utc": until, "lines": 200},
                freshness="live",
            )
            assert "error" not in body, body
            assert body["timezone_check"] == "matched"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()
