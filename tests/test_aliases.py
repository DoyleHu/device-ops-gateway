"""0.4.11：devices.yaml aliases 配置契约、入口归一化与第 18 节测试。

不对真机发令；假 SSH 在 127.0.0.1。不读取密钥内容。
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from gateway.approval import ControlService
from gateway.catalog import load_config
from gateway.errors import ConfigError
from gateway.ssh_exec import SshManager
from gateway.store import Store
from gateway.tools import ReadService
from tests.conftest import (
    agent_workspace,
    default_gateway_dict,
    default_profile_dict,
    device_dict,
    write_config_tree,
    write_loopback_config,
    write_secret,
)
from tests.fake_ssh import start_fake_ssh


SITE = "M8 - JetX - HCM - Phổ Quang"


def _keys(tmp_path: Path) -> tuple[Path, Path]:
    read_key = write_secret(tmp_path / "secrets" / "read.key")
    ctrl_key = write_secret(tmp_path / "secrets" / "control.key")
    return read_key, ctrl_key


def _write_devices(tmp_path: Path, devices: list[dict], *, gateway_overrides: dict | None = None) -> Path:
    return write_config_tree(
        tmp_path,
        devices=devices,
        gateway=default_gateway_dict(tmp_path / "data", **(gateway_overrides or {})),
    )


def test_aliases_omitted_loads(tmp_path: Path) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    config_dir = _write_devices(
        tmp_path,
        [device_dict(identity_file=read_key, control_identity_file=ctrl_key)],
    )
    loaded = load_config(config_dir)
    assert loaded.devices[0].aliases == ()


def test_aliases_empty_list_loads_as_unregistered(tmp_path: Path) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    config_dir = _write_devices(
        tmp_path,
        [device_dict(identity_file=read_key, control_identity_file=ctrl_key, aliases=[])],
    )
    loaded = load_config(config_dir)
    assert loaded.devices[0].aliases == ()


def test_aliases_nonempty_and_site_alias_with_spaces_loads(tmp_path: Path) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    config_dir = _write_devices(
        tmp_path,
        [
            device_dict(
                alias=SITE,
                identity_file=read_key,
                control_identity_file=ctrl_key,
                aliases=["M8202606120001", "13785"],
            )
        ],
    )
    loaded = load_config(config_dir)
    assert loaded.devices[0].alias == SITE
    assert loaded.devices[0].aliases == ("M8202606120001", "13785")
    assert loaded.resolve_device("13785") is loaded.devices[0]
    assert loaded.resolve_device(SITE) is loaded.devices[0]
    assert loaded.resolve_device("nope") is None


@pytest.mark.parametrize(
    "bad",
    [
        "not-a-list",
        13785,
        True,
        None,
        {"a": 1},
    ],
)
def test_aliases_non_list_rejected(tmp_path: Path, bad: object) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    item = device_dict(identity_file=read_key, control_identity_file=ctrl_key)
    item["aliases"] = bad
    config_dir = _write_devices(tmp_path, [item])
    with pytest.raises(ConfigError, match="aliases"):
        load_config(config_dir)


def test_aliases_yaml_unquoted_int_bool_null_rejected(tmp_path: Path) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    root = tmp_path / "cfgroot"
    data_dir = root / "data"
    data_dir.mkdir(parents=True)
    config_dir = root / "cfg"
    config_dir.mkdir()
    (config_dir / "gateway.yaml").write_text(
        yaml.safe_dump(default_gateway_dict(data_dir), allow_unicode=True), encoding="utf-8"
    )
    # 故意写裸整数 / 布尔 / null，让 YAML 解析成非字符串
    devices_yaml = f"""devices:
  - alias: line-a-controller
    host: 192.0.2.10
    port: 22
    username: ops-read
    identity_file: \"{read_key}\"
    control_username: ops-control
    control_identity_file: \"{ctrl_key}\"
    host_key_fingerprint: SHA256:TESTFINGERPRINT
    profile: controller-v1
    enabled: true
    aliases:
      - 13785
"""
    (config_dir / "devices.yaml").write_text(devices_yaml, encoding="utf-8")
    profiles = config_dir / "profiles"
    profiles.mkdir()
    (profiles / "controller-v1.yaml").write_text(
        yaml.safe_dump(default_profile_dict(), allow_unicode=True), encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="必须是字符串"):
        load_config(config_dir)

    for bad_line in ["      - true", "      - null", "      - 13785.0", "      - 2026-12-17"]:
        body = devices_yaml.replace("      - 13785", bad_line)
        (config_dir / "devices.yaml").write_text(body, encoding="utf-8")
        with pytest.raises(ConfigError, match="必须是字符串"):
            load_config(config_dir)

    # 嵌套列表 / 映射
    for bad_line in ["      - [a]", "      - {k: v}"]:
        body = devices_yaml.replace("      - 13785", bad_line)
        (config_dir / "devices.yaml").write_text(body, encoding="utf-8")
        with pytest.raises(ConfigError, match="必须是字符串"):
            load_config(config_dir)

    # 加引号的端口号可以加载
    ok = devices_yaml.replace("      - 13785", '      - "13785"')
    (config_dir / "devices.yaml").write_text(ok, encoding="utf-8")
    loaded = load_config(config_dir)
    assert loaded.devices[0].aliases == ("13785",)


@pytest.mark.parametrize(
    "elem",
    ["", "   ", " 13785", "13785 ", "\u3000line", "line\u00a0"],
)
def test_aliases_empty_or_edge_whitespace_rejected(tmp_path: Path, elem: str) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    item = device_dict(identity_file=read_key, control_identity_file=ctrl_key, aliases=[elem])
    config_dir = _write_devices(tmp_path, [item])
    with pytest.raises(ConfigError):
        load_config(config_dir)


@pytest.mark.parametrize("elem", ["a\nb", "a\rb", "a\tb", "a\x00b", "a\x1fb", "a\x7fb", "a\x80b"])
def test_aliases_control_chars_rejected(tmp_path: Path, elem: str) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    item = device_dict(identity_file=read_key, control_identity_file=ctrl_key, aliases=[elem])
    config_dir = _write_devices(tmp_path, [item])
    with pytest.raises(ConfigError, match="控制字符"):
        load_config(config_dir)


@pytest.mark.parametrize("alias", [" line-a", "line-a ", "line-a\u3000", "\nline-a", "line\ta"])
def test_main_alias_whitespace_or_cc_rejected(tmp_path: Path, alias: str) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    item = device_dict(alias=alias, identity_file=read_key, control_identity_file=ctrl_key)
    config_dir = _write_devices(tmp_path, [item])
    with pytest.raises(ConfigError):
        load_config(config_dir)


def test_duplicate_names_rejected(tmp_path: Path) -> None:
    read_key, ctrl_key = _keys(tmp_path)
    # 同机主名与 aliases 重复
    with pytest.raises(ConfigError, match="重复"):
        load_config(
            _write_devices(
                tmp_path / "a",
                [
                    device_dict(
                        identity_file=read_key,
                        control_identity_file=ctrl_key,
                        aliases=["line-a-controller"],
                    )
                ],
            )
        )
    # 同机 aliases 内部重复
    with pytest.raises(ConfigError, match="重复"):
        load_config(
            _write_devices(
                tmp_path / "b",
                [
                    device_dict(
                        identity_file=read_key,
                        control_identity_file=ctrl_key,
                        aliases=["X", "X"],
                    )
                ],
            )
        )
    # 跨设备（含 disabled）重复
    read2 = write_secret(tmp_path / "secrets" / "read2.key")
    ctrl2 = write_secret(tmp_path / "secrets" / "control2.key")
    with pytest.raises(ConfigError, match="重复"):
        load_config(
            _write_devices(
                tmp_path / "c",
                [
                    device_dict(
                        alias="dev-a",
                        identity_file=read_key,
                        control_identity_file=ctrl_key,
                        aliases=["shared"],
                    ),
                    device_dict(
                        alias="dev-b",
                        identity_file=read2,
                        control_identity_file=ctrl2,
                        enabled=False,
                        aliases=["shared"],
                    ),
                ],
            )
        )



async def _boot_aliased(tmp_path: Path, server, *, aliases: list[str], enabled: bool = True, expected_timezone: str | None = None, audit_events: list | None = None):
    root = tmp_path / "cfgroot"
    data_dir = root / "data"
    device = device_dict(
        alias=SITE,
        host=server.host,
        port=server.port,
        identity_file=server.client_key_path,
        control_identity_file=server.client_control_key_path,
        host_key_fingerprint=server.fingerprint,
        enabled=enabled,
        aliases=aliases,
        expected_timezone=expected_timezone,
    )
    config_dir = write_config_tree(root, devices=[device], gateway=default_gateway_dict(data_dir))
    loaded = load_config(config_dir)
    store = await Store.open(Path(loaded.gateway.data_dir))
    ssh = SshManager(loaded.devices, loaded.gateway)
    now = {"t": 1_700_000_000}

    def now_fn() -> int:
        return int(now["t"])

    def audit_append(event: str, **fields):
        if audit_events is not None:
            audit_events.append((event, dict(fields)))

    service = ReadService(loaded, store, ssh, now_fn=now_fn, audit_append=audit_append if audit_events is not None else None)
    control = ControlService(loaded, store, ssh, now_fn=now_fn, audit_append=audit_append if audit_events is not None else None)
    return loaded, store, ssh, service, control, now


@pytest.mark.asyncio
async def test_list_devices_aliases_order_and_omission(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        loaded, store, ssh, service, _control, _now = await _boot_aliased(
            tmp_path, server, aliases=["M8202606120001", "13785"]
        )
        try:
            body = await service.list_devices()
            item = body["devices"][0]
            assert item["alias"] == SITE
            assert item["aliases"] == ["M8202606120001", "13785"]
            dumped = json.dumps(body)
            assert "port" not in item
            assert str(server.port) not in dumped or "13785" in item["aliases"]
            assert "identity_file" not in dumped
            assert "host" not in item
            assert server.host not in dumped
            assert "ops-read" not in dumped
            assert "fingerprint" not in dumped.lower() or "host_key" not in dumped
        finally:
            await ssh.close_all()
            await store.close()

        # 空 aliases / 省略：字段省略
        read_key, ctrl_key = _keys(tmp_path / "omit")
        for aliases in (None, []):
            kwargs = {}
            if aliases is not None:
                kwargs["aliases"] = aliases
            cfg = _write_devices(
                tmp_path / f"omit-{aliases}",
                [device_dict(identity_file=read_key, control_identity_file=ctrl_key, **kwargs)],
            )
            loaded2 = load_config(cfg)
            store2 = await Store.open(Path(loaded2.gateway.data_dir))
            ssh2 = SshManager(loaded2.devices, loaded2.gateway)
            svc2 = ReadService(loaded2, store2, ssh2)
            try:
                item2 = (await svc2.list_devices())["devices"][0]
                assert "aliases" not in item2
            finally:
                await ssh2.close_all()
                await store2.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_list_devices_disabled_still_returns_aliases(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _c, _n = await _boot_aliased(
            tmp_path, server, aliases=["SN1"], enabled=False
        )
        try:
            item = (await service.list_devices())["devices"][0]
            assert item["enabled"] is False
            assert item["aliases"] == ["SN1"]
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_tools_accept_alias_and_normalize(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    server.recorder.responses["status --output kv"] = b"state=idle\n"
    audit_events: list = []
    try:
        loaded, store, ssh, service, control, _now = await _boot_aliased(
            tmp_path, server, aliases=["M8202606120001", "13785"], audit_events=audit_events
        )
        try:
            for name in (SITE, "M8202606120001", "13785"):
                ops = await service.list_operations(name)
                assert "error" not in ops
                assert any(op["operation_id"] == "status" for op in ops["operations"])
                read = await service.read_device(name, "status", freshness="live")
                assert "error" not in read

            # 未登记 / 前缀 / 子串 / 大小写
            for bad in ("unknown", "M8", "JetX", SITE.lower(), "1378", "M8202606120001 "):
                assert (await service.list_operations(bad))["error"] == "unknown_device"
                assert (await service.read_device(bad, "status"))["error"] == "unknown_device"
                assert (
                    await control.request_control(bad, "set-speed", {"speed": 1}, "r" * 8)
                )["error"] == "unknown_device"

            # 空串与非字符串（服务层）
            assert (await service.list_operations(""))["error"] == "invalid_params"
            assert (await service.read_device("", "status"))["error"] == "invalid_params"
            for bad in (13785, True, None, 1.5):
                assert (await service.list_operations(bad))["error"] == "invalid_params"
                assert (await service.read_device(bad, "status"))["error"] == "invalid_params"
                assert (
                    await control.request_control(bad, "set-speed", {"speed": 1}, "r" * 8)
                )["error"] == "invalid_params"

            created = await control.request_control(
                "13785", "set-speed", {"speed": 10}, "alias create check"
            )
            assert "error" not in created
            rid = created["request_id"]
            got = await control.get_control_request(rid, wait_seconds=0)
            assert got["device"] == SITE
            row = await store.get_control(rid)
            assert row is not None
            assert row["alias"] == SITE
            assert "13785" not in row["alias"]
            # 审计只记主 alias
            for _event, fields in audit_events:
                if "alias" in fields:
                    assert fields["alias"] == SITE
                    assert fields["alias"] != "13785"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_disabled_device_alias_returns_device_disabled(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _l, store, ssh, service, control, _n = await _boot_aliased(
            tmp_path, server, aliases=["SN-OFF"], enabled=False
        )
        try:
            assert (await service.list_operations("SN-OFF"))["error"] == "device_disabled"
            assert (await service.read_device("SN-OFF", "status"))["error"] == "device_disabled"
            assert (
                await control.request_control("SN-OFF", "set-speed", {"speed": 1}, "r" * 8)
            )["error"] == "device_disabled"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_control_busy_and_idempotency_share_main_alias(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _l, store, ssh, _service, control, _n = await _boot_aliased(
            tmp_path, server, aliases=["M8202606120001", "13785"]
        )
        try:
            first = await control.request_control(
                SITE, "set-speed", {"speed": 10}, "primary create"
            )
            assert "error" not in first
            # 别称 + 相同参数 -> 原单
            same = await control.request_control(
                "13785", "set-speed", {"speed": 10}, "same via alias"
            )
            assert same["request_id"] == first["request_id"]
            assert same["status"] == "pending"
            # 别称 + 不同参数 -> busy
            busy = await control.request_control(
                "M8202606120001", "set-speed", {"speed": 20}, "other via alias"
            )
            assert busy == {"error": "busy", "request_id": first["request_id"]}
            open_row = await store.get_open_control_for_alias(SITE)
            assert open_row is not None
            assert open_row["alias"] == SITE
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


def iso(ms: int) -> str:
    seconds, milli = divmod(ms, 1000)
    stamp = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{milli:03d}Z"


def hist_line(ms: int, body: str = "event") -> str:
    return f"{iso(ms)} {body}\n"


@pytest.mark.asyncio
async def test_logs_history_withheld_shared_across_aliases(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _l, store, ssh, service, _c, now = await _boot_aliased(
            tmp_path,
            server,
            aliases=["M8202606120001", "13785"],
            expected_timezone="America/Los_Angeles",
        )
        until = now["t"] * 1000
        since = until - 5 * 60 * 1000
        cmd = f"log show app --since {since} --until {until} --lines 200"
        server.recorder.responses[cmd] = hist_line(since, "batch-one").encode("utf-8")
        server.recorder.stderr_responses[cmd] = b"board_timezone=Asia/Shanghai\n"
        try:
            first = await service.read_device(
                "13785",
                "logs-history",
                {"log_id": "app", "minutes": 5},
                freshness="live",
            )
            assert first["error"] == "timezone_check_failed"
            assert len(server.recorder.exec_commands) == 1
            second = await service.read_device(
                SITE,
                "logs-history",
                {
                    "log_id": "app",
                    "minutes": 5,
                    "return_logs_after_timezone_error": True,
                },
                freshness="live",
            )
            assert "error" not in second
            assert "batch-one" in second["text"]
            assert len(server.recorder.exec_commands) == 1
            third = await service.read_device(
                "M8202606120001",
                "logs-history",
                {
                    "log_id": "app",
                    "minutes": 5,
                    "return_logs_after_timezone_error": True,
                },
                freshness="live",
            )
            assert "error" not in third
            assert "batch-one" in third["text"]
            assert len(server.recorder.exec_commands) == 1
        finally:
            await ssh.close_all()
            await store.close()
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


@pytest.mark.asyncio
async def test_mcp_non_string_device_rejected_by_protocol(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        # 写入带 aliases 的环回配置
        root = tmp_path / "cfgroot"
        data_dir = root / "data"
        device = device_dict(
            alias=SITE,
            host=server.host,
            port=server.port,
            identity_file=server.client_key_path,
            control_identity_file=server.client_control_key_path,
            host_key_fingerprint=server.fingerprint,
            aliases=["13785"],
        )
        config_dir = write_config_tree(root, devices=[device], gateway=default_gateway_dict(data_dir))
        ws = agent_workspace(tmp_path)
        stderr_path = tmp_path / "mcp-stderr.txt"
        errlog = stderr_path.open("w", encoding="utf-8")
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "gateway", "--config-dir", str(config_dir), "--workspace-root", str(ws)],
            cwd=str(tmp_path),
        )
        try:
            async with stdio_client(params, errlog=errlog) as (read, write):
                async with ClientSession(read, write) as session:
                    await asyncio.wait_for(session.initialize(), timeout=15)
                    before = len(server.recorder.exec_commands)
                    for bad in (13785, True, None):
                        result = await asyncio.wait_for(
                            session.call_tool("list_operations", {"device": bad}),
                            timeout=10,
                        )
                        is_err = bool(getattr(result, "isError", False) or getattr(result, "is_error", False))
                        payload = _tool_payload(result)
                        # 协议层校验错误：不得落入第 10.6 节业务错误枚举的命中路径
                        assert is_err or (
                            isinstance(payload, dict)
                            and payload.get("error") not in {"unknown_device", "device_disabled"}
                        )
                        if isinstance(payload, dict):
                            assert payload.get("error") not in {"unknown_device", "device_disabled"}
                        else:
                            assert is_err
                            assert "validation error" in str(payload).lower() or "string" in str(payload).lower()
                        assert len(server.recorder.exec_commands) == before
                    # 空串走业务 invalid_params
                    empty = await asyncio.wait_for(
                        session.call_tool("list_operations", {"device": ""}),
                        timeout=10,
                    )
                    payload = _tool_payload(empty)
                    assert isinstance(payload, dict)
                    assert payload.get("error") == "invalid_params"
                    # 字符串别称可命中
                    ok = await asyncio.wait_for(
                        session.call_tool("list_operations", {"device": "13785"}),
                        timeout=10,
                    )
                    ok_payload = _tool_payload(ok)
                    assert isinstance(ok_payload, dict)
                    assert "error" not in ok_payload
        finally:
            errlog.close()
    finally:
        await server.close()
