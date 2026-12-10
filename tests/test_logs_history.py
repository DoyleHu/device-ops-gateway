"""0.4.8 logs-history：参数互斥、毫秒换算、截断过滤、parse_error、窗口外行与启动校验。

使用临时目录和 127.0.0.1 假 SSH，不对真机发令，不宣称 15 秒已经够用。
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from gateway.catalog import LOGS_HISTORY_ID, load_config
from gateway.errors import ConfigError
from gateway.logs_history import format_logs_history, parse_iso_utc_ms
from gateway.ssh_exec import SshManager, truncate_output_keep_tail
from gateway.store import Store
from gateway.tools import ReadService, _bind_params
from tests.conftest import default_gateway_dict, default_profile_dict, write_config_tree, write_loopback_config
from tests.fake_ssh import start_fake_ssh
from tests.test_mcp_tools import _boot


def iso(ms: int) -> str:
    seconds, milli = divmod(ms, 1000)
    stamp = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{milli:03d}Z"


def hist_line(ms: int, body: str = "event") -> str:
    return f"{iso(ms)} {body}"


def _lines(*items: tuple[int, str]) -> str:
    return "".join(f"{hist_line(ms, body)}\n" for ms, body in items)


PRODUCTION_HISTORY_OP = {
    "id": "logs-history",
    "kind": "read",
    "source": "ssh",
    "summary": "按时间查询已存历史日志（测试用生产形态，不指向真机）",
    "mode": "cli",
    "command": "m8cli log {log_id} --since {since_utc} --until {until_utc} --lines {lines}",
    "freshness": "live_only",
    "timeout_seconds": 15,
    "params": [
        {"name": "log_id", "type": "enum", "values": ["process", "observer"]},
        {"name": "minutes", "type": "int", "min": 1, "max": 43200},
        {"name": "since_utc", "type": "int", "min": 0, "max": 4102444800000},
        {"name": "until_utc", "type": "int", "min": 0, "max": 4102444800000},
        {"name": "lines", "type": "int", "min": 1, "max": 500, "default": 200},
        {"name": "contains", "type": "gateway_filter", "max_length": 64},
        {"name": "return_logs_after_timezone_error", "type": "bool", "default": False},
    ],
}


def _production_profile() -> dict:
    body = default_profile_dict()
    ops = [op for op in body["operations"] if op["id"] != "logs-history"]
    ops.insert(-1, PRODUCTION_HISTORY_OP)
    body["operations"] = ops
    return body


def test_parse_iso_utc_ms_rejects_local_or_short() -> None:
    expected = int(datetime(2026, 12, 4, 1, 23, 45, 678000, tzinfo=timezone.utc).timestamp()) * 1000 + 678
    assert parse_iso_utc_ms("2026-12-04T01:23:45.678Z") == expected
    assert parse_iso_utc_ms("2026-12-04T01:23:45Z") is None
    assert parse_iso_utc_ms("2026-13-01T00:00:00.000Z") is None


def test_format_missing_prefix_is_parse_error() -> None:
    text = "no-timestamp line\n"
    assert format_logs_history(
        text, since_utc=1, until_utc=2, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=False,
    ) == "parse_error"


def test_format_unordered_is_parse_error_and_does_not_sort() -> None:
    newer, older = 1_700_000_010_000, 1_700_000_000_000
    text = _lines((newer, "later"), (older, "earlier"))
    assert format_logs_history(
        text, since_utc=older, until_utc=newer + 1, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=False,
    ) == "parse_error"


def test_format_line_at_until_utc_is_parse_error() -> None:
    """半开窗口 [since, until)：落在 until_utc 当毫秒的行不属于本窗口。"""
    since_utc, until_utc = 1_700_000_000_000, 1_700_000_000_500
    text = _lines((until_utc, "on-until"))
    assert format_logs_history(
        text, since_utc=since_utc, until_utc=until_utc, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=False,
    ) == "parse_error"


def test_format_line_before_since_utc_is_parse_error() -> None:
    since_utc, until_utc = 1_700_000_000_100, 1_700_000_000_500
    text = _lines((since_utc - 1, "too-old"))
    assert format_logs_history(
        text, since_utc=since_utc, until_utc=until_utc, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=False,
    ) == "parse_error"


def test_format_line_at_since_utc_is_kept() -> None:
    """since_utc 当毫秒属于窗口内，应成功。"""
    since_utc, until_utc = 1_700_000_000_100, 1_700_000_000_500
    text = _lines((since_utc, "on-since"), (until_utc - 1, "before-until"))
    result = format_logs_history(
        text, since_utc=since_utc, until_utc=until_utc, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=False,
    )
    assert result != "parse_error"
    assert hist_line(since_utc, "on-since") in result.text
    assert hist_line(until_utc - 1, "before-until") in result.text
    assert result.truncated is False


def test_format_truncated_without_timestamp_is_parse_error() -> None:
    assert format_logs_history(
        "", since_utc=1, until_utc=2, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=True,
    ) == "parse_error"


def test_format_empty_is_unknown_coverage_not_expired() -> None:
    result = format_logs_history(
        "", since_utc=10, until_utc=20, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=False,
    )
    assert result != "parse_error"
    assert result.coverage == "unknown"
    assert result.text == ""
    assert result.truncated is False
    assert result.next_until_utc is None


def test_format_keeps_newest_and_sets_next_until_utc() -> None:
    t0, t1, t2 = 1_700_000_000_000, 1_700_000_000_100, 1_700_000_000_200
    text = _lines((t0, "a"), (t1, "b"), (t2, "c"))
    result = format_logs_history(
        text, since_utc=t0, until_utc=t2 + 1, lines_requested=2, max_output_bytes=65536,
        contains=None, already_truncated=False,
    )
    assert result != "parse_error"
    assert result.truncated is True
    assert result.next_until_utc == t1
    assert hist_line(t0, "a") not in result.text
    assert hist_line(t1, "b") in result.text
    assert hist_line(t2, "c") in result.text
    # 从旧到新
    assert result.text.index("b") < result.text.index("c")
    assert result.coverage == "unknown"


def test_format_contains_after_truncate_empty_does_not_mean_absent() -> None:
    t0, t1, t2 = 1_700_000_000_000, 1_700_000_000_100, 1_700_000_000_200
    text = _lines((t0, "needle"), (t1, "other"), (t2, "other"))
    result = format_logs_history(
        text, since_utc=t0, until_utc=t2 + 1, lines_requested=2, max_output_bytes=65536,
        contains="needle", already_truncated=False,
    )
    assert result != "parse_error"
    assert result.truncated is True
    assert result.lines_after_filter == 0
    assert result.text == ""
    # 续查边界仍是截断后、过滤前本批最旧一行，避免调用方以为窗口里没有该词且已读全。
    assert result.next_until_utc == t1


def test_same_millisecond_is_not_reordered() -> None:
    t = 1_700_000_000_000
    text = _lines((t, "one"), (t, "two"))
    result = format_logs_history(
        text, since_utc=t, until_utc=t + 1, lines_requested=10, max_output_bytes=65536,
        contains=None, already_truncated=False,
    )
    assert result != "parse_error"
    assert result.truncated is False
    assert result.text.index("one") < result.text.index("two")


def test_truncate_output_keep_tail_drops_oldest() -> None:
    payload = b"aaaa\nbbbb\ncccc\n"
    kept, cut = truncate_output_keep_tail(payload, 10)
    assert cut is True
    assert kept.endswith(b"cccc\n")
    assert not kept.startswith(b"aaaa")




def _fixed_size_history(n_lines: int, line_size: int, start_ms: int) -> tuple[str, list[int]]:
    """构造定长、时间正序的历史正文。每行含换行后恰好 line_size 字节。"""

    prefix_len = len(iso(start_ms) + " ")
    body_len = line_size - prefix_len - 1
    if body_len < 1:
        raise AssertionError("line_size too small for ISO prefix")
    stamps: list[int] = []
    parts: list[str] = []
    for i in range(n_lines):
        ms = start_ms + i
        line = hist_line(ms, "X" * body_len) + "\n"
        if len(line.encode("utf-8")) != line_size:
            raise AssertionError(f"line {i} is {len(line.encode())} not {line_size}")
        parts.append(line)
        stamps.append(ms)
    return "".join(parts), stamps


def test_format_byte_overflow_fewer_than_lines_sets_truncated_and_next_until() -> None:
    """正文略大于 65536、行数少于请求上限：必须截断并给出续查边界。"""

    start = 1_700_000_000_000
    line_size = 256
    text, stamps = _fixed_size_history(257, line_size, start)
    assert len(text.encode("utf-8")) == line_size * 257
    assert 257 < 500
    result = format_logs_history(
        text,
        since_utc=start,
        until_utc=start + 1000,
        lines_requested=500,
        max_output_bytes=65536,
        contains=None,
        already_truncated=False,
    )
    assert result != "parse_error"
    assert result.truncated is True
    # 丢掉最旧一行后正好 256 * 256 = 65536
    assert result.next_until_utc == stamps[1]
    assert result.lines_returned == 256
    first_body = "X" * (line_size - len(iso(stamps[1]) + " ") - 1)
    assert result.text.startswith(hist_line(stamps[1], first_body) + "\n")
    assert len(result.text.encode("utf-8")) <= 65536


def test_format_short_complete_window_is_not_truncated() -> None:
    """行数不足但远小于 64KB 的完整窗口，不得因「行数 < lines」误标截断。"""

    start = 1_700_000_000_000
    text = _lines(*((start + i, "ok") for i in range(10)))
    assert len(text.encode("utf-8")) < 2000
    result = format_logs_history(
        text,
        since_utc=start,
        until_utc=start + 100,
        lines_requested=500,
        max_output_bytes=65536,
        contains=None,
        already_truncated=False,
    )
    assert result != "parse_error"
    assert result.truncated is False
    assert result.next_until_utc is None
    assert result.lines_returned == 10


@pytest.mark.asyncio
async def test_tool_keep_tail_over_max_output_sets_truncated_and_next_until(tmp_path: Path) -> None:
    """设备返回略大于 max_output_bytes、行数少于 lines 时，工具层须 truncated + next_until_utc。"""

    server = await start_fake_ssh(tmp_path)
    start = 1_700_000_000_000
    until = start + 1000
    line_size = 256
    text, _stamps = _fixed_size_history(257, line_size, start)
    cmd = f"log show app --since {start} --until {until} --lines 500"
    server.recorder.responses[cmd] = text.encode("utf-8")
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": start, "until_utc": until, "lines": 500, "return_logs_after_timezone_error": True},
                freshness="live",
            )
            assert "error" not in body, body
            assert body["truncated"] is True
            assert "next_until_utc" in body
            raw = text.encode("utf-8")
            # 与修复后的 _collect(keep_tail) 一致：滚到上限后，即使长度恰好为 65536 也丢掉可能残缺的首行
            rolled = raw[-65536:] if len(raw) > 65536 else raw
            kept, cut = truncate_output_keep_tail(
                rolled, 65536, already_truncated=len(raw) > 65536
            )
            expected = format_logs_history(
                kept.decode("utf-8"),
                since_utc=start,
                until_utc=until,
                lines_requested=500,
                max_output_bytes=65536,
                contains=None,
                already_truncated=True,
            )
            assert expected != "parse_error"
            assert body["next_until_utc"] == expected.next_until_utc
            assert body["lines_returned"] == expected.lines_returned
            assert body["lines_returned"] < 500
            assert body["since_utc"] == start
            # 下一页为 [since_utc, next_until_utc)
            assert start <= body["next_until_utc"] < until
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()




@pytest.mark.asyncio
async def test_tool_keep_tail_mid_line_exact_limit_sets_truncated_and_next_until(tmp_path: Path) -> None:
    """正文大于 64KB，滚到恰好 65536 且从行中切开：不得 parse_error，须 truncated + next_until_utc。"""

    server = await start_fake_ssh(tmp_path)
    start = 1_700_000_000_000
    until = start + 2000
    # 200 字节一行：328 行 = 65600，滚到最后 65536 会从一行中间切开
    line_size = 200
    n_lines = 328
    text, stamps = _fixed_size_history(n_lines, line_size, start)
    assert len(text.encode("utf-8")) == line_size * n_lines
    assert line_size * n_lines > 65536
    assert (line_size * n_lines - 65536) % line_size != 0  # 切口不在行界
    cmd = f"log show app --since {start} --until {until} --lines 500"
    server.recorder.responses[cmd] = text.encode("utf-8")
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": start, "until_utc": until, "lines": 500, "return_logs_after_timezone_error": True},
                freshness="live",
            )
            assert "error" not in body, body
            assert body["truncated"] is True
            assert "next_until_utc" in body
            raw = text.encode("utf-8")
            rolled = raw[-65536:]
            assert not rolled.startswith(iso(start).encode("utf-8")[:8]) or rolled[:1] != b"2"
            kept, cut = truncate_output_keep_tail(
                rolled, 65536, already_truncated=True
            )
            assert cut is True
            first = kept.decode("utf-8").splitlines()[0]
            assert first.startswith("20") and "Z " in first[:30]
            expected = format_logs_history(
                kept.decode("utf-8"),
                since_utc=start,
                until_utc=until,
                lines_requested=500,
                max_output_bytes=65536,
                contains=None,
                already_truncated=True,
            )
            assert expected != "parse_error"
            assert body["next_until_utc"] == expected.next_until_utc
            assert body["lines_returned"] == expected.lines_returned
            assert body["lines_returned"] < 500
            assert start <= body["next_until_utc"] < until
            # 首行必须是合法 ISO，不得是半行
            assert body["text"].splitlines()[0].startswith(iso(body["next_until_utc"]))
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


def test_bind_minutes_converts_to_millisecond_epoch(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    op = loaded.profiles["controller-v1"].operation(LOGS_HISTORY_ID)
    assert op is not None
    now_s = 1_700_000_000
    bound, err = _bind_params(op, {"log_id": "app", "minutes": 5}, loaded, now_ms=now_s * 1000)
    assert err is None
    assert "minutes" not in bound
    assert bound["until_utc"] == now_s * 1000
    assert bound["since_utc"] == now_s * 1000 - 5 * 60 * 1000


@pytest.mark.parametrize(
    "params",
    [
        {"log_id": "app"},
        {"log_id": "app", "minutes": 5, "since_utc": 1, "until_utc": 2},
        {"log_id": "app", "since_utc": 1},
        {"log_id": "app", "until_utc": 2},
        {"log_id": "app", "since_utc": 20, "until_utc": 10},
        {"log_id": "app", "since_utc": 0, "until_utc": 43200 * 60 * 1000 + 1},
        {"log_id": "app", "minutes": True},
    ],
)
def test_bind_rejects_invalid_windows(tmp_path: Path, params: dict) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    op = loaded.profiles["controller-v1"].operation(LOGS_HISTORY_ID)
    assert op is not None
    _bound, err = _bind_params(op, params, loaded, now_ms=1_700_000_000_000)
    assert err is not None
    assert err["error"] == "invalid_params"


def test_catalog_rejects_minutes_in_template(tmp_path: Path) -> None:
    profile = default_profile_dict()
    hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
    hist["command"] = "log show {log_id} --minutes {minutes} --since {since_utc} --until {until_utc} --lines {lines}"
    config_dir = write_config_tree(tmp_path, profile=profile)
    with pytest.raises(ConfigError, match="占位符"):
        load_config(config_dir)


def test_catalog_rejects_default_on_time_params(tmp_path: Path) -> None:
    profile = default_profile_dict()
    hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
    for param in hist["params"]:
        if param["name"] == "minutes":
            param["default"] = 1
    config_dir = write_config_tree(tmp_path, profile=profile)
    with pytest.raises(ConfigError, match="不得声明 default"):
        load_config(config_dir)


def test_catalog_rejects_logs_history_kind_control(tmp_path: Path) -> None:
    profile = default_profile_dict()
    hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
    hist["kind"] = "control"
    # 控制操作不得声明 freshness，也不得带 gateway_filter；去掉后仍应因 kind 不是 read 而失败
    hist.pop("freshness", None)
    hist["params"] = [p for p in hist["params"] if p.get("type") != "gateway_filter"]
    config_dir = write_config_tree(tmp_path, profile=profile)
    with pytest.raises(ConfigError, match="logs-history 必须 kind: read"):
        load_config(config_dir)


def test_catalog_rejects_short_minutes_max(tmp_path: Path) -> None:
    profile = default_profile_dict()
    hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
    for param in hist["params"]:
        if param["name"] == "minutes":
            param["max"] = 43199
    config_dir = write_config_tree(tmp_path, profile=profile)
    with pytest.raises(ConfigError, match="minutes.max 不得短于 43200"):
        load_config(config_dir)


def test_catalog_rejects_short_since_utc_max(tmp_path: Path) -> None:
    profile = default_profile_dict()
    hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
    for param in hist["params"]:
        if param["name"] == "since_utc":
            # 约 30 天的毫秒数，短到规格所说会溢出的上限
            param["max"] = 30 * 24 * 60 * 60 * 1000
    config_dir = write_config_tree(tmp_path, profile=profile)
    with pytest.raises(ConfigError, match="since_utc.max 不得短于 4102444800000"):
        load_config(config_dir)


def test_catalog_rejects_short_until_utc_max(tmp_path: Path) -> None:
    profile = default_profile_dict()
    hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
    for param in hist["params"]:
        if param["name"] == "until_utc":
            param["max"] = 4102444799999
    config_dir = write_config_tree(tmp_path, profile=profile)
    with pytest.raises(ConfigError, match="until_utc.max 不得短于 4102444800000"):
        load_config(config_dir)


def test_existing_logs_operation_unchanged(tmp_path: Path) -> None:
    config_dir = write_config_tree(tmp_path)
    loaded = load_config(config_dir)
    logs = loaded.profiles["controller-v1"].operation("logs")
    assert logs is not None
    assert logs.command == "log show {log_id} --lines {lines}"
    assert logs.freshness == "live_only"


def test_example_profile_in_repo_is_loadable_and_marked_example() -> None:
    text = Path("/workspace/device-ops-gateway/config/profiles/controller-v1.yaml").read_text(encoding="utf-8")
    assert "只是格式示例" in text
    assert "不得用于真机" in text
    assert "m8cli log" not in text  # 示例不得冒充生产命令


@pytest.mark.asyncio
async def test_minutes_renders_single_command_shape(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    t0 = 1_699_999_700_000
    t1 = 1_700_000_000_000
    cmd = f"log show app --since {t0} --until {t1} --lines 200"
    server.recorder.responses[cmd] = _lines((t0 + 1, "a"), (t1 - 1, "b")).encode()
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "minutes": 5, "return_logs_after_timezone_error": True},
                freshness="live",
            )
            assert "error" not in body, body
            assert "--minutes" not in " ".join(server.recorder.exec_commands)
            assert server.recorder.exec_commands == [cmd]
            assert body["since_utc"] == t0
            assert body["until_utc"] == t1
            assert body["coverage"] == "unknown"
            assert body["truncated"] is False
            assert "next_until_utc" not in body
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_production_command_form_and_process_observer(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    since, until = 1000, 2000
    line = hist_line(1500, "ok") + "\n"
    server.recorder.responses[f"m8cli log process --since {since} --until {until} --lines 200"] = line.encode()
    server.recorder.responses[f"m8cli log observer --since {since} --until {until} --lines 200"] = line.encode()
    root = tmp_path / "prod"
    from tests.conftest import device_dict, write_secret

    data = root / "data"
    data.mkdir(parents=True)
    secrets = root / "secrets"
    # identity comes from fake server
    config_dir = root / "cfg"
    config_dir.mkdir()
    (config_dir / "gateway.yaml").write_text(
        yaml.safe_dump(default_gateway_dict(data), allow_unicode=True), encoding="utf-8"
    )
    devices = [
        device_dict(
            host=server.host,
            port=server.port,
            identity_file=server.client_key_path,
            control_identity_file=server.client_control_key_path,
            host_key_fingerprint=server.fingerprint,
        )
    ]
    (config_dir / "devices.yaml").write_text(yaml.safe_dump({"devices": devices}, allow_unicode=True), encoding="utf-8")
    profiles = config_dir / "profiles"
    profiles.mkdir()
    (profiles / "controller-v1.yaml").write_text(
        yaml.safe_dump(_production_profile(), allow_unicode=True), encoding="utf-8"
    )
    _ = write_secret
    loaded = load_config(config_dir)
    store = await Store.open(Path(loaded.gateway.data_dir))
    ssh = SshManager(loaded.devices, loaded.gateway)
    service = ReadService(loaded, store, ssh, now_fn=lambda: 1_700_000_000)
    try:
        for log_id in ("process", "observer"):
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": log_id, "since_utc": since, "until_utc": until, "return_logs_after_timezone_error": True},
            )
            assert "error" not in body, body
            assert body["coverage"] == "unknown"
        assert any(cmd.startswith("m8cli log process") for cmd in server.recorder.exec_commands)
        assert any(cmd.startswith("m8cli log observer") for cmd in server.recorder.exec_commands)
        assert all("--minutes" not in cmd for cmd in server.recorder.exec_commands)
    finally:
        await ssh.close_all()
        await store.close()
        await server.close()


@pytest.mark.asyncio
async def test_three_parse_errors_via_fake_ssh(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    t0, t1 = 1_700_000_000_000, 1_700_000_000_100
    server.recorder.responses["log show app --since 1 --until 2 --lines 200"] = b"missing prefix\n"
    server.recorder.responses["log show app --since 3 --until 4 --lines 200"] = _lines((t1, "n"), (t0, "o")).encode()
    # 截断但给不出时间：SSH 侧已截断且正文为空
    server.recorder.responses["log show app --since 5 --until 6 --lines 200"] = b""
    try:
        loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        # 强制 already truncated：用很大输出再配合 format 的 already_truncated 路径
        # 空正文且无法构造 next 的路径：直接读空结果不算 truncated，所以在纯函数测过；
        # 这里缺前缀与乱序走工具层。
        try:
            missing = await service.read_device(
                "line-a-controller", "logs-history", {"log_id": "app", "since_utc": 1, "until_utc": 2, "return_logs_after_timezone_error": True}
            )
            assert missing == {"error": "parse_error"}
            ordered = await service.read_device(
                "line-a-controller", "logs-history", {"log_id": "app", "since_utc": 3, "until_utc": 4, "return_logs_after_timezone_error": True}
            )
            assert ordered == {"error": "parse_error"}
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_truncated_without_next_until_via_tool(tmp_path: Path) -> None:
    # 单行超过字节上限且截断后无法解析时间戳 → parse_error，不得成功省略 next_until_utc
    server = await start_fake_ssh(tmp_path)
    huge = b"X" * 200
    server.recorder.responses["log show app --since 1 --until 2 --lines 200"] = huge
    try:
        root = tmp_path / "cfgroot"
        config_dir = write_loopback_config(
            root,
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
        )
        # 调低输出上限，使截断后没有完整时间戳
        gw_path = Path(config_dir) / "gateway.yaml"
        raw = yaml.safe_load(gw_path.read_text(encoding="utf-8"))
        raw["max_output_bytes"] = 32
        gw_path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        loaded = load_config(config_dir)
        store = await Store.open(Path(loaded.gateway.data_dir))
        ssh = SshManager(loaded.devices, loaded.gateway)
        service = ReadService(loaded, store, ssh, now_fn=lambda: 1_700_000_000)
        try:
            body = await service.read_device(
                "line-a-controller", "logs-history", {"log_id": "app", "since_utc": 1, "until_utc": 2, "return_logs_after_timezone_error": True}
            )
            assert body == {"error": "parse_error"}
            assert "next_until_utc" not in body
            assert "text" not in body
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_existing_logs_still_work_with_history_present(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    server.recorder.responses["log show app --lines 200"] = b"alpha\nbeta\n"
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device("line-a-controller", "logs", {"log_id": "app"})
            assert "error" not in body
            assert body["text"] == "alpha\nbeta\n"
            assert "coverage" not in body
            assert "since_utc" not in body
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_pagination_counts_against_ssh_rate_limit(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    t0, t1 = 1_700_000_000_000, 1_700_000_000_100
    first = f"log show app --since {t0} --until {t1 + 1} --lines 200"
    server.recorder.responses[first] = _lines((t0, "a"), (t1, "b")).encode()
    # 时区核对 matched 时不扣内存；第二页相同窗口仍须再 SSH，从而计入限流。
    server.recorder.stderr_responses[first] = b"board_timezone=Asia/Shanghai\n"
    try:
        root = tmp_path / "rate-cfg"
        from tests.conftest import device_dict, default_gateway_dict, default_profile_dict
        import yaml
        from gateway.catalog import load_config
        from gateway.store import Store
        from gateway.ssh_exec import SshManager
        from gateway.tools import ReadService

        data_dir = root / "data"
        data_dir.mkdir(parents=True)
        raw = default_gateway_dict(data_dir)
        raw["ssh_reads_per_minute"] = 1
        device = device_dict(
            host=server.host,
            port=server.port,
            identity_file=server.client_key_path,
            control_identity_file=server.client_control_key_path,
            host_key_fingerprint=server.fingerprint,
        )
        device["expected_timezone"] = "Asia/Shanghai"
        config_dir = root / "cfg"
        config_dir.mkdir(parents=True)
        (config_dir / "gateway.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        (config_dir / "devices.yaml").write_text(
            yaml.safe_dump({"devices": [device]}, allow_unicode=True), encoding="utf-8"
        )
        profiles = config_dir / "profiles"
        profiles.mkdir()
        (profiles / "controller-v1.yaml").write_text(
            yaml.safe_dump(default_profile_dict(), allow_unicode=True), encoding="utf-8"
        )
        loaded = load_config(config_dir)
        store = await Store.open(Path(loaded.gateway.data_dir))
        ssh = SshManager(loaded.devices, loaded.gateway)
        service = ReadService(loaded, store, ssh, now_fn=lambda: 1_700_000_000)
        try:
            first_body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": t0, "until_utc": t1 + 1},
            )
            assert "error" not in first_body
            assert first_body.get("timezone_check") == "matched"
            page = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": t0, "until_utc": t1 + 1},
            )
            assert page == {"error": "rate_limited"}
            assert len(server.recorder.exec_commands) == 1
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_wide_window_timeout_is_tool_timeout_not_uncertain(tmp_path: Path) -> None:
    """用假设备模拟宽窗口超时。这不是真机实测，不宣称默认 15 秒已经够用。"""

    server = await start_fake_ssh(tmp_path)
    since = 0
    until = 43200 * 60 * 1000  # 30 天跨度的上限窗口
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.hang_commands.add(cmd)
    try:
        profile = default_profile_dict()
        hist = next(op for op in profile["operations"] if op["id"] == "logs-history")
        hist["timeout_seconds"] = 1
        root = tmp_path / "cfgroot"
        config_dir = write_loopback_config(
            root, server.host, server.port, server.client_key_path, server.fingerprint
        )
        (Path(config_dir) / "profiles" / "controller-v1.yaml").write_text(
            yaml.safe_dump(profile, allow_unicode=True), encoding="utf-8"
        )
        loaded = load_config(config_dir)
        store = await Store.open(Path(loaded.gateway.data_dir))
        ssh = SshManager(loaded.devices, loaded.gateway)
        service = ReadService(loaded, store, ssh, now_fn=lambda: 1_700_000_000)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until, "return_logs_after_timezone_error": True},
            )
            assert body == {"error": "timeout"}
            assert "uncertain" not in body
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_wide_window_can_return_in_time_on_fake_device(tmp_path: Path) -> None:
    """假设备按时返回宽窗口结果，用于验收测试路径，不是真机 15 秒结论。"""

    server = await start_fake_ssh(tmp_path)
    since = 0
    until = 43200 * 60 * 1000
    mid = 1_000_000
    cmd = f"log show app --since {since} --until {until} --lines 200"
    server.recorder.responses[cmd] = (hist_line(mid, "wide") + "\n").encode()
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": since, "until_utc": until, "return_logs_after_timezone_error": True},
            )
            assert "error" not in body, body
            assert "wide" in body["text"]
            assert body["coverage"] == "unknown"
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_list_operations_includes_logs_history(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.list_operations("line-a-controller")
            ids = {op["operation_id"] for op in body["operations"]}
            assert LOGS_HISTORY_ID in ids
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_freshness_cache_rejected_for_logs_history(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "minutes": 1, "return_logs_after_timezone_error": True},
                freshness="cache",
            )
            assert body == {"error": "invalid_params"}
            assert server.recorder.exec_commands == []
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_device_nonzero_empty_stdout_is_exec_failed_not_empty_window(tmp_path: Path) -> None:
    """设备 exit 1、stderr 为 reply too large、stdout 空 → exec_failed，不是成功空窗。"""

    server = await start_fake_ssh(tmp_path)
    cmd = "log show app --since 1 --until 2 --lines 500"
    server.recorder.responses[cmd] = b""
    server.recorder.stderr_responses[cmd] = b"log: reply too large\n"
    server.recorder.exit_codes[cmd] = 1
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device(
                "line-a-controller",
                "logs-history",
                {"log_id": "app", "since_utc": 1, "until_utc": 2, "lines": 500, "return_logs_after_timezone_error": True},
            )
            assert body == {"error": "exec_failed"}
            assert "text" not in body
            assert "lines_returned" not in body
            assert "coverage" not in body
            # 不得把设备 stderr 原文回给模型
            blob = str(body)
            assert "reply too large" not in blob
            assert "log:" not in blob
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_logs_nonzero_exit_is_exec_failed(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    cmd = "log show app --lines 200"
    server.recorder.responses[cmd] = b""
    server.recorder.stderr_responses[cmd] = b"log: reply too large\n"
    server.recorder.exit_codes[cmd] = 1
    try:
        _loaded, store, ssh, service, _now = await _boot(tmp_path, server)
        try:
            body = await service.read_device("line-a-controller", "logs", {"log_id": "app"})
            assert body == {"error": "exec_failed"}
            assert "text" not in body
        finally:
            await ssh.close_all()
            await store.close()
    finally:
        await server.close()

