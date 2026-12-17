"""加载并校验 gateway.yaml 与 devices.yaml（规格第 8.1、8.2 节）。

配置对象用字段文档说明含义和单位。本模块不发起网络连接，
不读取密钥内容，不向工作区写入运行数据。
"""

from __future__ import annotations

import os
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from gateway.errors import ConfigError
from gateway.iana_tz import is_valid_iana_timezone
from gateway.paths import (
    identity_file_is_readable_path,
    require_absolute_outside_workspace,
)

# gateway.yaml 里出现这些键一律启动失败（已废弃或禁止写入配置文件）。
# 0.4.9：禁止后台轮询与本地历史抽样预算；废止 status_history_hours 本地保留语义。
FORBIDDEN_GATEWAY_KEYS = frozenset(
    {
        "config_dir",
        "max_inflight_per_device",
        "approval_token",
        "poll_interval_seconds",
        "history_max_points",
        "status_history_hours",
    }
)

GATEWAY_ALLOWED_KEYS = frozenset(
    {
        "data_dir",
        "approval_ttl_seconds",
        "stale_after_seconds",
        "max_snapshot_age_seconds",
        "ssh_connect_timeout_seconds",
        "ssh_keepalive_seconds",
        "ssh_idle_close_seconds",
        "default_command_timeout_seconds",
        "lock_wait_seconds",
        "max_output_bytes",
        "max_command_chars",
        "log_default_lines",
        "log_max_lines",
        "ssh_reads_per_minute",
        "approval_refresh_per_minute",
        "local_reads_per_minute",
        "max_pending_requests",
        "approval_listen",
        "audit_retain_days",
        "control_retain_days",
        "data_dir_max_bytes",
        "disk_free_min_bytes",
        "repeated_error_log_interval_seconds",
        "nonce_ttl_seconds",
        "session_ttl_seconds",
    }
)

DEVICE_ALLOWED_KEYS = frozenset(
    {
        "alias",
        "host",
        "port",
        "username",
        "identity_file",
        "host_key_fingerprint",
        "profile",
        "enabled",
        "control_username",
        "control_identity_file",
        "expected_timezone",
        "aliases",
    }
)

# 仅 data_dir 没有默认值。其余与规格第 8.1 节示例一致。
GATEWAY_DEFAULTS: dict[str, Any] = {
    "approval_ttl_seconds": 180,
    "stale_after_seconds": 180,
    "max_snapshot_age_seconds": 300,
    "ssh_connect_timeout_seconds": 10,
    "ssh_keepalive_seconds": 30,
    "ssh_idle_close_seconds": 120,
    "default_command_timeout_seconds": 15,
    "lock_wait_seconds": 30,
    "max_output_bytes": 65536,
    "max_command_chars": 256,
    "log_default_lines": 200,
    "log_max_lines": 500,
    "ssh_reads_per_minute": 8,
    "approval_refresh_per_minute": 6,
    "local_reads_per_minute": 60,
    "max_pending_requests": 10,
    "approval_listen": "127.0.0.1:8765",
    "audit_retain_days": 30,
    "control_retain_days": 30,
    "data_dir_max_bytes": 1073741824,
    "disk_free_min_bytes": 268435456,
    "repeated_error_log_interval_seconds": 300,
    "nonce_ttl_seconds": 300,
    "session_ttl_seconds": 43200,
}

# 允许 0 的整数键（磁盘剩余预留为 0 表示不因磁盘剩余空间触发回收）。
NONNEGATIVE_INT_KEYS = frozenset({"disk_free_min_bytes"})


def _require_int(raw: Any, field: str, *, minimum: int = 1) -> int:
    if type(raw) is bool or type(raw) is not int:
        raise ConfigError(f"{field} 必须是整数，不做类型强制转换")
    if raw < minimum:
        raise ConfigError(f"{field} 必须是大于等于 {minimum} 的整数")
    return raw


def _require_bool(raw: Any, field: str) -> bool:
    if type(raw) is not bool:
        raise ConfigError(f"{field} 必须是布尔值 true 或 false，不做类型强制转换")
    return raw


def _require_str(raw: Any, field: str, *, allow_empty: bool = False) -> str:
    if type(raw) is not str:
        raise ConfigError(f"{field} 必须是字符串")
    if not allow_empty and not raw.strip():
        raise ConfigError(f"{field} 不能为空")
    return raw


def _contains_control_char(text: str) -> bool:
    """任一字符 Unicode 类别为 Cc 则视为控制字符（规格第 8.2 节）。"""

    return any(unicodedata.category(ch) == "Cc" for ch in text)


def _require_device_name(raw: Any, field: str) -> str:
    """校验主 alias 或 aliases 元素：必须是非空字符串，无首尾空白，无 Cc 控制字符。"""

    if type(raw) is not str:
        raise ConfigError(f"{field} 必须是字符串")
    if not raw:
        raise ConfigError(f"{field} 不能为空")
    if raw != raw.strip():
        raise ConfigError(f"{field} 不得含首尾空白")
    if _contains_control_char(raw):
        raise ConfigError(f"{field} 不得含控制字符")
    return raw


def device_name_index(devices: tuple["DeviceConfig", ...]) -> dict[str, "DeviceConfig"]:
    """按主 alias 与 aliases 精确查表；命中后调用方应一律使用返回设备的主 alias。"""

    index: dict[str, DeviceConfig] = {}
    for device in devices:
        index[device.alias] = device
        for name in device.aliases:
            index[name] = device
    return index


def split_approval_listen(value: str) -> tuple[str, int]:
    """把 approval_listen 拆成环回主机与端口。"""

    host: str
    port_s: str
    if value.startswith("["):
        end = value.find("]")
        if end < 0 or end + 1 >= len(value) or value[end + 1] != ":":
            raise ConfigError("approval_listen 必须是环回地址:端口")
        host = value[1:end]
        port_s = value[end + 2 :]
    else:
        if value.count(":") != 1:
            raise ConfigError("approval_listen 必须是环回地址:端口")
        host, port_s = value.split(":")
    try:
        port = int(port_s, 10)
    except ValueError as exc:
        raise ConfigError("approval_listen 的端口必须是整数") from exc
    if port < 1 or port > 65535:
        raise ConfigError("approval_listen 的端口超出范围")
    if not _is_loopback_host(host):
        raise ConfigError("approval_listen 不是环回地址，拒绝启动")
    return host, port


def _parse_approval_listen(value: str) -> None:
    """approval_listen 必须是环回地址加端口。不为 MCP 提供监听地址。"""

    split_approval_listen(value)


def _is_loopback_host(host: str) -> bool:
    if host in {"127.0.0.1", "::1", "localhost"}:
        return True
    parts = host.split(".")
    if len(parts) == 4:
        try:
            nums = [int(p, 10) for p in parts]
        except ValueError:
            return False
        if nums[0] == 127 and all(0 <= n <= 255 for n in nums):
            return True
    return False


@dataclass(frozen=True)
class GatewayConfig:
    """网关全局配置，对应配置目录中的 gateway.yaml。"""

    data_dir: str
    """运行数据目录。必填，无默认值。必须是工作区外的绝对路径。单位：路径。"""

    approval_ttl_seconds: int
    """待审单无人审核时的过期时长。缺省 180。单位：秒。"""

    stale_after_seconds: int
    """当前状态短缓存开始标记为 stale 的年龄（D10）。缺省 180。仅针对按需 status 成功后的快照。单位：秒。
    @brief 短缓存开始标记 stale 的年龄
    @unit 秒
    @default 180
    @constraint 正整数；须满足 max_snapshot_age_seconds > stale_after_seconds
    """

    max_snapshot_age_seconds: int
    """超过该年龄的短缓存快照不再作为现场返回（stale_data）。缺省 300。必须大于 stale_after_seconds。单位：秒。
    @brief 短缓存最大可用年龄
    @unit 秒
    @default 300
    @constraint 必须大于 stale_after_seconds
    """

    ssh_connect_timeout_seconds: int
    """SSH 连接超时。单位：秒。"""

    ssh_keepalive_seconds: int
    """SSH keepalive 间隔。单位：秒。"""

    ssh_idle_close_seconds: int
    """SSH 长连接空闲多久后关闭。单位：秒。"""

    default_command_timeout_seconds: int
    """操作未声明 timeout_seconds 时的默认命令超时。单位：秒。"""

    lock_wait_seconds: int
    """控制等待设备锁的最长时间。必须 >= 连接超时加所有 SSH 读操作中最大的 timeout_seconds。单位：秒。"""

    max_output_bytes: int
    """单次设备输出的字节上限。单位：字节。"""

    max_command_chars: int
    """渲染后命令文本的最大字符数。单位：字符。"""

    log_default_lines: int
    """调用省略 lines 且 profile 未给 default 时使用的日志行数。不得大于 log_max_lines。单位：行。"""

    log_max_lines: int
    """日志行数的全局硬顶。profile 中日志参数的 max 与 default 都不得大于它。单位：行。"""

    ssh_reads_per_minute: int
    """AI 发起 SSH 读的每设备每分钟上限。单位：次/分钟。"""

    approval_refresh_per_minute: int
    """审批页刷新的每设备每分钟上限。不占用 AI 读额度。单位：次/分钟。"""

    local_reads_per_minute: int
    """本地读的每设备每分钟上限。单位：次/分钟。"""

    max_pending_requests: int
    """全局处于 pending 的控制单数量上限。单位：张。"""

    approval_listen: str
    """审批 HTTP 入口的监听地址，必须是环回地址。不为 MCP 提供监听地址。单位：host:port。"""

    audit_retain_days: int
    """审计日文件与运行日志的保留期。单位：天。"""

    control_retain_days: int
    """已结束控制单的保留期。未结束单据不得因保留期或容量回收而删除。缺省 30。单位：天。"""

    data_dir_max_bytes: int
    """数据目录硬上限。只统计规格第 7 节列出的数据库、WAL、SHM、运行日志和审计文件。缺省 1073741824（1 GiB）。必须是正整数。回收起点为 floor(本值 * 80 / 100)。单位：字节。"""

    disk_free_min_bytes: int
    """数据目录所在文件系统剩余空间低于此值时也按超限处理。缺省 268435456（256 MiB）。必须是非负整数。0 表示不因磁盘剩余空间触发回收。单位：字节。"""

    repeated_error_log_interval_seconds: int
    """相同设备、相同原因的重复按需状态读/审批补读失败，首次必须记录；之后至少间隔该秒数才再写一次审计和运行日志。再写时带 suppressed_count。缺省 300。单位：秒。"""

    nonce_ttl_seconds: int
    """审批 nonce 的有效期。单位：秒。"""

    session_ttl_seconds: int
    """审批会话 cookie 的有效期。进程退出即失效。单位：秒。"""


@dataclass(frozen=True)
class DeviceConfig:
    """一台设备的连接配置，对应 devices.yaml 中的一项。"""

    alias: str
    """AI 使用的唯一主设备名。工具不接受临时 IP。可通过 aliases 登记别称。"""

    host: str
    """设备地址。不得出现在工具返回里。单位：主机名或地址。"""

    port: int
    """SSH 端口。单位：端口号。"""

    username: str
    """设备专用账号。网关不使用 root。不得出现在工具返回里。"""

    identity_file: str
    """只读私钥的绝对路径，必须在工作区外。不进仓库，不进 gateway.yaml。不读取内容。单位：路径。"""

    host_key_fingerprint: str
    """期望的主机密钥指纹。不匹配则拒绝连接。不得出现在工具返回里。"""

    profile: str
    """使用的设备 profile 名称。"""

    enabled: bool
    """为 false 时不参与按需读/控制，工具调用直接拒绝。"""

    control_username: str | None = None
    """批准后执行控制命令所用的专用账号。与只读账号分开。profile 含控制操作时必填。不得出现在工具返回里。"""

    control_identity_file: str | None = None
    """控制私钥的绝对路径，必须在工作区外，且不得与只读私钥相同。不进仓库，不进 gateway.yaml。不读取内容。单位：路径。"""

    expected_timezone: str | None = None
    """这台设备应当使用的 IANA 时区名（可选）。省略不默认任何时区。写了但不是合法 IANA 名则启动失败。只作时区核对对照值，不进入命令。"""

    aliases: tuple[str, ...] = ()
    """同一台设备的其他常用识别名（可选）。省略或空元组视同未登记。不自动暴露 port；仅人工写入的名字对 AI 可见。不进入 SSH 命令。"""


def load_yaml_file(path: Path) -> Any:
    if not path.is_file():
        raise ConfigError(f"缺少配置文件：{path.name}")
    try:
        with path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise ConfigError(f"无法解析 {path.name}") from exc


def parse_gateway_yaml(raw: Any) -> GatewayConfig:
    """解析并校验 gateway.yaml 对象（不含需要 profile 才能完成的 lock_wait 不等式）。"""

    if not isinstance(raw, dict):
        raise ConfigError("gateway.yaml 必须是一个对象")

    keys = set(raw.keys())
    forbidden = keys & FORBIDDEN_GATEWAY_KEYS
    if forbidden:
        names = ", ".join(sorted(forbidden))
        raise ConfigError(f"gateway.yaml 不得包含禁止字段：{names}")
    unknown = keys - GATEWAY_ALLOWED_KEYS
    if unknown:
        names = ", ".join(sorted(str(k) for k in unknown))
        raise ConfigError(f"gateway.yaml 含有未知字段：{names}")

    if "data_dir" not in raw:
        raise ConfigError("data_dir 必填，无默认值，必须是绝对路径")
    data_dir = require_absolute_outside_workspace(_require_str(raw["data_dir"], "data_dir"), "data_dir")

    values: dict[str, Any] = dict(GATEWAY_DEFAULTS)
    for key in GATEWAY_ALLOWED_KEYS:
        if key == "data_dir" or key not in raw:
            continue
        if key == "approval_listen":
            values[key] = _require_str(raw[key], key)
        elif key in NONNEGATIVE_INT_KEYS:
            values[key] = _require_int(raw[key], key, minimum=0)
        else:
            values[key] = _require_int(raw[key], key, minimum=1)

    _parse_approval_listen(values["approval_listen"])

    # 0.4.9：删除 stale_after >= 3 * poll_interval；仅保留 max_snapshot_age > stale_after。
    if values["max_snapshot_age_seconds"] <= values["stale_after_seconds"]:
        raise ConfigError("max_snapshot_age_seconds 必须大于 stale_after_seconds")
    if values["log_default_lines"] > values["log_max_lines"]:
        raise ConfigError("log_default_lines 不得大于 log_max_lines")

    return GatewayConfig(data_dir=data_dir, **values)


def parse_devices_yaml(raw: Any) -> tuple[DeviceConfig, ...]:
    """解析并校验 devices.yaml。"""

    if not isinstance(raw, dict):
        raise ConfigError("devices.yaml 必须是一个对象")
    unknown_top = set(raw.keys()) - {"devices"}
    if unknown_top:
        names = ", ".join(sorted(str(k) for k in unknown_top))
        raise ConfigError(f"devices.yaml 含有未知字段：{names}")
    items = raw.get("devices")
    if not isinstance(items, list) or not items:
        raise ConfigError("devices.yaml 必须包含非空的 devices 列表")

    devices: list[DeviceConfig] = []
    seen_names: dict[str, str] = {}
    for index, item in enumerate(items):
        prefix = f"devices[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{prefix} 必须是一个对象")
        unknown = set(item.keys()) - DEVICE_ALLOWED_KEYS
        if unknown:
            names = ", ".join(sorted(str(k) for k in unknown))
            raise ConfigError(f"{prefix} 含有未知字段：{names}")
        for required in (
            "alias",
            "host",
            "username",
            "identity_file",
            "host_key_fingerprint",
            "profile",
        ):
            if required not in item:
                raise ConfigError(f"{prefix}.{required} 必填")

        alias = _require_device_name(item["alias"], f"{prefix}.alias")
        aliases: tuple[str, ...] = ()
        if "aliases" in item:
            raw_aliases = item["aliases"]
            if type(raw_aliases) is not list:
                raise ConfigError(f"{prefix}.aliases 必须是列表")
            parsed_aliases: list[str] = []
            for j, elem in enumerate(raw_aliases):
                parsed_aliases.append(_require_device_name(elem, f"{prefix}.aliases[{j}]"))
            aliases = tuple(parsed_aliases)

        for name, where in ((alias, f"{prefix}.alias"), *((a, f"{prefix}.aliases") for a in aliases)):
            if name in seen_names:
                raise ConfigError(
                    f"设备名称重复：{where} 与 {seen_names[name]} 都使用了相同名称"
                )
            seen_names[name] = where

        host = _require_str(item["host"], f"{prefix}.host")
        port = _require_int(item["port"], f"{prefix}.port", minimum=1) if "port" in item else 22
        if port > 65535:
            raise ConfigError(f"{prefix}.port 超出范围")
        username = _require_str(item["username"], f"{prefix}.username")
        if username.casefold() == "root":
            raise ConfigError("网关不使用 root 账号")
        identity_file = require_absolute_outside_workspace(
            _require_str(item["identity_file"], f"{prefix}.identity_file"),
            "identity_file",
        )
        identity_file_is_readable_path(identity_file)
        control_username, control_identity_file = _parse_control_identity(
            item, prefix, username, identity_file
        )
        fingerprint = _require_str(item["host_key_fingerprint"], f"{prefix}.host_key_fingerprint")
        profile = _require_str(item["profile"], f"{prefix}.profile")
        enabled = _require_bool(item["enabled"], f"{prefix}.enabled") if "enabled" in item else True
        expected_timezone: str | None = None
        if "expected_timezone" in item:
            expected_timezone = _require_str(item["expected_timezone"], f"{prefix}.expected_timezone")
            if not is_valid_iana_timezone(expected_timezone):
                raise ConfigError(f"{prefix}.expected_timezone 必须是合法的 IANA 时区名")
        devices.append(
            DeviceConfig(
                alias=alias,
                host=host,
                port=port,
                username=username,
                identity_file=identity_file,
                host_key_fingerprint=fingerprint,
                profile=profile,
                enabled=enabled,
                control_username=control_username,
                control_identity_file=control_identity_file,
                expected_timezone=expected_timezone,
                aliases=aliases,
            )
        )
    return tuple(devices)


def _parse_control_identity(
    item: dict[str, Any],
    prefix: str,
    username: str,
    identity_file: str,
) -> tuple[str | None, str | None]:
    """解析可选的控制账号与密钥。两个字段必须同时出现或同时省略。

    不得使用 root，不得与只读账号或只读密钥路径相同。
    是否因 profile 含控制操作而必填，由加载完整配置时再检查。
    """

    has_user = "control_username" in item
    has_key = "control_identity_file" in item
    if has_user != has_key:
        raise ConfigError("control_username 与 control_identity_file 必须同时配置")
    if not has_user:
        return None, None
    control_username = _require_str(item["control_username"], f"{prefix}.control_username")
    if control_username.casefold() == "root":
        raise ConfigError("网关不使用 root 账号")
    if control_username == username:
        raise ConfigError("控制账号必须与只读账号不同")
    control_identity_file = require_absolute_outside_workspace(
        _require_str(item["control_identity_file"], f"{prefix}.control_identity_file"),
        "control_identity_file",
    )
    if control_identity_file == identity_file:
        raise ConfigError("控制密钥不得与只读密钥相同")
    identity_file_is_readable_path(control_identity_file, field="control_identity_file")
    return control_username, control_identity_file


def resolve_config_dir(config_dir: str | os.PathLike[str] | None) -> Path:
    """校验启动参数 --config-dir：必填、绝对路径、工作区外。"""

    if config_dir is None or (isinstance(config_dir, str) and not str(config_dir).strip()):
        raise ConfigError("缺少启动参数 --config-dir")
    text = os.fspath(config_dir).strip()
    require_absolute_outside_workspace(text, "--config-dir")
    path = Path(text)
    if not path.is_absolute():
        # Windows 盘符路径在 POSIX 上不是本机绝对路径，无法作为本机配置目录打开。
        raise ConfigError("--config-dir 在当前系统上必须是可打开的绝对路径")
    if not path.is_dir():
        raise ConfigError("--config-dir 必须指向已存在的目录")
    return path


def load_gateway_and_devices(config_dir: Path) -> tuple[GatewayConfig, tuple[DeviceConfig, ...]]:
    """从已校验的配置目录读取 gateway.yaml 与 devices.yaml。"""

    gateway = parse_gateway_yaml(load_yaml_file(config_dir / "gateway.yaml"))
    devices = parse_devices_yaml(load_yaml_file(config_dir / "devices.yaml"))
    return gateway, devices
