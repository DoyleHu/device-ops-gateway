"""操作目录与设备 profile（规格第 8.3、9 节）。

启动时校验保留名、参数类型、整数边界、占位符、模板字符集、
禁止清单，以及日志上限。本模块不发起网络连接。
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Mapping, Sequence

from gateway.config import DeviceConfig, GatewayConfig, load_yaml_file
from gateway.errors import ConfigError
from gateway.policy import evaluate_forbidden
from gateway.validate import (
    ENUM_VALUE_RE,
    check_template_charset,
    find_placeholders,
    static_template_text,
)

STATUS_ID = "status"
STATUS_HISTORY_ID = "status-history"
LOGS_HISTORY_ID = "logs-history"
# 规格第 10.3 节建议的时间上限：minutes.max 不得短于 43200；
# since_utc / until_utc 的 max 不得短到 30 天就溢出，建议至少 4102444800000。
LOGS_HISTORY_MINUTES_MAX_MIN = 43200
LOGS_HISTORY_UTC_MAX_MIN = 4102444800000
RESERVED_IDS = frozenset({STATUS_ID})  # 0.4.9：status-history 改为 profile 声明的 SSH 读，不再自动登记

READ_PARAM_TYPES = frozenset({"enum", "int", "bool", "gateway_filter"})
RETURN_LOGS_AFTER_TIMEZONE_ERROR = "return_logs_after_timezone_error"
CONTROL_PARAM_TYPES = frozenset({"enum", "int", "bool"})
COMMAND_PARAM_TYPES = frozenset({"enum", "int", "bool"})
FRESHNESS_VALUES = frozenset({"cache_or_live", "live_only"})
FORMAT_VALUES = frozenset({"json", "kv"})
KIND_VALUES = frozenset({"read", "control"})
SOURCE_VALUES = frozenset({"ssh", "local"})
MODE_VALUES = frozenset({"cli", "exec"})

PROFILE_ALLOWED_KEYS = frozenset({"name", "operations"})
OPERATION_ALLOWED_KEYS = frozenset(
    {
        "id",
        "kind",
        "source",
        "summary",
        "mode",
        "command",
        "format",
        "freshness",
        "timeout_seconds",
        "params",
    }
)
PARAM_ALLOWED_KEYS = frozenset({"name", "type", "values", "min", "max", "default", "max_length"})


def _require_int(raw: Any, field: str) -> int:
    if type(raw) is bool or type(raw) is not int:
        raise ConfigError(f"{field} 必须是整数，不做类型强制转换")
    return raw


def _require_str(raw: Any, field: str) -> str:
    if type(raw) is not str or not raw.strip():
        raise ConfigError(f"{field} 必须是非空字符串")
    return raw


def _require_bool_default(raw: Any, field: str) -> bool:
    if type(raw) is not bool:
        raise ConfigError(f"{field} 必须是布尔值 true 或 false，不做类型强制转换")
    return raw


@dataclass(frozen=True)
class ParamSpec:
    """操作参数声明。"""

    name: str
    """参数名。会进入命令的参数必须在模板中有对应占位符。"""

    type: str
    """参数类型：读操作为 enum / int / bool / gateway_filter；控制操作为 enum / int / bool。"""

    values: tuple[str, ...] | None = None
    """enum 的合法取值。必须匹配 ^[A-Za-z0-9._:-]{1,64}$ 并过禁止清单。"""

    min: int | None = None
    """int 的下限（含）。每一个 int 都必须同时声明 min 和 max。单位：与参数本身相同。"""

    max: int | None = None
    """int 的上限（含）。单位：与参数本身相同。"""

    default: Any = None
    """可选默认值。类型必须与声明一致，JSON 不做强制转换。"""

    has_default: bool = False
    """是否在 profile 中声明了 default。"""

    max_length: int | None = None
    """gateway_filter 的最大长度。单位：字符。该参数不进入命令。"""

    enters: bool = True
    """是否进入命令模板。gateway_filter 为假；logs-history 的 minutes 与 return_logs_after_timezone_error 为假；读操作 bool 仅在模板有占位符时为真。"""

    def enters_command(self) -> bool:
        return self.enters


@dataclass(frozen=True)
class Operation:
    """目录中的一条已登记操作。"""

    id: str
    """操作标识。status 仍为保留名；status-history 须在 profile 声明，不再由网关自动登记。"""

    kind: str
    """read 或 control。"""

    source: str
    """ssh 或 local。profile 中声明的操作必须是 ssh；status-history 也须声明为 ssh，不再由网关登记为 local。"""

    summary: str
    """给调用方看的摘要。不返回命令模板。"""

    mode: str | None
    """cli 或 exec。本地读操作没有 mode。"""

    command: str | tuple[str, ...] | None
    """cli 为字符串模板，或 status-history 的互斥模板元组；exec 为 argv 元素列表。"""

    format: str | None
    """status 的原文格式：json 或 kv。"""

    freshness: str | None
    """cache_or_live 或 live_only。status-history 必须为 live_only。"""

    timeout_seconds: int | None
    """该操作的命令超时。单位：秒。未声明时在需要处使用 default_command_timeout_seconds。"""

    params: tuple[ParamSpec, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Profile:
    """一类 CLI 的操作清单。"""

    name: str
    """profile 名称，供 devices.yaml 引用。"""

    operations: tuple[Operation, ...]

    def operation(self, operation_id: str) -> Operation | None:
        for item in self.operations:
            if item.id == operation_id:
                return item
        return None


@dataclass(frozen=True)
class LoadedConfig:
    """一次成功的配置加载结果。不包含密钥内容。"""

    config_dir: Path
    """启动参数 --config-dir 指向的绝对路径。"""

    gateway: GatewayConfig
    devices: tuple[DeviceConfig, ...]
    profiles: dict[str, Profile]

    def resolve_device(self, name: str) -> DeviceConfig | None:
        """按主 alias 或 aliases 精确查找设备；未命中返回 None。"""

        from gateway.config import device_name_index

        return device_name_index(self.devices).get(name)


def _reject_if_forbidden(text: str, field: str) -> None:
    hit = evaluate_forbidden(text)
    if hit.rejected:
        raise ConfigError(f"{field} 命中禁止清单")


def _parse_param(raw: Any, *, kind: str, prefix: str) -> ParamSpec:
    if not isinstance(raw, dict):
        raise ConfigError(f"{prefix} 必须是一个对象")
    unknown = set(raw.keys()) - PARAM_ALLOWED_KEYS
    if unknown:
        names = ", ".join(sorted(str(k) for k in unknown))
        raise ConfigError(f"{prefix} 含有未知字段：{names}")
    name = _require_str(raw.get("name"), f"{prefix}.name")
    typ = _require_str(raw.get("type"), f"{prefix}.type")
    allowed_types = READ_PARAM_TYPES if kind == "read" else CONTROL_PARAM_TYPES
    if typ not in allowed_types:
        if kind == "control" and typ not in CONTROL_PARAM_TYPES:
            raise ConfigError(f"{prefix} 控制参数只允许 enum、int、bool")
        raise ConfigError(f"{prefix} 读参数只允许 enum、int、bool、gateway_filter")
    if typ == "gateway_filter" and kind == "control":
        raise ConfigError(f"{prefix} 控制操作上不得出现 gateway_filter")

    values: tuple[str, ...] | None = None
    min_v: int | None = None
    max_v: int | None = None
    max_length: int | None = None
    default = None
    has_default = "default" in raw

    if typ == "int":
        if "min" not in raw or "max" not in raw:
            raise ConfigError(f"{prefix} 的整数参数必须同时声明 min 和 max")
        min_v = _require_int(raw["min"], f"{prefix}.min")
        max_v = _require_int(raw["max"], f"{prefix}.max")
        if min_v > max_v:
            raise ConfigError(f"{prefix} 的 min 不得大于 max")
        if has_default:
            default = raw["default"]
            if type(default) is bool or type(default) is not int:
                raise ConfigError(f"{prefix}.default 必须是整数，true/false 不能当作整数")
            if default < min_v or default > max_v:
                raise ConfigError(f"{prefix}.default 超出 min/max")
        unexpected = set(raw.keys()) & {"values", "max_length"}
        if unexpected:
            raise ConfigError(f"{prefix} 的 int 参数不得声明 {', '.join(sorted(unexpected))}")

    elif typ == "enum":
        raw_values = raw.get("values")
        if not isinstance(raw_values, list) or not raw_values:
            raise ConfigError(f"{prefix} 的枚举必须提供非空 values")
        parsed: list[str] = []
        for i, item in enumerate(raw_values):
            if type(item) is not str:
                raise ConfigError(f"{prefix}.values[{i}] 必须是字符串")
            if not ENUM_VALUE_RE.match(item):
                raise ConfigError(f"{prefix}.values[{i}] 不符合枚举取值格式")
            _reject_if_forbidden(item, f"{prefix}.values[{i}]")
            parsed.append(item)
        values = tuple(parsed)
        if has_default:
            default = raw["default"]
            if type(default) is not str or default not in values:
                raise ConfigError(f"{prefix}.default 必须是 values 中的一项")
        unexpected = set(raw.keys()) & {"min", "max", "max_length"}
        if unexpected:
            raise ConfigError(f"{prefix} 的 enum 参数不得声明 {', '.join(sorted(unexpected))}")

    elif typ == "bool":
        if has_default:
            default = _require_bool_default(raw["default"], f"{prefix}.default")
        unexpected = set(raw.keys()) & {"values", "min", "max", "max_length"}
        if unexpected:
            raise ConfigError(f"{prefix} 的 bool 参数不得声明 {', '.join(sorted(unexpected))}")

    elif typ == "gateway_filter":
        if "max_length" not in raw:
            raise ConfigError(f"{prefix} 的 gateway_filter 必须声明 max_length")
        max_length = _require_int(raw["max_length"], f"{prefix}.max_length")
        if max_length < 1:
            raise ConfigError(f"{prefix}.max_length 必须是正整数")
        if has_default:
            default = raw["default"]
            if type(default) is not str:
                raise ConfigError(f"{prefix}.default 必须是字符串")
            if len(default) > max_length:
                raise ConfigError(f"{prefix}.default 超过 max_length")
        unexpected = set(raw.keys()) & {"values", "min", "max"}
        if unexpected:
            raise ConfigError(f"{prefix} 的 gateway_filter 不得声明 {', '.join(sorted(unexpected))}")

    return ParamSpec(
        name=name,
        type=typ,
        values=values,
        min=min_v,
        max=max_v,
        default=default,
        has_default=has_default,
        max_length=max_length,
        enters=typ in COMMAND_PARAM_TYPES,
    )


def _command_templates(command: str | tuple[str, ...]) -> tuple[str, ...]:
    if isinstance(command, str):
        return (command,)
    return command


def _parse_operation(raw: Any, *, prefix: str) -> Operation:
    if not isinstance(raw, dict):
        raise ConfigError(f"{prefix} 必须是一个对象")
    unknown = set(raw.keys()) - OPERATION_ALLOWED_KEYS
    if unknown:
        names = ", ".join(sorted(str(k) for k in unknown))
        raise ConfigError(f"{prefix} 含有未知字段：{names}")

    op_id = _require_str(raw.get("id"), f"{prefix}.id")
    kind = _require_str(raw.get("kind"), f"{prefix}.kind")
    if kind not in KIND_VALUES:
        raise ConfigError(f"{prefix}.kind 必须是 read 或 control")
    source = _require_str(raw.get("source"), f"{prefix}.source")
    if source not in SOURCE_VALUES:
        raise ConfigError(f"{prefix}.source 必须是 ssh 或 local")
    if source != "ssh":
        raise ConfigError(f"{prefix} 在 profile 中声明的操作 source 必须是 ssh")
    summary = _require_str(raw.get("summary"), f"{prefix}.summary")
    mode = _require_str(raw.get("mode"), f"{prefix}.mode")
    if mode not in MODE_VALUES:
        raise ConfigError(f"{prefix}.mode 必须是 cli 或 exec")
    if "command" not in raw:
        raise ConfigError(f"{prefix}.command 必填")
    raw_command = raw["command"]
    command: str | tuple[str, ...]
    if mode == "cli":
        if type(raw_command) is str:
            command = raw_command
        elif (
            op_id == STATUS_HISTORY_ID
            and isinstance(raw_command, list)
            and raw_command
            and all(type(el) is str and el.strip() for el in raw_command)
        ):
            # 0.4.9 目录约定：status-history 可用字符串列表登记互斥的时间窗/单点模板。
            command = tuple(raw_command)
        else:
            raise ConfigError(
                f"{prefix}.command 在 mode: cli 时必须是字符串；"
                "仅 status-history 可用非空字符串列表登记互斥模板"
            )
    else:
        if not isinstance(raw_command, list) or not raw_command:
            raise ConfigError(f"{prefix}.command 在 mode: exec 时必须是非空的 argv 列表")
        if any(type(el) is not str for el in raw_command):
            raise ConfigError(f"{prefix}.command 的每个 argv 元素必须是字符串")
        command = tuple(raw_command)

    fmt = raw.get("format")
    freshness = raw.get("freshness")
    timeout = raw.get("timeout_seconds")

    if op_id == STATUS_ID:
        if kind != "read" or source != "ssh":
            raise ConfigError(f"{prefix} 保留名 status 必须是 kind: read 且 source: ssh")
        if type(fmt) is not str or fmt not in FORMAT_VALUES:
            raise ConfigError(f"{prefix}.format 必须是 json 或 kv")
        if type(freshness) is not str or freshness not in FRESHNESS_VALUES:
            raise ConfigError(f"{prefix}.freshness 必须是 cache_or_live 或 live_only")
    else:
        if fmt is not None:
            raise ConfigError(f"{prefix} 只有 status 可以声明 format")
        fmt = None
        if kind == "read":
            if type(freshness) is not str or freshness not in FRESHNESS_VALUES:
                raise ConfigError(f"{prefix}.freshness 必须是 cache_or_live 或 live_only")
        elif freshness is not None:
            raise ConfigError(f"{prefix} 控制操作不得声明 freshness")
        else:
            freshness = None

    timeout_seconds: int | None
    if timeout is None:
        timeout_seconds = None
    else:
        timeout_seconds = _require_int(timeout, f"{prefix}.timeout_seconds")
        if timeout_seconds < 1:
            raise ConfigError(f"{prefix}.timeout_seconds 必须是正整数")

    raw_params = raw.get("params", [])
    if raw_params is None:
        raw_params = []
    if not isinstance(raw_params, list):
        raise ConfigError(f"{prefix}.params 必须是列表")
    params: list[ParamSpec] = []
    seen_names: set[str] = set()
    for i, item in enumerate(raw_params):
        spec = _parse_param(item, kind=kind, prefix=f"{prefix}.params[{i}]")
        if spec.name in seen_names:
            raise ConfigError(f"{prefix} 参数名重复：{spec.name}")
        seen_names.add(spec.name)
        params.append(spec)

    if op_id == LOGS_HISTORY_ID:
        if kind != "read":
            raise ConfigError(f"{prefix} 的 logs-history 必须 kind: read")
        if freshness != "live_only":
            raise ConfigError(f"{prefix} 的 logs-history 必须 freshness: live_only")
        by_name = {item.name: item for item in params}
        for required in ("minutes", "since_utc", "until_utc"):
            item = by_name.get(required)
            if item is None or item.type != "int":
                raise ConfigError(f"{prefix} 的 logs-history 必须声明整数参数 {required}，并写明 min 和 max")
            if item.has_default:
                raise ConfigError(f"{prefix} 的 {required} 不得声明 default；省略不能当成 0")
            if item.max is None:
                raise ConfigError(f"{prefix} 的 logs-history 必须声明整数参数 {required}，并写明 min 和 max")
        minutes_item = by_name["minutes"]
        if minutes_item.max < LOGS_HISTORY_MINUTES_MAX_MIN:
            raise ConfigError(
                f"{prefix} 的 minutes.max 不得短于 {LOGS_HISTORY_MINUTES_MAX_MIN}（规格第 10.3 节）"
            )
        for required in ("since_utc", "until_utc"):
            item = by_name[required]
            if item.max < LOGS_HISTORY_UTC_MAX_MIN:
                raise ConfigError(
                    f"{prefix} 的 {required}.max 不得短于 {LOGS_HISTORY_UTC_MAX_MIN}（规格第 10.3 节，避免短到 30 天就溢出）"
                )
        adjusted: list[ParamSpec] = []
        for item in params:
            if item.name == "minutes":
                adjusted.append(replace(item, enters=False))
            elif item.name == RETURN_LOGS_AFTER_TIMEZONE_ERROR:
                if item.type != "bool":
                    raise ConfigError(
                        f"{prefix} 的 {RETURN_LOGS_AFTER_TIMEZONE_ERROR} 必须是 bool"
                    )
                adjusted.append(replace(item, enters=False))
            else:
                adjusted.append(item)
        params = adjusted
        # return_logs_after_timezone_error 不得出现在模板占位符里
        for piece in _command_templates(command):
            if RETURN_LOGS_AFTER_TIMEZONE_ERROR in find_placeholders(piece):
                raise ConfigError(
                    f"{prefix} 的 {RETURN_LOGS_AFTER_TIMEZONE_ERROR} 不得出现在命令模板占位符里"
                )

    if op_id == STATUS_HISTORY_ID:
        if kind != "read":
            raise ConfigError(f"{prefix} 的 status-history 必须 kind: read")
        if freshness != "live_only":
            raise ConfigError(f"{prefix} 的 status-history 必须 freshness: live_only")
        by_name = {item.name: item for item in params}
        for required in ("minutes", "since_utc", "until_utc", "lines"):
            item = by_name.get(required)
            if item is None or item.type != "int":
                raise ConfigError(f"{prefix} 的 status-history 必须声明整数参数 {required}，并写明 min 和 max")
            if required != "lines" and item.has_default:
                raise ConfigError(f"{prefix} 的 {required} 不得声明 default；省略不能当成 0")
            if item.max is None or item.min is None:
                raise ConfigError(f"{prefix} 的 status-history 必须声明整数参数 {required}，并写明 min 和 max")
        minutes_item = by_name["minutes"]
        if minutes_item.max < LOGS_HISTORY_MINUTES_MAX_MIN:
            raise ConfigError(
                f"{prefix} 的 minutes.max 不得短于 {LOGS_HISTORY_MINUTES_MAX_MIN}（规格第 10.3 节）"
            )
        for required in ("since_utc", "until_utc"):
            item = by_name[required]
            if item.max < LOGS_HISTORY_UTC_MAX_MIN:
                raise ConfigError(
                    f"{prefix} 的 {required}.max 不得短于 {LOGS_HISTORY_UTC_MAX_MIN}（规格第 10.3 节）"
                )
        at_item = by_name.get("at_ms")
        if at_item is not None:
            if at_item.type != "int" or at_item.min is None or at_item.max is None:
                raise ConfigError(f"{prefix} 的 at_ms 必须是带 min/max 的整数")
            if at_item.has_default:
                raise ConfigError(f"{prefix} 的 at_ms 不得声明 default；省略不能当成 0")
            if at_item.max < LOGS_HISTORY_UTC_MAX_MIN:
                raise ConfigError(
                    f"{prefix} 的 at_ms.max 不得短于 {LOGS_HISTORY_UTC_MAX_MIN}（规格第 10.3 节）"
                )
        # minutes / at_ms 不进入命令；时间窗占位符与单点占位符按模板分别校验。
        adjusted = []
        for item in params:
            if item.name in {"minutes", "at_ms"}:
                adjusted.append(replace(item, enters=False))
            else:
                adjusted.append(item)
        params = adjusted
        templates = _command_templates(command)
        for piece in templates:
            placeholders = set(find_placeholders(piece))
            if placeholders == {"since_utc", "until_utc", "lines"}:
                continue
            if placeholders == {"at_ms"}:
                if at_item is None:
                    raise ConfigError(f"{prefix} 声明了单点模板但缺少 at_ms 参数")
                continue
            raise ConfigError(
                f"{prefix} 的 status-history 模板占位符必须是时间窗 "
                "{since_utc,until_utc,lines} 或单点 {at_ms}"
            )
        # 跳过下方通用占位符一一对应检查：互斥模板各自对应不同进入参数子集。
        for piece in templates:
            charset_reason = check_template_charset(piece, mode=mode)
            if charset_reason:
                raise ConfigError(f"{prefix} 的命令模板字符不在允许集合内")
            _reject_if_forbidden(static_template_text(piece), f"{prefix} 的命令模板")
        _reject_if_forbidden(op_id, f"{prefix}.id")
        _reject_if_forbidden(summary, f"{prefix}.summary")
        return Operation(
            id=op_id,
            kind=kind,
            source=source,
            summary=summary,
            mode=mode,
            command=command,
            format=None,
            freshness=freshness if isinstance(freshness, str) else None,
            timeout_seconds=timeout_seconds,
            params=tuple(params),
        )

    # 读操作的 bool：只有模板写了占位符才进入命令；漏写占位符则静默不进入（规格已接受残差）。
    # return_logs_after_timezone_error 已在上方强制 enters=False。
    placeholders: list[str] = []
    for piece in _command_templates(command):
        placeholders.extend(find_placeholders(piece))
    if len(placeholders) != len(set(placeholders)):
        raise ConfigError(f"{prefix} 占位符不得重复")
    placeholder_set = set(placeholders)
    if kind == "read":
        adjusted_params: list[ParamSpec] = []
        for item in params:
            if (
                item.type == "bool"
                and item.name != RETURN_LOGS_AFTER_TIMEZONE_ERROR
                and item.enters_command()
                and item.name not in placeholder_set
            ):
                adjusted_params.append(replace(item, enters=False))
            else:
                adjusted_params.append(item)
        params = adjusted_params
    entering = [p.name for p in params if p.enters_command()]
    if set(placeholders) != set(entering):
        raise ConfigError(f"{prefix} 占位符必须和会进入命令的参数一一对应")

    for piece in _command_templates(command):
        charset_reason = check_template_charset(piece, mode=mode)
        if charset_reason:
            raise ConfigError(f"{prefix} 的命令模板字符不在允许集合内")
        _reject_if_forbidden(static_template_text(piece), f"{prefix} 的命令模板")
    if mode == "exec":
        joined = " ".join(static_template_text(piece) for piece in _command_templates(command))
        _reject_if_forbidden(joined, f"{prefix} 的命令模板")

    _reject_if_forbidden(op_id, f"{prefix}.id")
    _reject_if_forbidden(summary, f"{prefix}.summary")

    return Operation(
        id=op_id,
        kind=kind,
        source=source,
        summary=summary,
        mode=mode,
        command=command,
        format=fmt if isinstance(fmt, str) else None,
        freshness=freshness if isinstance(freshness, str) else None,
        timeout_seconds=timeout_seconds,
        params=tuple(params),
    )


def parse_profile(raw: Any, *, filename: str, gateway: GatewayConfig) -> Profile:
    if not isinstance(raw, dict):
        raise ConfigError(f"{filename} 必须是一个对象")
    unknown = set(raw.keys()) - PROFILE_ALLOWED_KEYS
    if unknown:
        names = ", ".join(sorted(str(k) for k in unknown))
        raise ConfigError(f"{filename} 含有未知字段：{names}")
    name = _require_str(raw.get("name"), f"{filename}.name")
    raw_ops = raw.get("operations")
    if not isinstance(raw_ops, list) or not raw_ops:
        raise ConfigError(f"{filename} 必须包含非空的 operations 列表")

    operations: list[Operation] = []
    seen: set[str] = set()
    status_count = 0
    for i, item in enumerate(raw_ops):
        op = _parse_operation(item, prefix=f"{filename}.operations[{i}]")
        if op.id in seen:
            raise ConfigError(f"{filename} 中操作 id 重复：{op.id}")
        seen.add(op.id)
        if op.id == STATUS_ID:
            status_count += 1
        operations.append(op)

    if status_count != 1:
        raise ConfigError(f"{filename} 必须有且只有一个 id: status、kind: read、source: ssh 的操作")

    _check_log_limits(operations, gateway, filename)
    # 0.4.9：不再自动登记本地 status-history；未在 profile 声明则 list_operations 无此项。
    return Profile(name=name, operations=tuple(operations))


def _check_log_limits(operations: Sequence[Operation], gateway: GatewayConfig, filename: str) -> None:
    """profile 里日志参数的 max 和 default 都不得大于 log_max_lines。"""

    for op in operations:
        for param in op.params:
            if param.name != "lines" or param.type != "int":
                continue
            if param.max is not None and param.max > gateway.log_max_lines:
                raise ConfigError(
                    f"{filename} 中操作 {op.id} 的 lines.max 不得大于 log_max_lines"
                )
            if param.has_default and type(param.default) is int and param.default > gateway.log_max_lines:
                raise ConfigError(
                    f"{filename} 中操作 {op.id} 的 lines.default 不得大于 log_max_lines"
                )


def _max_ssh_read_timeout(profiles: Mapping[str, Profile], gateway: GatewayConfig) -> int:
    """所有 SSH 读操作中最大的 timeout_seconds（未声明则用默认命令超时）。"""

    longest = 0
    for profile in profiles.values():
        for op in profile.operations:
            if op.kind != "read" or op.source != "ssh":
                continue
            timeout = op.timeout_seconds if op.timeout_seconds is not None else gateway.default_command_timeout_seconds
            if timeout > longest:
                longest = timeout
    if longest == 0:
        longest = gateway.default_command_timeout_seconds
    return longest


def validate_lock_wait(gateway: GatewayConfig, profiles: Mapping[str, Profile]) -> None:
    longest = _max_ssh_read_timeout(profiles, gateway)
    minimum = gateway.ssh_connect_timeout_seconds + longest
    if gateway.lock_wait_seconds < minimum:
        raise ConfigError(
            "lock_wait_seconds 必须大于或等于 ssh_connect_timeout_seconds 加上所有读操作里最大的 timeout_seconds"
        )


def load_profiles(config_dir: Path, gateway: GatewayConfig) -> dict[str, Profile]:
    profiles_dir = config_dir / "profiles"
    if not profiles_dir.is_dir():
        raise ConfigError("配置目录缺少 profiles 子目录")
    files = sorted(p for p in profiles_dir.iterdir() if p.suffix in {".yaml", ".yml"} and p.is_file())
    if not files:
        raise ConfigError("profiles 目录中没有 profile 文件")
    profiles: dict[str, Profile] = {}
    for path in files:
        raw = load_yaml_file(path)
        profile = parse_profile(raw, filename=path.name, gateway=gateway)
        if profile.name in profiles:
            raise ConfigError("profile 名称重复")
        profiles[profile.name] = profile
    return profiles


def profile_has_control(profile: Profile) -> bool:
    """profile 是否声明了至少一条控制操作。"""

    return any(op.kind == "control" for op in profile.operations)


def require_control_identity(device: DeviceConfig, profile: Profile) -> None:
    """profile 含控制操作时，必须同时配置控制账号与控制密钥。

    纯只读 profile 可以省略这两个字段。若写了，解析阶段已要求成对出现。
    """

    has_control_creds = bool(device.control_username and device.control_identity_file)
    if profile_has_control(profile) and not has_control_creds:
        raise ConfigError(
            "设备的 profile 含控制操作，必须配置 control_username 与 control_identity_file"
        )


def load_config(
    config_dir: str | Path,
    *,
    workspace_root: str | Path | None = None,
    apply_workspace_root: bool = False,
) -> LoadedConfig:
    """加载完整配置契约：gateway.yaml、devices.yaml 与 profiles。

    成功则返回内存中的配置对象。不监听端口，不发起网络连接，
    不写入 data_dir，不读取密钥内容。本函数不启动轮询或 MCP，也不建立审批入口。

    路径校验要求工作区根已经配置（``--workspace-root`` 或
    ``GATEWAY_WORKSPACE_ROOT``）。通常由进程入口先调用
    ``configure_workspace_root``。未配置则拒绝加载。

    若 ``apply_workspace_root`` 为真，则按 ``workspace_root`` 设置工作区根
    （不读取环境变量）。``workspace_root`` 为 None 或空串时视为未提供，将拒绝启动。
    进程入口应先调用 ``configure_workspace_root``，再调用本函数且不要
    再传入 ``apply_workspace_root``，以免覆盖已解析的启动参数/环境变量。
    """

    from gateway.config import load_gateway_and_devices, resolve_config_dir
    from gateway.paths import configure_workspace_root

    if apply_workspace_root:
        configure_workspace_root(
            None if workspace_root is None else str(workspace_root),
            use_env=False,
        )

    resolved = resolve_config_dir(config_dir)
    gateway, devices = load_gateway_and_devices(resolved)
    profiles = load_profiles(resolved, gateway)
    validate_lock_wait(gateway, profiles)
    for device in devices:
        if device.profile not in profiles:
            raise ConfigError(f"设备引用了不存在的 profile")
        require_control_identity(device, profiles[device.profile])
    return LoadedConfig(
        config_dir=resolved,
        gateway=gateway,
        devices=devices,
        profiles=profiles,
    )
