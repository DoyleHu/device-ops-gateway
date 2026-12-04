"""命令渲染与参数校验（规格第 8.3、9.1 节）。

``prepare_command`` 是纯函数，含与 ``command_text`` 的逐字比较。
本模块不发起网络连接，不读取密钥内容。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from gateway.policy import evaluate_forbidden

# mode: cli 模板静态文本允许的字符：英文字母、数字、空格，以及 - _ . = : { }
ALLOWED_TEMPLATE_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 -_.=:{}"
)
# 渲染之后不得残留花括号
ALLOWED_RENDERED_CHARS = ALLOWED_TEMPLATE_CHARS - frozenset("{}")

PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
ENUM_VALUE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")

REASON_INVALID_CHARSET = "invalid_charset"
REASON_LEFTOVER_BRACES = "leftover_braces"
REASON_FORBIDDEN = "forbidden"
REASON_TOO_LONG = "too_long"
REASON_CONTROL_CHAR = "control_char"
REASON_COMMAND_MISMATCH = "command_mismatch"
REASON_INVALID_PARAMS = "invalid_params"
REASON_SPACE_IN_EXEC = "space_in_exec_element"


@dataclass(frozen=True)
class PrepareCommandResult:
    """``prepare_command`` 的纯函数结果。"""

    ok: bool
    """是否通过。"""

    command_text: str | None
    """通过时的渲染结果。失败时为空，避免把新串当作合法替代。"""

    reason: str
    """失败原因代码；成功时为空字符串。"""


def find_placeholders(template: str) -> list[str]:
    """按出现顺序列出模板中的占位符名，可含重复。"""

    return PLACEHOLDER_RE.findall(template)


def static_template_text(template: str) -> str:
    """去掉占位符后的模板静态文本，用于启动时扫描禁止清单。"""

    return PLACEHOLDER_RE.sub("", template)


def check_template_charset(template: str, *, mode: str = "cli") -> str:
    """检查模板（或单个 exec 元素）字符集。通过返回空字符串，否则返回原因。"""

    if any(ch not in ALLOWED_TEMPLATE_CHARS for ch in template):
        return REASON_INVALID_CHARSET
    if mode == "exec" and " " in template:
        return REASON_SPACE_IN_EXEC
    return ""


def render_int(value: int) -> str:
    """整数渲染为十进制，不含空格、正号和前导零（0 本身除外）。"""

    if type(value) is not int:
        raise TypeError("int 只接受 JSON 整数")
    return str(value)


def render_bool(value: bool) -> str:
    """布尔渲染为小写 true 或 false。"""

    if type(value) is not bool:
        raise TypeError("bool 只接受 JSON 的 true 和 false")
    return "true" if value else "false"


def render_bound_params(operation: Any, bound: Mapping[str, Any]) -> dict[str, str]:
    """把已校验参数渲染成命令模板占位符的字符串值。gateway_filter 不进入命令。"""

    rendered: dict[str, str] = {}
    for spec in operation.params:
        if not spec.enters_command():
            continue
        value = bound[spec.name]
        if spec.type == "int":
            rendered[spec.name] = render_int(value)
        elif spec.type == "bool":
            rendered[spec.name] = render_bool(value)
        else:
            rendered[spec.name] = str(value)
    return rendered


def is_json_int(value: Any) -> bool:
    """JSON 整数：Python 的精确 int，不包括 bool 与 float。"""

    return type(value) is int


def is_json_bool(value: Any) -> bool:
    """JSON 布尔：只接受 True / False，不接受 1 或 0。"""

    return type(value) is bool


def validate_int_value(value: Any, *, min_value: int, max_value: int) -> tuple[bool, str]:
    """校验单个整数参数。``true`` 不能当成整数。"""

    if not is_json_int(value):
        return False, REASON_INVALID_PARAMS
    if value < min_value or value > max_value:
        return False, REASON_INVALID_PARAMS
    return True, ""


def validate_bool_value(value: Any) -> tuple[bool, str]:
    if not is_json_bool(value):
        return False, REASON_INVALID_PARAMS
    return True, ""


def validate_enum_value(value: Any, values: Sequence[str]) -> tuple[bool, str]:
    if type(value) is not str:
        return False, REASON_INVALID_PARAMS
    if value not in values:
        return False, REASON_INVALID_PARAMS
    return True, ""


def validate_filter_value(value: Any, *, max_length: int) -> tuple[bool, str]:
    if type(value) is not str:
        return False, REASON_INVALID_PARAMS
    if len(value) > max_length:
        return False, REASON_INVALID_PARAMS
    if "\x00" in value:
        return False, REASON_INVALID_PARAMS
    return True, ""


def _check_rendered_string(text: str, *, max_command_chars: int, mode: str) -> str:
    if len(text) > max_command_chars:
        return REASON_TOO_LONG
    if any(ch in text for ch in ("\r", "\n", "\x00")):
        return REASON_CONTROL_CHAR
    if "{" in text or "}" in text:
        return REASON_LEFTOVER_BRACES
    if any(ch not in ALLOWED_RENDERED_CHARS for ch in text):
        return REASON_INVALID_CHARSET
    if mode == "exec" and " " in text:
        return REASON_SPACE_IN_EXEC
    hit = evaluate_forbidden(text)
    if hit.rejected:
        return REASON_FORBIDDEN
    return ""


def _render_cli(template: str, rendered_params: Mapping[str, str]) -> str:
    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in rendered_params:
            # 原样留下，由后续「不得残留裸的花括号」检查拒绝。
            return match.group(0)
        return rendered_params[name]

    return PLACEHOLDER_RE.sub(repl, template)


def prepare_command(
    template: str | Sequence[str],
    rendered_params: Mapping[str, str],
    *,
    mode: str = "cli",
    max_command_chars: int,
    saved_command_text: str | None = None,
) -> PrepareCommandResult:
    """渲染命令并做字符集、禁止清单检查；若给出 ``saved_command_text`` 则逐字比较。

    比较失败时返回 ``reason=command_mismatch``，``command_text`` 为空，
    不把新串当作合法替代。比较通过后再做字符集和禁止清单检查。
    """

    if mode == "cli":
        if not isinstance(template, str):
            return PrepareCommandResult(False, None, REASON_INVALID_PARAMS)
        rendered = _render_cli(template, rendered_params)
    elif mode == "exec":
        if isinstance(template, str) or not isinstance(template, Sequence):
            return PrepareCommandResult(False, None, REASON_INVALID_PARAMS)
        parts = [_render_cli(element, rendered_params) for element in template]
        rendered = " ".join(parts)
    else:
        return PrepareCommandResult(False, None, REASON_INVALID_PARAMS)

    if saved_command_text is not None:
        if rendered != saved_command_text:
            return PrepareCommandResult(False, None, REASON_COMMAND_MISMATCH)
        # 逐字相同之后，再用同一套规则检查。
        subject = saved_command_text
    else:
        subject = rendered

    if mode == "exec":
        elements = subject.split(" ") if subject else []
        # 无空格元素时 split 与 join 可逆；逐项检查后再检查整串
        for element in elements:
            reason = _check_rendered_string(
                element, max_command_chars=max_command_chars, mode="exec"
            )
            if reason:
                return PrepareCommandResult(False, None, reason)
        # 整串还要过禁止清单（多词项依赖空白分 token）
        hit = evaluate_forbidden(subject)
        if hit.rejected:
            return PrepareCommandResult(False, None, REASON_FORBIDDEN)
        if len(subject) > max_command_chars:
            return PrepareCommandResult(False, None, REASON_TOO_LONG)
    else:
        reason = _check_rendered_string(
            subject, max_command_chars=max_command_chars, mode="cli"
        )
        if reason:
            return PrepareCommandResult(False, None, reason)

    return PrepareCommandResult(True, subject, "")
