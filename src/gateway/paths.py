"""绝对路径与工作区边界检查。"""

from __future__ import annotations

import os
import re
from pathlib import Path

from gateway.errors import ConfigError

_WINDOWS_ABS = re.compile(r"^[A-Za-z]:[\\/]")

WORKSPACE_ROOT_ENV = "GATEWAY_WORKSPACE_ROOT"

_extra_workspace_root: Path | None = None


def repository_root() -> Path:
    """定位本仓库根目录（含 pyproject.toml 与 src/gateway）。"""

    here = Path(__file__).resolve()
    for parent in [here, *here.parents]:
        if (parent / "pyproject.toml").is_file() and (parent / "src" / "gateway").is_dir():
            return parent
    raise ConfigError("无法定位网关仓库根目录")


def extra_workspace_root() -> Path | None:
    """当前已生效的工作区根。未完成强制配置时为 None。"""

    return _extra_workspace_root


def workspace_roots() -> tuple[Path, ...]:
    """需要排除的工作区根目录。

    始终排除仓库自身，以及已强制传入的 ``--workspace-root`` /
    ``GATEWAY_WORKSPACE_ROOT``。
    """

    roots = [repository_root().resolve()]
    if _extra_workspace_root is not None:
        extra = _extra_workspace_root.resolve()
        if extra not in roots:
            roots.append(extra)
    return tuple(roots)


def is_absolute_path(value: str) -> bool:
    """判断路径在书写上是否像绝对路径。

    本机要打开的路径还须通过 ``is_native_absolute``：在 POSIX 上，
    Windows 盘符路径不是可打开的绝对路径。相对路径一律视为不合法。
    """

    if not value or not isinstance(value, str):
        return False
    if Path(value).is_absolute():
        return True
    if _WINDOWS_ABS.match(value):
        return True
    if value.startswith("\\\\"):
        return True
    return False


def is_native_absolute(value: str) -> bool:
    """当前系统上可以按绝对路径打开（POSIX 上不接受 Windows 盘符路径）。"""

    if not value or not isinstance(value, str):
        return False
    return Path(value).is_absolute()


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _parse_workspace_root_value(value: str, field: str) -> Path:
    text = value.strip()
    if not is_absolute_path(text):
        raise ConfigError(f"{field} 必须是绝对路径，相对路径直接拒绝启动")
    native = Path(text)
    if not native.is_absolute():
        raise ConfigError(f"{field} 在当前系统上必须是可打开的绝对路径")
    if not native.is_dir():
        raise ConfigError(f"{field} 必须指向已存在的目录")
    return native.resolve()


def configure_workspace_root(
    cli_value: str | None = None,
    *,
    use_env: bool = True,
    environ: dict[str, str] | None = None,
    required: bool = True,
) -> Path | None:
    """设置工作区根。启动参数优先于环境变量。

    默认必须提供 ``--workspace-root`` 或 ``GATEWAY_WORKSPACE_ROOT``，
    否则拒绝启动。``required=False`` 仅用于测试清理。
    """

    global _extra_workspace_root
    chosen: str | None = None
    field = "--workspace-root"
    if cli_value is not None and str(cli_value).strip():
        chosen = str(cli_value).strip()
        field = "--workspace-root"
    elif use_env:
        env = environ if environ is not None else os.environ
        raw = env.get(WORKSPACE_ROOT_ENV, "")
        if raw and str(raw).strip():
            chosen = str(raw).strip()
            field = WORKSPACE_ROOT_ENV

    if not chosen:
        _extra_workspace_root = None
        if required:
            raise ConfigError("必须提供 --workspace-root 或环境变量 GATEWAY_WORKSPACE_ROOT")
        return None
    _extra_workspace_root = _parse_workspace_root_value(chosen, field)
    return _extra_workspace_root


def require_workspace_root_configured() -> Path:
    """启动与路径校验前确认工作区根已传入。"""

    if _extra_workspace_root is None:
        raise ConfigError("必须提供 --workspace-root 或环境变量 GATEWAY_WORKSPACE_ROOT")
    return _extra_workspace_root


def require_absolute_outside_workspace(value: str, field: str) -> str:
    """校验必填的本机可打开绝对路径，并拒绝落在仓库或工作区根之内的路径。

    返回原字符串，不改写为相对路径，也不读取文件内容。
    """

    require_workspace_root_configured()
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field} 必须是工作区外的绝对路径")
    value = value.strip()
    if not is_absolute_path(value):
        raise ConfigError(f"{field} 必须是绝对路径，相对路径直接拒绝启动")
    native = Path(value)
    if not native.is_absolute():
        raise ConfigError(f"{field} 在当前系统上必须是可打开的绝对路径")
    for root in workspace_roots():
        if _is_under(native, root):
            raise ConfigError(f"{field} 必须位于工作区之外")
    return value


def identity_file_is_readable_path(path_str: str, *, field: str = "identity_file") -> None:
    """确认密钥文件存在且为普通文件，并在 Unix 上要求权限为 0600、属主为当前用户。

    不读取、不返回、不打印文件内容。
    路径必须是当前系统可打开的绝对路径。
    ``field`` 只用于错误信息，默认 identity_file，也可为 control_identity_file。
    """

    native = Path(path_str)
    if not native.is_absolute():
        raise ConfigError(f"{field} 在当前系统上必须是可打开的绝对路径")
    if not native.is_file():
        raise ConfigError(f"{field} 必须指向已存在的普通文件")
    if os.name == "posix":
        st = native.stat()
        if st.st_uid != os.getuid():
            raise ConfigError(f"{field} 的属主必须是当前用户")
        if st.st_mode & 0o077:
            raise ConfigError(f"{field} 权限必须为 0600，组和其他用户不得有任何权限")
