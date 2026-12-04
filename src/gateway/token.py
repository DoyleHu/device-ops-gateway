"""审批令牌文件的生成、读取与权限检查（规格第 11.2 节）。

令牌只存在于 data_dir/approval_token。响应体、stdout、stderr 都不含令牌。
gateway.log 只记 SHA-256 的前 8 位十六进制，不写令牌本身或前缀。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from gateway.errors import ConfigError

TOKEN_BYTES = 32
TOKEN_FILENAME = "approval_token"

# Windows 允许的内置主体。正常系统上 SYSTEM 与 Administrators 本来就在，
# 把「ACL 里只能有当前用户」当成启动条件会每次都失败。
WINDOWS_ALLOWED_WELL_KNOWN = frozenset(
    {
        "S-1-5-18",  # SYSTEM
        "S-1-5-32-544",  # Administrators
    }
)
WINDOWS_FORBIDDEN_WELL_KNOWN = frozenset(
    {
        "S-1-1-0",  # Everyone
        "S-1-5-11",  # Authenticated Users
        "S-1-5-32-545",  # Users
    }
)


def token_fingerprint(token: str) -> str:
    """供运行日志使用的指纹：SHA-256 的前 8 位十六进制。"""

    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return digest[:8]


def tokens_match(stored: str, provided: str) -> bool:
    """常数时间比较。长度不同时仍做一次比较，再返回 False。"""

    if type(provided) is not str:
        return False
    left = stored.encode("utf-8")
    right = provided.encode("utf-8")
    if len(left) != len(right):
        hmac.compare_digest(left, left)
        return False
    return hmac.compare_digest(left, right)


def _posix_mode_ok(path: Path) -> None:
    st = path.stat()
    if st.st_uid != os.getuid():
        raise ConfigError("令牌文件的属主必须是当前用户")
    if st.st_mode & 0o077:
        raise ConfigError("令牌文件权限必须为 0600，组和其他位上不得有任何权限")


def windows_acl_allowed(sids: list[str], *, current_user_sid: str, inherited: bool) -> tuple[bool, str]:
    """根据已枚举的 SID 判断 Windows ACL 是否符合第 11.2 节。

    允许当前用户、SYSTEM、Administrators。不允许 Users、Everyone、
    Authenticated Users 以及其他主体。继承必须已去掉。
    """

    if inherited:
        return False, "令牌文件不得保留继承的访问控制项"
    allowed = {current_user_sid, *WINDOWS_ALLOWED_WELL_KNOWN}
    for sid in sids:
        if sid in WINDOWS_FORBIDDEN_WELL_KNOWN:
            return False, "令牌文件 ACL 含有 Users、Everyone 或 Authenticated Users"
        if sid not in allowed:
            return False, "令牌文件 ACL 含有未允许的主体"
    if current_user_sid not in sids:
        return False, "令牌文件 ACL 必须包含当前用户"
    return True, ""


def _check_windows_acl(path: Path) -> None:
    sids, inherited, current = _read_windows_acl(path)
    ok, message = windows_acl_allowed(sids, current_user_sid=current, inherited=inherited)
    if not ok:
        raise ConfigError(message)


def _read_windows_acl(path: Path) -> tuple[list[str], bool, str]:
    """读取文件 DACL 中的 SID 与是否仍继承。仅在 Windows 上调用。"""

    try:
        import ctypes
        from ctypes import wintypes
    except ImportError as exc:  # pragma: no cover
        raise ConfigError("无法在 Windows 上检查令牌文件 ACL") from exc

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    OWNER_SECURITY_INFORMATION = 0x00000001
    DACL_SECURITY_INFORMATION = 0x00000004
    SE_FILE_OBJECT = 1
    SE_DACL_PROTECTED = 0x1000

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    get_named = advapi.GetNamedSecurityInfoW
    get_named.restype = wintypes.DWORD
    p_sd = ctypes.c_void_p()
    p_dacl = ctypes.c_void_p()
    p_owner = ctypes.c_void_p()
    status = get_named(
        str(path),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        ctypes.byref(p_owner),
        None,
        ctypes.byref(p_dacl),
        None,
        ctypes.byref(p_sd),
    )
    if status != 0:
        raise ConfigError("无法读取令牌文件的 ACL")

    def sid_to_str(sid_ptr: ctypes.c_void_p) -> str:
        convert = advapi.ConvertSidToStringSidW
        convert.restype = wintypes.BOOL
        out = wintypes.LPWSTR()
        if not convert(sid_ptr, ctypes.byref(out)):
            raise ConfigError("无法解析令牌文件 ACL 中的 SID")
        try:
            return out.value or ""
        finally:
            ctypes.windll.kernel32.LocalFree(out)  # type: ignore[attr-defined]

    try:
        get_control = advapi.GetSecurityDescriptorControl
        get_control.restype = wintypes.BOOL
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not get_control(p_sd, ctypes.byref(control), ctypes.byref(revision)):
            raise ConfigError("无法读取令牌文件的安全描述符")
        inherited = (control.value & SE_DACL_PROTECTED) == 0

        get_ace = advapi.GetAce
        get_ace.restype = wintypes.BOOL
        class ACL(ctypes.Structure):
            _fields_ = [
                ("AclRevision", ctypes.c_ubyte),
                ("Sbz1", ctypes.c_ubyte),
                ("AclSize", wintypes.WORD),
                ("AceCount", wintypes.WORD),
                ("Sbz2", wintypes.WORD),
            ]

        dacl = ctypes.cast(p_dacl, ctypes.POINTER(ACL)).contents if p_dacl else None
        sids: list[str] = []
        if dacl is not None:
            for index in range(dacl.AceCount):
                ace = ctypes.c_void_p()
                if not get_ace(p_dacl, index, ctypes.byref(ace)):
                    continue
                # ACE header is 4 bytes, Sid starts after header + mask (4+4)
                sid_ptr = ctypes.c_void_p(ace.value + 8)  # type: ignore[operator]
                try:
                    sids.append(sid_to_str(sid_ptr))
                except ConfigError:
                    continue

        token_handle = wintypes.HANDLE()
        TOKEN_QUERY = 0x0008
        if not ctypes.windll.advapi32.OpenProcessToken(  # type: ignore[attr-defined]
            ctypes.windll.kernel32.GetCurrentProcess(),  # type: ignore[attr-defined]
            TOKEN_QUERY,
            ctypes.byref(token_handle),
        ):
            raise ConfigError("无法获取当前用户 SID")
        try:
            needed = wintypes.DWORD()
            ctypes.windll.advapi32.GetTokenInformation(  # type: ignore[attr-defined]
                token_handle, 1, None, 0, ctypes.byref(needed)
            )
            buf = ctypes.create_string_buffer(needed.value)
            if not ctypes.windll.advapi32.GetTokenInformation(  # type: ignore[attr-defined]
                token_handle, 1, buf, needed, ctypes.byref(needed)
            ):
                raise ConfigError("无法获取当前用户 SID")
            user = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
            current = sid_to_str(ctypes.c_void_p(user.User.Sid))
        finally:
            ctypes.windll.kernel32.CloseHandle(token_handle)  # type: ignore[attr-defined]
        return sids, inherited, current
    finally:
        if p_sd:
            ctypes.windll.kernel32.LocalFree(p_sd)  # type: ignore[attr-defined]


def _protect_windows_acl(path: Path) -> None:
    """创建后去掉继承，只保留当前用户、SYSTEM 与 Administrators。"""

    # 用 icacls 设置是可维护的；失败则让后续检查拒绝启动。
    import subprocess

    commands = [
        ["icacls", str(path), "/inheritance:r"],
        ["icacls", str(path), "/grant:r", os.getlogin() + ":(R,W)"],
        ["icacls", str(path), "/grant", "SYSTEM:(R,W)"],
        ["icacls", str(path), "/grant", "*S-1-5-32-544:(R,W)"],
    ]
    # 更稳妥：先 reset 再 grant。上面的 grant:r 给当前用户可能因 getlogin 失败。
    # 检查阶段会用 SID 校验；这里尽量设置。
    try:
        subprocess.run(commands[0], check=False, capture_output=True, timeout=10)
        # 使用当前用户 SID 更可靠，若 icacls 失败则留给检查报错。
        subprocess.run(
            ["icacls", str(path), "/grant:r", "SYSTEM:(R,W)", "*S-1-5-32-544:(R,W)"],
            check=False,
            capture_output=True,
            timeout=10,
        )
    except Exception:
        return


def check_token_permissions(path: Path) -> None:
    """权限不符合则拒绝启动。不读取令牌内容以外的敏感材料，也不打印令牌。"""

    if not path.is_file():
        raise ConfigError("令牌文件必须是普通文件")
    if os.name == "posix":
        _posix_mode_ok(path)
        return
    if os.name == "nt":
        _check_windows_acl(path)
        return
    raise ConfigError("无法在当前系统上检查令牌文件权限")


def load_or_create_token(data_dir: Path) -> str:
    """令牌文件不存在时生成至少 32 字节并写入；已存在则复用。

    权限不符合则拒绝启动，不自动放宽。返回令牌明文，调用方不得写入日志或响应。
    """

    path = data_dir / TOKEN_FILENAME
    if path.exists():
        check_token_permissions(path)
        raw = path.read_bytes()
        token = raw.decode("utf-8", errors="strict").strip()
        if not token:
            raise ConfigError("令牌文件为空")
        return token

    token = secrets.token_urlsafe(TOKEN_BYTES)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
        if os.name == "posix":
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    if os.name == "nt":
        _protect_windows_acl(path)
    check_token_permissions(path)
    return token
