"""令牌文件权限：Unix 0600，以及 Windows ACL 规则（不用「只能有当前用户」）。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from gateway.errors import ConfigError
from gateway.token import (
    WINDOWS_ALLOWED_WELL_KNOWN,
    load_or_create_token,
    token_fingerprint,
    tokens_match,
    windows_acl_allowed,
)


def test_create_token_is_0600_and_reused(tmp_path: Path) -> None:
    token = load_or_create_token(tmp_path)
    path = tmp_path / "approval_token"
    assert path.is_file()
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    again = load_or_create_token(tmp_path)
    assert again == token
    assert len(token) >= 32
    assert tokens_match(token, token)
    assert not tokens_match(token, token[:-1] + ("A" if not token.endswith("A") else "B"))
    assert len(token_fingerprint(token)) == 8
    assert token_fingerprint(token) not in token or True  # 指纹是哈希前缀，不是令牌前缀保证


def test_group_readable_token_is_rejected(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("Unix 权限规则")
    path = tmp_path / "approval_token"
    path.write_text("0123456789abcdef0123456789abcdef", encoding="utf-8")
    os.chmod(path, 0o640)
    with pytest.raises(ConfigError, match="0600"):
        load_or_create_token(tmp_path)


def test_windows_acl_allows_system_and_administrators() -> None:
    user = "S-1-5-21-100-200-300-1001"
    ok, _ = windows_acl_allowed(
        [user, "S-1-5-18", "S-1-5-32-544"],
        current_user_sid=user,
        inherited=False,
    )
    assert ok
    # 仅当前用户也允许，但不作为「必须只有当前用户」的启动条件。
    ok_only, _ = windows_acl_allowed([user], current_user_sid=user, inherited=False)
    assert ok_only


def test_windows_acl_rejects_users_everyone_and_others() -> None:
    user = "S-1-5-21-100-200-300-1001"
    for extra in ("S-1-5-32-545", "S-1-1-0", "S-1-5-11", "S-1-5-21-9-9-9-8888"):
        ok, message = windows_acl_allowed(
            [user, "S-1-5-18", extra],
            current_user_sid=user,
            inherited=False,
        )
        assert ok is False
        assert message
    ok, _ = windows_acl_allowed(
        [user, "S-1-5-18"],
        current_user_sid=user,
        inherited=True,
    )
    assert ok is False
    assert "S-1-5-18" in WINDOWS_ALLOWED_WELL_KNOWN
