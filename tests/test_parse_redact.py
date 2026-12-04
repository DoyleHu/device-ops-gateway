"""解析与出口脱敏。"""

from __future__ import annotations

from gateway.parse import parse_status
from gateway.redact import REDACTED, redact_text, redact_value


def test_parse_kv_supports_equals_and_colon() -> None:
    result = parse_status("temp=25\nstatus: ok\n\nunknown line\n", "kv")
    assert result.ok is True
    assert result.snapshot == {"temp": "25", "status": "ok"}
    assert result.unrecognized_lines == ("unknown line",)


def test_parse_json_object() -> None:
    result = parse_status('{"temp": 25, "status": "ok"}', "json")
    assert result.ok is True
    assert result.snapshot == {"temp": 25, "status": "ok"}


def test_parse_json_failure_has_no_partial_snapshot() -> None:
    result = parse_status('{"temp": 25, ', "json")
    assert result.ok is False
    assert result.snapshot is None


def test_redact_replaces_only_sensitive_values() -> None:
    text = "token=abc\nsecret: xyz\napi_key=123\nkey=visible\npassword=hidden\n"
    out = redact_text(text)
    assert "abc" not in out
    assert "xyz" not in out
    assert "123" not in out
    assert "hidden" not in out
    assert "key=visible" in out
    assert f"token={REDACTED}" in out


def test_redact_private_key_block() -> None:
    text = "-----BEGIN OPENSSH PRIVATE KEY-----\nABCDEF\n-----END OPENSSH PRIVATE KEY-----\nsafe=1\n"
    out = redact_text(text)
    assert "ABCDEF" not in out
    assert "safe=1" in out


def test_redact_value_on_object() -> None:
    obj = {"temp": 1, "token": "secret-value", "nested": {"password": "x", "ok": 2}}
    out = redact_value(obj)
    assert out["temp"] == 1
    assert out["token"] == REDACTED
    assert out["nested"]["password"] == REDACTED
    assert out["nested"]["ok"] == 2
    assert "secret-value" not in str(out)


def test_redact_mid_line_secret_keeps_prefix() -> None:
    out = redact_text("beta secret=1\ngamma\n")
    assert "secret=1" not in out
    assert "1" not in out.split("secret=", 1)[-1]
    assert f"beta secret={REDACTED}" in out
    assert "gamma" in out


def test_redact_non_ascii_sensitive_key() -> None:
    out = redact_text("口令=super-secret\nvisible=1\n")
    assert "super-secret" not in out
    assert f"口令={REDACTED}" in out
    assert "visible=1" in out
    mid = redact_text("prefix 口令: hidden-value")
    assert "hidden-value" not in mid
    assert f"口令: {REDACTED}" in mid
