"""prepare_command 纯函数、逐字比较，以及 JSON 不做类型强制转换。"""

from __future__ import annotations

from gateway.validate import (
    REASON_COMMAND_MISMATCH,
    REASON_FORBIDDEN,
    REASON_INVALID_PARAMS,
    REASON_LEFTOVER_BRACES,
    REASON_TOO_LONG,
    is_json_bool,
    is_json_int,
    prepare_command,
    render_bool,
    render_int,
    validate_int_value,
)


def test_render_int_has_no_plus_or_leading_zero() -> None:
    assert render_int(0) == "0"
    assert render_int(8) == "8"
    assert render_int(-5) == "-5"
    assert render_int(100) == "100"


def test_render_bool_lowercase() -> None:
    assert render_bool(True) == "true"
    assert render_bool(False) == "false"


def test_json_true_is_not_int() -> None:
    assert is_json_int(True) is False
    assert is_json_int(False) is False
    assert is_json_int(1) is True
    assert is_json_int(1.0) is False
    ok, reason = validate_int_value(True, min_value=0, max_value=10)
    assert ok is False
    assert reason == REASON_INVALID_PARAMS


def test_json_one_is_not_bool() -> None:
    assert is_json_bool(1) is False
    assert is_json_bool(0) is False
    assert is_json_bool(True) is True


def test_prepare_command_renders_cli_template() -> None:
    result = prepare_command(
        "motion speed {speed}",
        {"speed": render_int(8)},
        max_command_chars=256,
    )
    assert result.ok is True
    assert result.command_text == "motion speed 8"
    assert result.reason == ""


def test_prepare_command_mismatch_rejects_and_does_not_return_new_string() -> None:
    saved = "motion speed 10"
    result = prepare_command(
        "motion speed {speed}",
        {"speed": render_int(20)},
        max_command_chars=256,
        saved_command_text=saved,
    )
    assert result.ok is False
    assert result.reason == REASON_COMMAND_MISMATCH
    assert result.command_text is None
    # 新串本身本来可以通过禁止清单，也不得当作合法替代。
    legal_if_unchecked = prepare_command(
        "motion speed {speed}",
        {"speed": render_int(20)},
        max_command_chars=256,
    )
    assert legal_if_unchecked.ok is True
    assert legal_if_unchecked.command_text == "motion speed 20"


def test_prepare_command_match_then_still_scans() -> None:
    result = prepare_command(
        "hardreboot {n}",
        {"n": render_int(1)},
        max_command_chars=256,
        saved_command_text="hardreboot 1",
    )
    assert result.ok is False
    assert result.reason == REASON_FORBIDDEN
    assert result.command_text is None


def test_prepare_command_identical_saved_text_passes() -> None:
    result = prepare_command(
        "motion speed {speed}",
        {"speed": render_int(10)},
        max_command_chars=256,
        saved_command_text="motion speed 10",
    )
    assert result.ok is True
    assert result.command_text == "motion speed 10"


def test_prepare_command_rejects_leftover_braces() -> None:
    result = prepare_command(
        "motion speed {speed} {extra}",
        {"speed": "1"},
        max_command_chars=256,
    )
    assert result.ok is False
    assert result.reason == REASON_LEFTOVER_BRACES
    assert result.command_text is None


def test_prepare_command_rejects_overlong_command() -> None:
    result = prepare_command(
        "motion speed {speed}",
        {"speed": render_int(8)},
        max_command_chars=5,
    )
    assert result.ok is False
    assert result.reason == REASON_TOO_LONG


def test_status_output_and_format_pass_prepare() -> None:
    for template in ("status --output kv", "status --format kv"):
        result = prepare_command(template, {}, max_command_chars=256)
        assert result.ok is True, template
        assert result.command_text == template


def test_prepare_rejects_format_disk() -> None:
    result = prepare_command("format disk", {}, max_command_chars=256)
    assert result.ok is False
    assert result.reason == REASON_FORBIDDEN


def test_prepare_exec_mode() -> None:
    result = prepare_command(
        ("motion", "speed", "{speed}"),
        {"speed": render_int(3)},
        mode="exec",
        max_command_chars=256,
    )
    assert result.ok is True
    assert result.command_text == "motion speed 3"
