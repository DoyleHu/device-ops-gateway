"""MCP stdio 集成：无监听端口、暴露五个工具、stderr 不含敏感信息。"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from tests.conftest import agent_workspace, write_loopback_config
from tests.fake_ssh import start_fake_ssh


@pytest.mark.asyncio
async def test_stdio_exposes_five_mcp_tools_and_keeps_stderr_clean(tmp_path: Path) -> None:
    server = await start_fake_ssh(tmp_path)
    try:
        config_dir = write_loopback_config(
            tmp_path / "cfgroot",
            server.host,
            server.port,
            server.client_key_path,
            server.fingerprint,
            enabled=True,
        )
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
                    listed = await asyncio.wait_for(session.list_tools(), timeout=10)
                    names = sorted(tool.name for tool in listed.tools)
                    assert names == [
                        "get_control_request",
                        "list_devices",
                        "list_operations",
                        "read_device",
                        "request_control",
                    ]
                    assert "withdraw_control" not in names
                    assert len(names) == 5
                    result = await asyncio.wait_for(session.call_tool("list_devices", {}), timeout=10)
                    payload = _tool_payload(result)
                    dumped = json.dumps(payload)
                    assert "127.0.0.1" not in dumped
                    assert "identity_file" not in dumped
                    assert "ops-read" not in dumped
                    created = await asyncio.wait_for(
                        session.call_tool(
                            "request_control",
                            {
                                "device": "line-a-controller",
                                "operation_id": "set-speed",
                                "params": {"speed": 10},
                                "reason": "stdio integration check",
                            },
                        ),
                        timeout=10,
                    )
                    created_payload = _tool_payload(created)
                    created_dump = json.dumps(created_payload)
                    assert "command_text" not in created_dump
                    assert "motion speed" not in created_dump
                    assert "error" not in created_payload
                    request_id = created_payload["request_id"]
                    queried = await asyncio.wait_for(
                        session.call_tool(
                            "get_control_request",
                            {"request_id": request_id, "wait_seconds": 0},
                        ),
                        timeout=10,
                    )
                    queried_payload = _tool_payload(queried)
                    queried_dump = json.dumps(queried_payload)
                    assert "command_text" not in queried_dump
                    assert "motion speed" not in queried_dump
                    assert queried_payload["status"] == "pending"
                    assert queried_payload["command_sent"] is None
        finally:
            errlog.close()
        text = stderr_path.read_text(encoding="utf-8", errors="replace")
        lower = text.casefold()
        assert "token" not in lower
        assert "identity_file" not in lower
        assert "-----begin" not in lower
        assert "status --output" not in text
        assert "motion speed" not in text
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
