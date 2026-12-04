"""完整网关与 MCP 转接之间的本机私有协议。

通道是 data_dir/gateway.sock 上的 Unix 套接字，权限仅限当前用户。
套接字上不使用 MCP，也不在 TCP/UDP 上监听。帧格式为 4 字节大端长度加 UTF-8 JSON。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SOCKET_NAME = "gateway.sock"
PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 1024 * 1024
FORWARD_METHODS = frozenset(
    {
        "list_devices",
        "list_operations",
        "read_device",
        "request_control",
        "get_control_request",
    }
)


class ForwardProtocolError(Exception):
    """私有协议读写失败。信息不含令牌、密钥或设备输出。"""


def socket_path(data_dir: str | Path) -> Path:
    return Path(data_dir) / SOCKET_NAME


def encode_frame(payload: dict[str, Any]) -> bytes:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_FRAME_BYTES:
        raise ForwardProtocolError("message too large")
    return len(raw).to_bytes(4, "big") + raw


async def write_message(writer: Any, payload: dict[str, Any]) -> None:
    writer.write(encode_frame(payload))
    await writer.drain()


async def read_message(reader: Any) -> dict[str, Any]:
    header = await reader.readexactly(4)
    size = int.from_bytes(header, "big")
    if size <= 0 or size > MAX_FRAME_BYTES:
        raise ForwardProtocolError("invalid frame length")
    raw = await reader.readexactly(size)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ForwardProtocolError("invalid json") from exc
    if not isinstance(payload, dict):
        raise ForwardProtocolError("invalid payload")
    return payload
