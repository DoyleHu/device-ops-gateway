"""MCP stdio 入口（规格第 10 节）。

注册五个工具：list_devices、list_operations、read_device、request_control、
get_control_request。没有撤回待审单的工具。不为 MCP 监听端口，不启用 SSE
或 Streamable HTTP。stdout 只承载协议；工具返回值是 JSON，失败只用第 10.6 节错误枚举。
控制工具只建单或查询，不在工具调用里执行命令。
转接进程也用同一组工具签名，把调用转到完整网关的私有协议上。
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server import MCPServer

from gateway import __version__
from gateway.approval import ControlService, parse_wait_seconds
from gateway.tools import ReadService, error_result

DispatchFn = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


async def dispatch_tool(
    service: ReadService,
    control: ControlService,
    method: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    """把私有协议或本地 MCP 调用派发到现有工具实现。"""

    params = params or {}
    if method == "list_devices":
        return await service.list_devices()
    if method == "list_operations":
        device = params.get("device")
        if not isinstance(device, str):
            return error_result("invalid_params")
        return await service.list_operations(device)
    if method == "read_device":
        device = params.get("device")
        operation_id = params.get("operation_id")
        if not isinstance(device, str) or not isinstance(operation_id, str):
            return error_result("invalid_params")
        raw_params = params.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return error_result("invalid_params")
        freshness = params.get("freshness")
        if freshness is not None and not isinstance(freshness, str):
            return error_result("invalid_params")
        return await service.read_device(device, operation_id, raw_params, freshness)
    if method == "request_control":
        device = params.get("device")
        operation_id = params.get("operation_id")
        reason = params.get("reason")
        if not isinstance(device, str) or not isinstance(operation_id, str) or not isinstance(reason, str):
            return error_result("invalid_params")
        raw_params = params.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return error_result("invalid_params")
        return await control.request_control(device, operation_id, raw_params, reason)
    if method == "get_control_request":
        request_id = params.get("request_id")
        if not isinstance(request_id, str):
            return error_result("invalid_params")
        ok, parsed_wait = parse_wait_seconds(params["wait_seconds"] if "wait_seconds" in params else None)
        if not ok:
            return error_result("invalid_params")
        if parsed_wait is None:
            return await control.get_control_request(request_id)
        return await control.get_control_request(request_id, wait_seconds=parsed_wait)
    return error_result("invalid_params")


def build_mcp_server_from_dispatch(dispatch: DispatchFn) -> MCPServer:
    """构造仅 stdio 使用的 MCP 服务器。审批入口不在这里。"""

    server = MCPServer(
        name="device-ops-gateway",
        version=__version__,
        instructions=(
            "设备操作网关。只能调用已登记的读操作，以及申请/查询控制单据。"
            "控制只生成待审单，没有 apply，人批准后才执行。"
        ),
        log_level="ERROR",
    )

    @server.tool(
        name="list_devices",
        description="列出已配置设备的 alias、profile、启用与状态缓存概况。不返回地址或密钥。",
        structured_output=True,
    )
    async def list_devices() -> dict[str, Any]:
        return await dispatch("list_devices", {})

    @server.tool(
        name="list_operations",
        description="列出指定设备上已登记的操作及其参数模式。不返回命令模板。",
        structured_output=True,
    )
    async def list_operations(device: str) -> dict[str, Any]:
        return await dispatch("list_operations", {"device": device})

    @server.tool(
        name="read_device",
        description="执行已登记的读操作。status 默认读短缓存；logs / logs-history / status-history 仅 live（查设备）。",
        structured_output=True,
    )
    async def read_device(
        device: str,
        operation_id: str,
        params: dict[str, Any] | None = None,
        freshness: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"device": device, "operation_id": operation_id}
        if params is not None:
            payload["params"] = params
        if freshness is not None:
            payload["freshness"] = freshness
        return await dispatch("read_device", payload)

    @server.tool(
        name="request_control",
        description="申请一张控制待审单。立即返回，不执行命令。没有 apply，人批准后才执行。",
        structured_output=True,
    )
    async def request_control(
        device: str,
        operation_id: str,
        reason: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "device": device,
            "operation_id": operation_id,
            "reason": reason,
        }
        if params is not None:
            payload["params"] = params
        return await dispatch("request_control", payload)

    @server.tool(
        name="get_control_request",
        description="查询一张控制单的状态与结果。默认等到单据结束；只看当前状态时传 wait_seconds=0。不返回 command_text。",
        structured_output=True,
    )
    async def get_control_request(request_id: str, wait_seconds: int | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"request_id": request_id}
        if wait_seconds is not None:
            payload["wait_seconds"] = wait_seconds
        return await dispatch("get_control_request", payload)

    return server


def build_mcp_server(service: ReadService, control: ControlService) -> MCPServer:
    """构造直接调用本进程服务的 MCP 服务器。"""

    async def _dispatch(method: str, params: dict[str, Any]) -> dict[str, Any]:
        return await dispatch_tool(service, control, method, params)

    return build_mcp_server_from_dispatch(_dispatch)
