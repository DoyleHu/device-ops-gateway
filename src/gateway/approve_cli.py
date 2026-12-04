"""审批命令行入口（规格第 11.1、11.2 节）。

自己读令牌文件，令牌不出现在参数、标准输出或标准错误里。不使用 cookie。
命令行通过审批 HTTP 入口与页面共用状态机。本模块不监听端口。
"""

from __future__ import annotations

import argparse
import http.client
import json
import sys
import time
from pathlib import Path
from typing import Any

from gateway.catalog import LoadedConfig
from gateway.config import split_approval_listen
from gateway.errors import ConfigError
from gateway.token import TOKEN_FILENAME, check_token_permissions

TOKEN_HEADER = "X-Approval-Token"
WATCH_INTERVAL = 2.0


def _read_token(data_dir: str) -> str:
    path = Path(data_dir) / TOKEN_FILENAME
    if not path.is_file():
        print("令牌文件不存在，请先启动网关", file=sys.stderr)
        raise SystemExit(1)
    try:
        check_token_permissions(path)
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        print("令牌文件为空", file=sys.stderr)
        raise SystemExit(1)
    return token


def _sanitize(text: str, token: str) -> str:
    if token and token in text:
        return text.replace(token, "")
    return text


def _request(
    loaded: LoadedConfig,
    token: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, str]:
    host, port = split_approval_listen(loaded.gateway.approval_listen)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {TOKEN_HEADER: token, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, _sanitize(data, token)
    except OSError as exc:
        print("无法连接审批入口（网关是否已启动？）", file=sys.stderr)
        raise SystemExit(1) from exc
    finally:
        conn.close()


def _print_ticket(item: dict[str, Any], now: int) -> None:
    status = item.get("status")
    request_id = item.get("request_id")
    print(f"{status}\t{request_id}\t{item.get('device')}\t{item.get('operation_id')}")
    if status == "uncertain":
        print("  设备已锁定，需要确认")
    if status == "pending":
        expires = item.get("expires_at")
        if expires is not None:
            print(f"  剩余 {max(0, int(expires) - now)} 秒")
    if item.get("params") is not None:
        print(f"  参数 {json.dumps(item.get('params'), ensure_ascii=False)}")
    if item.get("command_text"):
        print(f"  命令 {item['command_text']}")
    sent = item.get("command_sent")
    error = item.get("error")
    print(f"  发出 {sent}\t错误 {error}")
    if item.get("reason"):
        print("  模型填写，未核实")
        print(f"  {item['reason']}")


def cmd_pending(loaded: LoadedConfig, token: str, *, watch: bool) -> int:
    seen_pending: set[str] = set()
    seen_uncertain: set[str] = set()
    first = True

    def once() -> set[str]:
        status, body = _request(loaded, token, "GET", "/api/open-requests")
        if status != 200:
            print("查询失败", file=sys.stderr)
            raise SystemExit(1)
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            print("查询失败", file=sys.stderr)
            raise SystemExit(1)
        tickets = payload.get("tickets") or []
        now = int(time.time())
        current_pending: set[str] = set()
        current_uncertain: set[str] = set()
        for item in tickets:
            if item.get("status") == "pending":
                current_pending.add(item["request_id"])
            elif item.get("status") == "uncertain":
                current_uncertain.add(item["request_id"])
        return tickets, current_pending, current_uncertain, now  # type: ignore[return-value]

    while True:
        tickets, current_pending, current_uncertain, now = once()  # type: ignore[misc]
        if first or not watch:
            if not tickets:
                print("没有未结束的控制单")
            for item in tickets:
                _print_ticket(item, now)
        else:
            new_p = current_pending - seen_pending
            new_u = current_uncertain - seen_uncertain
            if new_p or new_u:
                sys.stdout.write("\a")
                sys.stdout.flush()
            for item in tickets:
                rid = item.get("request_id")
                if rid in new_p or rid in new_u:
                    _print_ticket(item, now)
        seen_pending, seen_uncertain = current_pending, current_uncertain
        first = False
        if not watch:
            return 0
        try:
            time.sleep(WATCH_INTERVAL)
        except KeyboardInterrupt:
            return 0


def cmd_action(loaded: LoadedConfig, token: str, action: str, request_id: str, *, by: str, note: str | None) -> int:
    payload: dict[str, Any] = {"by": by}
    if note:
        payload["note"] = note
    status, body = _request(loaded, token, "POST", f"/api/requests/{request_id}/{action}", payload)
    if status != 200:
        try:
            err = json.loads(body).get("error", "failed")
        except json.JSONDecodeError:
            err = "failed"
        print(str(err), file=sys.stderr)
        return 1
    try:
        result = json.loads(body)
    except json.JSONDecodeError:
        print("ok")
        return 0
    ticket = result.get("ticket") or {}
    print(f"{ticket.get('status', 'ok')}\t{request_id}")
    return 0


def run(loaded: LoadedConfig, args: argparse.Namespace) -> int:
    token = _read_token(loaded.gateway.data_dir)
    command = args.command
    if command == "pending":
        return cmd_pending(loaded, token, watch=bool(getattr(args, "watch", False)))
    request_id = getattr(args, "request_id", "")
    by = getattr(args, "by", "") or ""
    note = getattr(args, "note", None)
    if command in {"approve", "reject", "ack"}:
        return cmd_action(loaded, token, command, request_id, by=by, note=note)
    print("未知命令", file=sys.stderr)
    return 1
