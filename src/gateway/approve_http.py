"""审批 HTTP 入口（规格第 11.1、11.2 节）。

只绑定 approval_listen（默认环回）。粘贴令牌换会话 cookie。响应体、
重定向地址和错误信息都不含令牌。不为 MCP 监听网络端口。
"""

from __future__ import annotations

import asyncio
import html
import json
import os
import secrets
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse

from gateway.approval import ControlService, approval_preconditions
from gateway.catalog import LoadedConfig
from gateway.config import split_approval_listen
from gateway.redact import redact_text, redact_value
from gateway.runtime_log import RuntimeLog
from gateway.store import Store
from gateway.token import tokens_match
from gateway.tools import ReadService

COOKIE_NAME = "gw_session"
TOKEN_HEADER = "X-Approval-Token"
MAX_BODY = 65536

STATUS_RANK = {"uncertain": 0, "running": 1, "pending": 2}


@dataclass
class _Session:
    session_id: str
    created_at: float
    expires_at: float


@dataclass
class HttpRequest:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes
    peer: str

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def cookie(self, name: str) -> str | None:
        raw = self.header("cookie")
        if not raw:
            return None
        for part in raw.split(";"):
            if "=" not in part:
                continue
            key, value = part.split("=", 1)
            if key.strip() == name:
                return unquote(value.strip())
        return None

    def form(self) -> dict[str, str]:
        text = self.body.decode("utf-8", errors="replace")
        parsed = parse_qs(text, keep_blank_values=True)
        return {k: (v[-1] if v else "") for k, v in parsed.items()}

    def json_body(self) -> dict[str, Any]:
        if not self.body:
            return {}
        try:
            obj = json.loads(self.body.decode("utf-8"))
        except json.JSONDecodeError:
            return {}
        return obj if isinstance(obj, dict) else {}


@dataclass
class HttpResponse:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    def add(self, name: str, value: str) -> None:
        self.headers.append((name, value))


def _html_page(title: str, body: str) -> bytes:
    doc = (
        "<!DOCTYPE html><html lang=\"zh-CN\"><head>"
        "<meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{html.escape(title)}</title>"
        "<style>"
        "body{font-family:sans-serif;margin:1.5rem auto;max-width:52rem;line-height:1.45;}"
        "h1{font-size:1.4rem;}"
        ".ticket{border:1px solid #ccc;padding:1rem;margin:1rem 0;}"
        ".uncertain{border-color:#b35;background:#fff5f5;}"
        ".reason{margin-top:1rem;padding-top:0.6rem;border-top:1px dashed #999;color:#333;}"
        "label{display:block;margin:0.4rem 0;}"
        "button:disabled{opacity:0.5;}"
        "code,pre{white-space:pre-wrap;word-break:break-all;}"
        "</style></head><body>"
        f"{body}</body></html>"
    )
    return doc.encode("utf-8")


def _notify_desktop(title: str, message: str, runtime_log: RuntimeLog | None) -> None:
    """尽最大努力发桌面通知。失败只记入 gateway.log。"""

    try:
        if os.name == "posix" and _which("notify-send"):
            subprocess.run(
                ["notify-send", "--", title, message],
                check=False,
                capture_output=True,
                timeout=3,
            )
            return
    except Exception as exc:
        if runtime_log is not None:
            runtime_log.write(f"desktop notify failed error={type(exc).__name__}")
        return
    if runtime_log is not None:
        runtime_log.write("desktop notify skipped (no notifier)")


def _which(name: str) -> bool:
    from shutil import which

    return which(name) is not None


class ApprovalHttpServer:
    """环回审批页与命令行共用的 HTTP 入口。"""

    def __init__(
        self,
        loaded: LoadedConfig,
        store: Store,
        control: ControlService,
        reads: ReadService,
        token: str,
        *,
        runtime_log: RuntimeLog | None = None,
        now_fn: Callable[[], int] | None = None,
        notify: Callable[[str, str], None] | None = None,
    ) -> None:
        self._loaded = loaded
        self._store = store
        self._control = control
        self._reads = reads
        self._token = token
        self._runtime_log = runtime_log
        self._now = now_fn or (lambda: int(time.time()))
        self._notify = notify
        self._sessions: dict[str, _Session] = {}
        self._known_pending: set[str] = set()
        self._known_uncertain: set[str] = set()
        self._server: asyncio.AbstractServer | None = None
        self._writers: set[asyncio.StreamWriter] = set()
        self._host, self._port = split_approval_listen(loaded.gateway.approval_listen)
        self.bound_host = self._host
        self.bound_port = self._port
        self.listen_label = loaded.gateway.approval_listen

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle,
            host=self._host,
            port=self._port,
        )
        sockets = self._server.sockets or []
        if sockets:
            sockname = sockets[0].getsockname()
            self.bound_host = sockname[0]
            self.bound_port = int(sockname[1])
        # 配置里的 Host 校验仍用 approval_listen 字符串。
        await self._scan_and_notify(initial=True)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            for writer in list(self._writers):
                try:
                    writer.close()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2)
            except (asyncio.TimeoutError, Exception):
                pass
            self._server = None

    def _expected_host(self) -> str:
        return self._loaded.gateway.approval_listen

    def _expected_origin(self) -> str:
        return "http://" + self._expected_host()

    def _session_ok(self, request: HttpRequest) -> bool:
        sid = request.cookie(COOKIE_NAME)
        if not sid:
            return False
        sess = self._sessions.get(sid)
        if sess is None:
            return False
        now = self._now()
        if now >= sess.expires_at:
            self._sessions.pop(sid, None)
            return False
        return True

    def _token_header_ok(self, request: HttpRequest) -> bool:
        provided = request.header(TOKEN_HEADER)
        if not provided:
            auth = request.header("authorization")
            if auth.lower().startswith("bearer "):
                provided = auth[7:].strip()
        if not provided:
            return False
        return tokens_match(self._token, provided.strip())

    def _authed(self, request: HttpRequest) -> bool:
        return self._session_ok(request) or self._token_header_ok(request)

    def _host_ok(self, request: HttpRequest) -> bool:
        host = request.header("host").strip()
        return host.lower() == self._expected_host().lower()

    def _origin_ok(self, request: HttpRequest) -> bool:
        origin = request.header("origin").strip()
        if not origin:
            return True
        return origin == self._expected_origin()

    def _new_session(self) -> str:
        ttl = self._loaded.gateway.session_ttl_seconds
        now = self._now()
        while True:
            sid = secrets.token_urlsafe(32)
            if sid != self._token and sid not in self._sessions:
                break
        self._sessions[sid] = _Session(sid, float(now), float(now + ttl))
        return sid

    def _set_cookie(self, response: HttpResponse, session_id: str) -> None:
        # cookie 的值不是令牌。
        pieces = [
            f"{COOKIE_NAME}={session_id}",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
        ]
        response.add("Set-Cookie", "; ".join(pieces))

    def _html(self, status: int, title: str, body: str, extra: list[tuple[str, str]] | None = None) -> HttpResponse:
        resp = HttpResponse(status, body=_html_page(title, body))
        resp.add("Content-Type", "text/html; charset=utf-8")
        resp.add("Cache-Control", "no-store")
        if extra:
            for item in extra:
                resp.add(*item)
        return resp

    def _json(self, status: int, payload: dict[str, Any]) -> HttpResponse:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        resp = HttpResponse(status, body=body)
        resp.add("Content-Type", "application/json; charset=utf-8")
        resp.add("Cache-Control", "no-store")
        return resp

    def _login_page(self, status: int = 200, message: str = "") -> HttpResponse:
        note = f"<p>{html.escape(message)}</p>" if message else ""
        body = (
            f"<h1>审批登录</h1>{note}"
            "<p>请粘贴令牌。本页不含令牌。</p>"
            "<form method=\"post\" action=\"/login\">"
            "<label>令牌 <input type=\"password\" name=\"token\" autocomplete=\"off\" value=\"\"></label>"
            "<button type=\"submit\">登录</button>"
            "</form>"
        )
        return self._html(status, "审批登录", body)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        try:
            request = await self._read_request(reader, writer)
            if request is None:
                return
            response = await self._dispatch(request)
        except Exception:
            response = self._html(500, "错误", "<p>服务器错误</p>")
        try:
            await self._write_response(writer, response)
        except Exception:
            pass
        finally:
            self._writers.discard(writer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _read_request(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> HttpRequest | None:
        try:
            header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            return None
        except Exception:
            return None
        try:
            header_text = header_bytes.decode("iso-8859-1")
        except UnicodeDecodeError:
            return None
        lines = header_text.split("\r\n")
        if not lines or " " not in lines[0]:
            return None
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return None
        method, target = parts[0].upper(), parts[1]
        parsed = urlparse(target)
        path = unquote(parsed.path or "/")
        query = parse_qs(parsed.query)
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line or ":" not in line:
                continue
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
        length = 0
        if "content-length" in headers:
            try:
                length = int(headers["content-length"])
            except ValueError:
                length = 0
        if length > MAX_BODY:
            return None
        body = b""
        if length > 0:
            try:
                body = await asyncio.wait_for(reader.readexactly(length), timeout=10)
            except Exception:
                return None
        peer = "peer"
        try:
            addr = writer.get_extra_info("peername")
            if addr:
                peer = str(addr[0])
        except Exception:
            pass
        return HttpRequest(method, path, query, headers, body, peer)

    async def _write_response(self, writer: asyncio.StreamWriter, response: HttpResponse) -> None:
        reason = {
            200: "OK",
            303: "See Other",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            409: "Conflict",
            429: "Too Many Requests",
            500: "Internal Server Error",
        }.get(response.status, "OK")
        if not any(k.lower() == "content-length" for k, _ in response.headers):
            response.add("Content-Length", str(len(response.body)))
        response.add("Connection", "close")
        head = [f"HTTP/1.1 {response.status} {reason}"]
        for key, value in response.headers:
            # 防御：任何响应头都不得含令牌。
            if self._token and self._token in value:
                continue
            head.append(f"{key}: {value}")
        writer.write(("\r\n".join(head) + "\r\n\r\n").encode("iso-8859-1") + response.body)
        await writer.drain()

    async def _dispatch(self, request: HttpRequest) -> HttpResponse:
        if not self._host_ok(request):
            return self._html(400, "错误", "<p>Host 不匹配</p>")
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not self._origin_ok(request):
            return self._html(403, "错误", "<p>Origin 不被允许</p>") if not self._wants_json(request) else self._json(
                403, {"error": "forbidden_origin"}
            )
        if request.method == "GET" and request.path in {"/", "/requests"}:
            if not self._authed(request):
                return self._login_page()
            return await self._page_list()
        if request.method == "GET" and request.path.startswith("/requests/"):
            if not self._authed(request):
                return self._login_page()
            request_id = request.path[len("/requests/") :].split("/")[0]
            return await self._page_ticket(request_id)
        if request.method == "POST" and request.path == "/login":
            return self._post_login(request)
        if request.method == "POST" and request.path.startswith("/requests/"):
            if not self._authed(request):
                return self._login_page(401, "请先登录")
            return await self._post_action(request)
        if request.method == "GET" and request.path == "/api/open-requests":
            if not self._authed(request):
                return self._json(401, {"error": "unauthorized"})
            return await self._api_list()
        if request.method == "POST" and request.path.startswith("/api/requests/"):
            if not self._authed(request):
                return self._json(401, {"error": "unauthorized"})
            return await self._post_action(request, api=True)
        if request.method == "GET":
            # GET 不改变单据。未登录也不回令牌。
            if not self._authed(request):
                return self._login_page(404, "未找到")
            return self._html(404, "未找到", "<p>未找到</p>")
        return self._html(400, "错误", "<p>不支持的方法</p>")

    def _wants_json(self, request: HttpRequest) -> bool:
        accept = request.header("accept")
        return request.path.startswith("/api/") or "application/json" in accept

    def _post_login(self, request: HttpRequest) -> HttpResponse:
        form = request.form()
        provided = form.get("token", "")
        if tokens_match(self._token, provided.strip()):
            sid = self._new_session()
            resp = HttpResponse(303, body=b"")
            resp.add("Location", "/")
            resp.add("Cache-Control", "no-store")
            self._set_cookie(resp, sid)
            return resp
        return self._login_page(401, "令牌不正确")

    async def _issue_nonce(self, request_id: str, action: str) -> str:
        nonce = secrets.token_urlsafe(24)
        expires_at = self._now() + self._loaded.gateway.nonce_ttl_seconds
        await self._store.insert_nonce(nonce, request_id=request_id, action=action, expires_at=expires_at)
        return nonce

    async def _page_list(self) -> HttpResponse:
        await self._control.expire_due()
        await self._store.expire_nonces(self._now(), self._loaded.gateway.nonce_ttl_seconds)
        tickets = await self._store.list_open_controls()
        await self._scan_and_notify()
        badge = sum(1 for t in tickets if t["status"] in {"pending", "uncertain"})
        title = f"审批 ({badge})"
        chunks = [f"<h1>{html.escape(title)}</h1>"]
        if not tickets:
            chunks.append("<p>当前没有未结束的控制单。</p>")
        for ticket in tickets:
            chunks.append(await self._ticket_html(ticket, compact=True))
        return self._html(200, title, "".join(chunks))

    async def _page_ticket(self, request_id: str) -> HttpResponse:
        await self._control.expire_due()
        ticket = await self._store.get_control(request_id)
        if ticket is None:
            return self._html(404, "未找到", "<p>单据不存在</p>")
        body = await self._ticket_html(ticket, compact=False)
        badge = ticket["status"]
        return self._html(200, f"审批 {badge}", body)

    async def _ticket_html(self, ticket: dict[str, Any], *, compact: bool) -> str:
        request_id = ticket["request_id"]
        alias = ticket["alias"]
        status = ticket["status"]
        now = self._now()
        remaining = ""
        if status == "pending":
            left = int(ticket["expires_at"]) - now
            remaining = f"剩余 {max(0, left)} 秒"
        params = ticket.get("params_json") or "{}"
        try:
            params_obj = json.loads(params)
        except json.JSONDecodeError:
            params_obj = {}
        snapshot_block = ""
        runtime = await self._store.get_runtime(alias)
        snapshot = None
        collected = None
        reachable = False
        if runtime:
            reachable = bool(runtime.get("reachable"))
            collected = runtime.get("collected_at")
            raw = runtime.get("snapshot_json")
            if raw:
                try:
                    snapshot = json.loads(raw)
                except json.JSONDecodeError:
                    snapshot = None
        if snapshot is not None:
            snapshot_block = "<pre>" + html.escape(
                json.dumps(redact_value(snapshot), ensure_ascii=False, indent=2)
            ) + "</pre>"
            if collected is not None:
                snapshot_block = f"<p>快照时间 {int(collected)}</p>" + snapshot_block
        else:
            snapshot_block = "<p>无可用快照</p>"

        allowed, reason = await approval_preconditions(
            self._store, self._loaded, alias, now=now
        )
        command_sent = ticket["command_sent"]
        if command_sent is True:
            sent_label = "已发出"
        elif command_sent is False:
            sent_label = "确定未发出"
        else:
            sent_label = "尚未发出"
        error = ticket.get("error") or ""
        css = "ticket uncertain" if status == "uncertain" else "ticket"
        lock_note = ""
        if status == "uncertain":
            lock_note = "<p><strong>设备已锁定，需要确认</strong></p>"
        parts = [
            f"<article class=\"{css}\" id=\"{html.escape(request_id)}\">",
            lock_note,
            f"<p>状态：{html.escape(status)} {html.escape(remaining)}</p>",
            f"<p>设备：{html.escape(alias)}　操作：{html.escape(ticket['operation_id'])}</p>",
            "<p>参数：</p><pre>" + html.escape(json.dumps(params_obj, ensure_ascii=False, indent=2)) + "</pre>",
            "<p>命令：</p><pre>" + html.escape(ticket.get("command_text") or "") + "</pre>",
            f"<p>发出状态：{html.escape(sent_label)}"
            + (f"　单据错误：{html.escape(str(error))}" if error else "")
            + "</p>",
            "<p>现场快照：</p>" + snapshot_block,
            "<div class=\"reason\"><h2>模型填写，未核实</h2><p>"
            + html.escape(ticket.get("reason") or "")
            + "</p></div>",
        ]
        if status == "pending":
            approve_nonce = await self._issue_nonce(request_id, "approve")
            reject_nonce = await self._issue_nonce(request_id, "reject")
            refresh_nonce = await self._issue_nonce(request_id, "refresh")
            disabled = " disabled" if not allowed else ""
            hint = ""
            if not allowed:
                hint = f"<p>现在不能批准（{html.escape(reason)}）。请先刷新现场状态。设备离线或刷新失败时按钮保持不可用，单据到点过期。</p>"
            parts.append(
                hint
                + f"<form method=\"post\" action=\"/requests/{html.escape(request_id)}/refresh\">"
                f"<input type=\"hidden\" name=\"nonce\" value=\"{html.escape(refresh_nonce)}\">"
                "<button type=\"submit\">刷新现场状态</button></form>"
                f"<form method=\"post\" action=\"/requests/{html.escape(request_id)}/approve\">"
                f"<input type=\"hidden\" name=\"nonce\" value=\"{html.escape(approve_nonce)}\">"
                "<label>操作员名字 <input name=\"by\" required></label>"
                f"<button type=\"submit\"{disabled}>批准</button></form>"
                f"<form method=\"post\" action=\"/requests/{html.escape(request_id)}/reject\">"
                f"<input type=\"hidden\" name=\"nonce\" value=\"{html.escape(reject_nonce)}\">"
                "<label>操作员名字 <input name=\"by\" required></label>"
                "<button type=\"submit\">拒绝</button></form>"
            )
        if status == "uncertain":
            ack_nonce = await self._issue_nonce(request_id, "ack")
            note_required = bool(ticket.get("readback_error"))
            note_attr = " required" if note_required else ""
            parts.append(
                f"<form method=\"post\" action=\"/requests/{html.escape(request_id)}/ack\">"
                f"<input type=\"hidden\" name=\"nonce\" value=\"{html.escape(ack_nonce)}\">"
                "<label>操作员名字 <input name=\"by\" required></label>"
                f"<label>说明 <input name=\"note\"{note_attr}></label>"
                "<button type=\"submit\">确认</button></form>"
            )
        if compact:
            parts.append(f"<p><a href=\"/requests/{html.escape(request_id)}\">详情</a></p>")
        parts.append("</article>")
        return "".join(parts)

    async def _api_list(self) -> HttpResponse:
        await self._control.expire_due()
        tickets = await self._store.list_open_controls()
        items = []
        for ticket in tickets:
            items.append(self._public_ticket(ticket))
        return self._json(200, {"tickets": items})

    def _public_ticket(self, ticket: dict[str, Any]) -> dict[str, Any]:
        params = {}
        if ticket.get("params_json"):
            try:
                params = json.loads(ticket["params_json"])
            except json.JSONDecodeError:
                params = {}
        return {
            "request_id": ticket["request_id"],
            "device": ticket["alias"],
            "operation_id": ticket["operation_id"],
            "params": params,
            "reason": ticket["reason"],
            "status": ticket["status"],
            "command_text": ticket.get("command_text"),
            "command_sent": ticket["command_sent"],
            "error": ticket["error"],
            "requested_at": _as_int(ticket["requested_at"]),
            "expires_at": _as_int(ticket["expires_at"]),
            "readback_error": ticket.get("readback_error"),
            "lock_message": "设备已锁定，需要确认" if ticket["status"] == "uncertain" else None,
        }

    async def _post_action(self, request: HttpRequest, *, api: bool = False) -> HttpResponse:
        path = request.path
        prefix = "/api/requests/" if path.startswith("/api/") else "/requests/"
        rest = path[len(prefix) :]
        bits = [p for p in rest.split("/") if p]
        if len(bits) != 2:
            return self._json(404, {"error": "not_found"}) if api else self._html(404, "未找到", "<p>未找到</p>")
        request_id, action = bits[0], bits[1]
        if action not in {"approve", "reject", "ack", "refresh"}:
            return self._json(404, {"error": "not_found"}) if api else self._html(404, "未找到", "<p>未找到</p>")

        form = request.form()
        payload = request.json_body()
        def field(*names: str) -> str:
            for name in names:
                if name in form and form[name] != "":
                    return form[name]
                if name in payload and payload[name] is not None:
                    return str(payload[name])
            return ""

        if action == "refresh":
            ticket = await self._store.get_control(request_id)
            if ticket is None:
                return self._json(404, {"error": "not_found"}) if api else self._html(404, "未找到", "<p>单据不存在</p>")
            nonce = field("nonce")
            use_cookie = self._session_ok(request) and not self._token_header_ok(request)
            if use_cookie and not nonce:
                return self._unchanged(api, request_id, "missing_nonce")
            if nonce:
                consumed = await self._store.txn_consume_nonce(
                    nonce, request_id=request_id, action=action, now=self._now()
                )
                if not consumed["ok"]:
                    return self._unchanged(api, request_id, consumed["reason"])
            result = await self._reads.refresh_for_approval(ticket["alias"])
            if api:
                return self._json(200 if "error" not in result else 409, result)
            # GET 不改变单据；刷新只更新现场缓存，不改控制单状态。
            return HttpResponse(303, body=b"", headers=[("Location", f"/requests/{request_id}"), ("Cache-Control", "no-store")])

        ticket = await self._store.get_control(request_id)
        if ticket is None:
            return self._json(404, {"error": "not_found"}) if api else self._html(404, "未找到", "<p>单据不存在</p>")

        by = field("by", "decided_by", "acked_by").strip()
        nonce = field("nonce")
        note = field("note", "decision_note") or None
        use_cookie = self._session_ok(request) and not self._token_header_ok(request)
        if use_cookie and not nonce:
            return self._unchanged(api, request_id, "missing_nonce")
        if not by:
            return self._unchanged(api, request_id, "missing_operator")
        if nonce:
            consumed = await self._store.txn_consume_nonce(
                nonce, request_id=request_id, action=action, now=self._now()
            )
            if not consumed["ok"]:
                return self._unchanged(api, request_id, consumed["reason"])

        if action == "approve":
            allowed, reason = await approval_preconditions(
                self._store, self._loaded, ticket["alias"], now=self._now()
            )
            if not allowed:
                return self._unchanged(api, request_id, reason)
            result = await self._control.approve(request_id, decided_by=by)
            if not result["ok"]:
                return self._unchanged(api, request_id, result.get("reason") or "conflict")
            await self._scan_and_notify()
            return self._action_ok(api, request_id, result.get("ticket") or ticket)
        if action == "reject":
            result = await self._control.reject(request_id, decided_by=by, decision_note=note)
            if not result["ok"]:
                return self._unchanged(api, request_id, result.get("reason") or "conflict")
            await self._scan_and_notify()
            return self._action_ok(api, request_id, result.get("ticket") or ticket)
        result = await self._control.acknowledge(request_id, acked_by=by, decision_note=note)
        if not result["ok"]:
            return self._unchanged(api, request_id, result.get("reason") or "conflict")
        await self._scan_and_notify()
        return self._action_ok(api, request_id, result.get("ticket") or ticket)

    def _unchanged(self, api: bool, request_id: str, reason: str) -> HttpResponse:
        if api:
            return self._json(409, {"error": reason, "request_id": request_id})
        return self._html(
            409,
            "未改变",
            f"<p>单据未改变（{html.escape(reason)}）。</p><p><a href=\"/\">返回</a></p>",
        )

    def _action_ok(self, api: bool, request_id: str, ticket: dict[str, Any]) -> HttpResponse:
        if api:
            return self._json(200, {"ok": True, "ticket": self._public_ticket(ticket)})
        return HttpResponse(
            303,
            body=b"",
            headers=[("Location", f"/requests/{request_id}"), ("Cache-Control", "no-store")],
        )

    async def _scan_and_notify(self, *, initial: bool = False) -> None:
        tickets = await self._store.list_open_controls()
        pending = {t["request_id"] for t in tickets if t["status"] == "pending"}
        uncertain = {t["request_id"] for t in tickets if t["status"] == "uncertain"}
        new_pending = pending - self._known_pending
        new_uncertain = uncertain - self._known_uncertain
        self._known_pending = pending
        self._known_uncertain = uncertain
        if initial:
            return
        if new_pending:
            self._emit_notify("新的待审单", f"{len(new_pending)} 张待审控制单")
        if new_uncertain:
            self._emit_notify("设备已锁定，需要确认", f"{len(new_uncertain)} 张 uncertain 单据")

    def _emit_notify(self, title: str, message: str) -> None:
        # 通知文案不含令牌、账号和密钥。
        if self._notify is not None:
            try:
                self._notify(title, message)
                return
            except Exception as exc:
                if self._runtime_log is not None:
                    self._runtime_log.write(f"desktop notify failed error={type(exc).__name__}")
                return
        _notify_desktop(title, message, self._runtime_log)


def _as_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
