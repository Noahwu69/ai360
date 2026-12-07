"""AI 360 审批台：本机（仅 127.0.0.1）审批网页，与 ``approval_cli.py`` 等价的可信管理面。

列出 ``review`` 待审记录及其绑定（发起 Agent、工具、规范资源、参数指纹、
策略指纹是否与当前策略一致、剩余有效期），提供批准 / 驳回 / 撤销表单，并以
只读方式展示每条审批的 ``approval_events`` 审计。

**不重复业务逻辑**：所有状态变化都调用 ``approval_workflow`` 的
``approve`` / ``reject`` / ``expire_stale``；只读查询用 ``list_approvals`` /
``get_approval`` / ``approval_events``；"当前策略指纹"与 CLI 一样取
``approval_cli._current_fingerprint``，无法加载时失败即拒绝、不批准。自批、
策略已变化、已处理、已过期等拒绝全部由 ``approval_workflow`` 判定，本页只把
结果码翻成中文提示与 HTTP 状态码。

安全边界：

* 只监听 ``127.0.0.1``；每个请求的 ``Host`` 必须恰为 ``127.0.0.1:<端口>``
  （防 DNS 重绑定），``Origin``/``Sec-Fetch-Site`` 存在时必须同源。
* 一次性启动凭据（终端输入，不进 argv）换取会话；会话 Cookie 为
  ``HttpOnly; SameSite=Strict; Path=/``，有效期最长 900 秒。
* 每个会话一个随机 CSRF 令牌，所有 POST（含退出）都要求：同源 ``Origin``、
  有效会话、``csrf`` 字段与会话令牌常量时间比对一致。登录 POST 要求同源
  ``Origin``。
* 严格 CSP：``default-src 'none'``，脚本与样式只允许同源文件
  （``/approval.js``、``/approval.css``），无内联脚本或样式；禁止被嵌入框架。
* 只接受 GET 与 POST；其余方法 405。

边界（与 CLI 相同，如实说明）：审批人主体是登录管理员自报的身份，**不是认证**；
谁能拿到启动凭据，由运行本程序的操作者控制。
"""
from __future__ import annotations

import hmac
import html
import secrets
import socket
import sqlite3
import sys
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import approval_cli
import approval_workflow as aw
from approval_console_assets import CSS, JS

SESSION_SECONDS = 900
MAX_BODY = 4096
TTL_CHOICES = ((300, "5 分钟"), (900, "15 分钟（默认）"), (1800, "30 分钟"), (3600, "1 小时"))
FILTERS = (("PENDING", "待审批"), ("APPROVED", "已批准"), ("CONSUMED", "已使用"),
           ("REJECTED", "已驳回"), ("EXPIRED", "已过期"), ("INVALIDATED", "已作废"),
           ("ALL", "全部"))

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

# 结果码 → (HTTP 状态, 提示类别, 中文标题)。中文说明取 approval_workflow.RESULT_MESSAGES。
_OUTCOMES = {
    aw.APPROVED: (303, "ok", "已批准"),
    aw.REJECTED: (303, "ok", "已驳回"),
    aw.APPROVAL_SELF_APPROVAL_FORBIDDEN: (403, "refused", "已拒绝：不能自批"),
    aw.APPROVAL_INVALID_APPROVER: (400, "refused", "已拒绝：审批人无效"),
    aw.APPROVAL_INVALID_ARGUMENT: (400, "refused", "已拒绝：参数无效"),
    aw.APPROVAL_NOT_FOUND: (404, "refused", "找不到审批"),
    aw.APPROVAL_NOT_PENDING: (409, "refused", "已拒绝：状态不允许"),
    aw.APPROVAL_EXPIRED: (409, "refused", "已拒绝：已过期"),
    aw.APPROVAL_POLICY_CHANGED: (409, "refused", "已拒绝：策略已变化"),
    aw.APPROVAL_STORE_UNAVAILABLE: (503, "error", "审批存储不可用"),
}
_EXTRA = {
    aw.APPROVAL_SELF_APPROVAL_FORBIDDEN: "本次尝试已记入审批审计，审批状态未改变。",
    aw.APPROVAL_POLICY_CHANGED: "审批已作废，之后即使策略改回也不会恢复。",
    "POLICY_UNAVAILABLE": "无法加载该 Agent 的当前策略，未批准（失败即拒绝），记录未改动。",
}
_STATE_CLASS = {s: "s-" + s.lower() for s in aw.STATES}
_EVENT_CLASS = {"APPROVED": "e-ok", "CONSUMED": "e-ok", "REJECTED": "e-bad",
                "CONSUME_REJECTED": "e-bad", "DECISION_REFUSED": "e-bad",
                "INVALIDATED": "e-warn", "EXPIRED": "e-warn", "PENDING": "e-info"}


def _e(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


class ApprovalConsole(ThreadingHTTPServer):
    """本机审批台。``fingerprint(principal_id)`` 返回当前策略指纹或 None。"""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, store, *, bootstrap_token: str,
                 session_seconds: int = SESSION_SECONDS, fingerprint=None):
        from sqlite_store import SQLiteSecurityStore
        if not isinstance(store, SQLiteSecurityStore):
            raise ValueError("invalid store")
        if (type(bootstrap_token) is not str or not 32 <= len(bootstrap_token) <= 256
                or not bootstrap_token.isascii() or not bootstrap_token.isprintable()):
            raise ValueError("bootstrap token must be 32-256 printable ASCII characters")
        if (type(address) is not tuple or len(address) != 2 or address[0] != "127.0.0.1"
                or type(session_seconds) is not int or not 1 <= session_seconds <= SESSION_SECONDS):
            raise ValueError("loopback address and bounded session required")
        super().__init__(address, _Handler)
        self.store = store
        self.fingerprint = fingerprint or approval_cli._current_fingerprint
        self.cookie_name = "ai360_approval_" + secrets.token_hex(8)
        self.origin = "http://127.0.0.1:" + str(self.server_port)
        self.host = "127.0.0.1:" + str(self.server_port)
        self._bootstrap = bootstrap_token
        self._bootstrap_deadline = time.monotonic() + session_seconds
        self._session_seconds = session_seconds
        self._sessions: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(16)

    # --- 连接数上限：超出直接断开，不排队 ---
    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        pass  # 不记录路径、Cookie 或表单内容

    # --- 会话 ---
    def login(self, token) -> str | None:
        with self._lock:
            if time.monotonic() >= self._bootstrap_deadline:
                self._bootstrap = None
            if (self._bootstrap is None or type(token) is not str
                    or not hmac.compare_digest(self._bootstrap.encode(), token.encode("utf-8"))):
                return None
            self._bootstrap = None  # 一次性
            sid = secrets.token_urlsafe(32)
            self._sessions[sid] = {"expires": time.monotonic() + self._session_seconds,
                                   "csrf": secrets.token_urlsafe(32), "approver": ""}
            return sid

    def session(self, sid) -> dict | None:
        with self._lock:
            entry = self._sessions.get(sid)
            if entry is None:
                return None
            if entry["expires"] <= time.monotonic():
                self._sessions.pop(sid, None)
                return None
            return entry

    def remember_approver(self, sid, approver):
        with self._lock:
            if sid in self._sessions:
                self._sessions[sid]["approver"] = approver

    def revoke(self, sid):
        with self._lock:
            self._sessions.pop(sid, None)

    def server_close(self):
        with self._lock:
            self._sessions.clear()
            self._bootstrap = None
        super().server_close()


# --- 页面 ---------------------------------------------------------------------

def _layout(title: str, body: str, *, session: dict | None = None, narrow=False) -> str:
    user = ""
    if session is not None:
        who = session["approver"]
        user = (f'<div class="session"><span>{"当前审批人：" + _e(who) if who else "已登录（管理员会话）"}</span>'
                f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{_e(session["csrf"])}">'
                f'<button class="small" type="submit">退出</button></form></div>')
    return (f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="color-scheme" content="light dark"><title>{_e(title)} · AI 360 审批台</title>'
            f'<link rel="stylesheet" href="/approval.css"><script src="/approval.js" defer></script></head>'
            f'<body><main class="wrap{" narrow" if narrow else ""}">'
            f'<header class="app-header"><div><p class="app-brand">AI 360</p>'
            f'<h1>审批台<span class="tag">仅本机</span><span class="tag">管理员</span></h1>'
            f'<p class="lead">处理策略判定为“需审核”的工具调用。批准只对绑定的那一次调用有效一次，'
            f'执行前还会按当前策略再查一次。</p></div>{user}</header>{body}</main></body></html>')


def _notice(kind: str, title: str, message: str, code: str | None = None) -> str:
    tail = f' <code>{_e(code)}</code>' if code else ""
    return (f'<div class="notice {kind}" role="{"alert" if kind in ("refused", "error") else "status"}">'
            f'<strong>{_e(title)}</strong>{_e(message)}{tail}</div>')


def _outcome_notice(code: str, extra: str | None = None) -> str:
    _, kind, title = _OUTCOMES.get(code, (409, "refused", "未完成"))
    message = aw.RESULT_MESSAGES.get(code, code)
    more = _EXTRA.get(extra or code)
    return _notice(kind, title, message + ("。" + more if more else ""), code)


def _login_page(error: str | None = None) -> str:
    body = (_notice("refused", "无法进入", error) if error else "") + (
        '<section class="card" aria-labelledby="login-title"><h2 id="login-title">管理员登录</h2>'
        '<p class="note">请在独立管理浏览器会话中打开，勿与员工或 Agent 共用会话。'
        '凭据只能使用一次，由启动审批台的终端输入。</p>'
        '<form method="post" action="/login"><label for="token">一次性启动凭据</label>'
        '<input id="token" name="token" type="password" autocomplete="off" required minlength="32" maxlength="256">'
        '<div class="actions"><button class="primary" type="submit">进入审批台</button></div></form></section>')
    return _layout("登录", body, narrow=True)


def _error_page(message: str, session=None) -> str:
    return _layout("出错", _notice("error", "无法完成", message)
                   + '<p><a href="/">返回审批台</a></p>', session=session, narrow=session is None)


def _remaining(row: dict, now: float) -> tuple[str, str]:
    """返回（倒计时 HTML，截止说明）。只有 PENDING/APPROVED 有倒计时。"""
    if row["state"] not in ("PENDING", "APPROVED"):
        return "—", ""
    left = row["expires_at"] - now
    prefix = "待审剩余 " if row["state"] == "PENDING" else "可用剩余 "
    if left <= 0:
        text = "已到期"
    else:
        s = int(left)
        text = prefix + (f"{s // 3600} 小时 {s % 3600 // 60} 分" if s >= 3600 else
                         f"{s // 60} 分 {s % 60:02d} 秒" if s >= 60 else f"{s} 秒")
    label = "待审截止" if row["state"] == "PENDING" else "使用截止"
    return (f'<time class="countdown" datetime="{_e(approval_cli._time(row["expires_at"]))}" '
            f'data-prefix="{prefix}" data-remaining="{max(0.0, left):.0f}">{_e(text)}</time>', label)


def _policy_status(server, row: dict, cache: dict) -> tuple[str, str]:
    """（状态键, 徽标 HTML）。状态键：match / changed / unknown / na。"""
    if row["state"] not in ("PENDING", "APPROVED"):
        return "na", "—"
    principal = row["principal_id"]
    if principal not in cache:
        cache[principal] = server.fingerprint(principal)
    current = cache[principal]
    if current is None:
        return "unknown", '<span class="badge p-unknown">无法加载当前策略</span>'
    if current == row["policy_fingerprint"]:
        return "match", '<span class="badge p-match">与当前策略一致</span>'
    return "changed", '<span class="badge p-changed">策略已变化</span>'


def _badge(row: dict) -> str:
    return (f'<span class="badge {_STATE_CLASS.get(row["state"], "")}">'
            f'{_e(approval_cli.STATE_LABELS.get(row["state"], row["state"]))}</span>')


def _resource(row) -> str:
    return _e(row["resource"]) if row["resource"] is not None else "（无）"


def _list_page(server, session, state: str, rows: list[dict], counts: dict, notice: str = "") -> str:
    now = aw._now()
    cache: dict = {}
    current = ' aria-current="page"'
    tabs = "".join(
        f'<li><a href="/?state={key}"{current if key == state else ""}>{label}'
        f'{"（" + str(counts.get(key, 0)) + "）" if key != "ALL" else ""}</a></li>'
        for key, label in FILTERS)
    stats = "".join(
        f'<li class="{_STATE_CLASS[key]}"><b>{counts.get(key, 0)}</b><span>{label}</span></li>'
        for key, label in FILTERS if key != "ALL")
    body_rows = []
    for row in rows:
        countdown, _ = _remaining(row, now)
        _, policy = _policy_status(server, row, cache)
        aid = row["approval_id"]
        body_rows.append(
            f'<tr><td data-label="状态">{_badge(row)}</td>'
            f'<td data-label="发起 Agent">{_e(row["principal_id"])}<span class="sub">适配器 {_e(row["adapter_id"])}</span></td>'
            f'<td data-label="工具与资源"><span class="mono">{_e(row["tool_name"])}</span>'
            f'<span class="sub mono">{_resource(row)}</span></td>'
            f'<td data-label="风险"><span class="risk r-{_e(row["risk_level"])}">{_e(row["risk_level"])}</span></td>'
            f'<td data-label="参数指纹"><code title="{_e(row["parameter_sha256"])}">{_e(row["parameter_sha256"][:12])}…</code></td>'
            f'<td data-label="策略">{policy}</td>'
            f'<td data-label="剩余时间">{countdown}</td>'
            f'<td><a class="button small" href="/approval/{_e(aid)}" '
            f'aria-label="查看并处理 {_e(row["principal_id"])} 的 {_e(row["tool_name"])} 审批">'
            f'{"处理" if row["state"] in ("PENDING", "APPROVED") else "查看"}</a></td></tr>')
    if not body_rows:
        body_rows.append('<tr><td class="empty" colspan="8">没有符合条件的审批记录。</td></tr>')
    shown = dict(FILTERS)[state]
    body = (notice
            + f'<ul class="stats" aria-label="各状态数量（最近 {aw.MAX_LIST} 条内）">{stats}</ul>'
            + '<div class="toolbar"><ul class="filters" aria-label="按状态筛选">' + tabs + '</ul>'
            + f'<form method="post" action="/expire"><input type="hidden" name="csrf" value="{_e(session["csrf"])}">'
            + '<button class="small" type="submit">清理到期记录</button></form></div>'
            + f'<div class="table-wrap"><table aria-label="审批列表：{_e(shown)}"><thead><tr>'
            + '<th scope="col">状态</th><th scope="col">发起 Agent</th><th scope="col">工具与规范资源</th>'
            + '<th scope="col">风险</th><th scope="col">参数指纹</th><th scope="col">策略指纹</th>'
            + '<th scope="col">剩余时间</th><th scope="col"><span class="sub">操作</span></th></tr></thead>'
            + '<tbody>' + "".join(body_rows) + '</tbody></table></div>'
            + f'<p class="note">最多显示最近 {aw.MAX_LIST} 条。审批编号由被拦截请求派生，只是引用、不是凭证；'
            + '能否执行取决于库内绑定、状态、有效期与当前策略。审批人身份为自报，不是认证。</p>')
    return _layout("审批列表", body, session=session)


def _detail_page(server, session, row: dict, events: list[dict], notice: str = "") -> str:
    now = aw._now()
    aid = row["approval_id"]
    countdown, deadline_label = _remaining(row, now)
    policy_key, policy_badge = _policy_status(server, row, {})
    effective = approval_cli._effective_state(row, now)
    t = approval_cli._time
    items = [
        ("审批编号", f'<code>{_e(aid)}</code>'),
        ("发起 Agent", _e(row["principal_id"])),
        ("适配器 / 来源", f'{_e(row["adapter_id"])} / {_e(row["source_id"])}'),
        ("工具", f'<code>{_e(row["tool_name"])}</code>'),
        ("规范资源", f'<code>{_resource(row)}</code>'),
        ("参数指纹", f'<code title="{_e(row["parameter_sha256"])}">{_e(row["parameter_sha256"][:16])}…</code>'),
        ("业务操作", f'<code>{_e(row["operation_id"])}</code>'),
        ("风险等级", f'<span class="risk r-{_e(row["risk_level"])}">{_e(row["risk_level"])}</span>'),
        ("判定原因", f'{_e(row["reason"])} <span class="sub">{_e(row["reason_code"])}</span>'),
        ("策略", f'{_e(row["policy_version"])} · 指纹 <code title="{_e(row["policy_fingerprint"])}">'
               f'{_e(row["policy_fingerprint"][:16])}…</code>' + (" " + policy_badge if policy_key != "na" else "")),
        ("创建时间", _e(t(row["created_at"]))),
        ("到期时间", _e(t(row["expires_at"]))),
    ]
    if row["decided_by"]:
        items.append(("审批人", f'{_e(row["decided_by"])} <span class="sub">{_e(t(row["decided_at"]))}</span>'))
    if row["decision_note"]:
        items.append(("备注", _e(row["decision_note"])))
    if row["consumed_request_id"]:
        items.append(("已用于请求", f'<code>{_e(row["consumed_request_id"])}</code> '
                                  f'<span class="sub">{_e(t(row["consumed_at"]))}</span>'))
    items.append(("原拦截请求", f'<code>{_e(row["review_request_id"])}</code>'))
    binding = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in items)

    warn = ""
    if policy_key == "changed":
        warn = _notice("warn", "策略已变化", "该 Agent 的当前策略与发起时不同：批准会直接作废此审批。"
                       "请驳回，或让 Agent 按当前策略重新发起。")
    elif policy_key == "unknown":
        warn = _notice("warn", "无法加载当前策略", "无法确认当前策略，审批台不会批准（失败即拒绝）。")

    decision = _decision_forms(session, row, policy_key, now)
    timeline = []
    for ev in events:
        actor = ev["actor_id"] or "系统"
        kind = {"agent": "Agent", "approver": "审批人", "system": "系统"}.get(ev["actor_kind"], ev["actor_kind"])
        req = f' · 请求 <code title="{_e(ev["request_id"])}">{_e(str(ev["request_id"])[:12])}…</code>' \
            if ev["request_id"] else ""
        timeline.append(
            f'<li class="{_EVENT_CLASS.get(ev["action"], "")}"><span class="what">'
            f'#{_e(ev["event_seq"])} {_e(approval_cli.ACTION_LABELS.get(ev["action"], ev["action"]))}</span>'
            f' <span class="sub">{_e(t(ev["created_at"]))}</span>'
            f'<div class="meta">{_e(kind)} {_e(actor)} · <code>{_e(ev["reason_code"])}</code>{req}</div></li>')
    events_html = ('<ol class="timeline">' + "".join(timeline) + '</ol>') if timeline \
        else '<p class="note">暂无审批事件。</p>'

    body = (f'<a class="back" href="/?state={"PENDING" if row["state"] == "PENDING" else "ALL"}">← 返回列表</a>'
            + notice
            + '<div class="detail-grid"><div>'
            + '<section class="card" aria-labelledby="binding-title">'
            + f'<div class="status-line">{_badge(row)}'
            + (f'<span>{_e(effective)}</span>' if effective != approval_cli.STATE_LABELS.get(row["state"]) else "")
            + (f'<span class="sub">{deadline_label}</span>{countdown}' if deadline_label else "")
            + '</div><h2 id="binding-title">审批绑定</h2>'
            + '<p class="note">执行时 Agent、工具、规范资源、参数指纹任何一项不同都会被拒绝，且不消耗审批。</p>'
            + f'<dl class="binding">{binding}</dl>{warn}</section>'
            + '<section class="card" aria-labelledby="events-title"><h2 id="events-title">审批审计</h2>'
            + '<p class="note">只读，按发生顺序；记录不可修改或删除。</p>' + events_html + '</section>'
            + '</div><div>' + decision + '</div></div>')
    return _layout("审批详情", body, session=session)


def _decision_forms(session, row: dict, policy_key: str, now: float) -> str:
    aid = _e(row["approval_id"])
    csrf = f'<input type="hidden" name="csrf" value="{_e(session["csrf"])}">'
    forbidden = _e(f'{row["principal_id"]} {row["adapter_id"]}')
    expired = row["state"] in ("PENDING", "APPROVED") and not now < row["expires_at"]

    def approver_field(prefix: str) -> str:
        return (f'<label for="{prefix}-approver">审批人主体<span class="hint" id="{prefix}-approver-hint">'
                f'字母或数字开头，可含 _ . : -，最多 128 字符。不得填写发起 Agent '
                f'（{_e(row["principal_id"])}）或其适配器（{_e(row["adapter_id"])}）。</span></label>'
                f'<input id="{prefix}-approver" name="approver" type="text" required maxlength="128" '
                f'autocomplete="off" spellcheck="false" value="{_e(session["approver"])}" '
                f'data-forbidden="{forbidden}" aria-describedby="{prefix}-approver-hint {prefix}-approver-warning">'
                f'<p class="self-warning" id="{prefix}-approver-warning" role="alert"></p>')

    def note_field(prefix: str) -> str:
        return (f'<label for="{prefix}-note">备注<span class="hint">可选，单行，不超过 {aw.MAX_NOTE_CHARS} 字。</span></label>'
                f'<input id="{prefix}-note" name="note" type="text" maxlength="{aw.MAX_NOTE_CHARS}" autocomplete="off">')

    if expired:
        return ('<section class="card decision" aria-labelledby="decision-title"><h2 id="decision-title">处理</h2>'
                + _notice("warn", "已到期", "该审批已到期，不能再批准或使用。点击“清理到期记录”可将其标记为已过期。")
                + '</section>')
    if row["state"] == "PENDING":
        can_approve = policy_key == "match"
        ttl = "".join(f'<option value="{v}"{" selected" if v == int(aw.DEFAULT_APPROVAL_TTL_SECONDS) else ""}>{l}</option>'
                      for v, l in TTL_CHOICES)
        approve = (f'<form method="post" action="/approval/{aid}/approve" '
                   f'data-confirm="确认批准？批准后该调用可在有效期内执行一次。">{csrf}'
                   f'<h3>批准</h3>{approver_field("approve")}{note_field("approve")}'
                   f'<label for="approve-ttl">批准后有效期</label><select id="approve-ttl" name="ttl"'
                   f'{"" if can_approve else " disabled"}>{ttl}</select>'
                   f'<div class="actions"><button class="primary" type="submit"{"" if can_approve else " disabled"}>'
                   f'批准（单次有效）</button></div>'
                   + ("" if can_approve else '<p class="note">当前策略与发起时不一致或无法加载，已停用批准。</p>')
                   + '</form>')
        reject = (f'<form method="post" action="/approval/{aid}/reject">{csrf}<h3>驳回</h3>'
                  f'{approver_field("reject")}{note_field("reject")}'
                  f'<div class="actions"><button class="danger" type="submit">驳回</button></div></form>')
        return ('<section class="card decision" aria-labelledby="decision-title"><h2 id="decision-title">处理</h2>'
                '<p class="note">审批人不能是发起该请求的 Agent（职责分离）。批准前会按当前策略重算指纹；'
                '不一致即作废。</p>' + approve + reject + '</section>')
    if row["state"] == "APPROVED":
        revoke = (f'<form method="post" action="/approval/{aid}/reject" '
                  f'data-confirm="确认撤销这条尚未使用的批准？">{csrf}'
                  f'{approver_field("reject")}{note_field("reject")}'
                  f'<div class="actions"><button class="danger" type="submit">撤销批准</button></div></form>')
        return ('<section class="card decision" aria-labelledby="decision-title"><h2 id="decision-title">撤销</h2>'
                '<p class="note">已批准但尚未使用。撤销后状态为“已驳回”，原批准人保留，备注记录撤销人。</p>'
                + revoke + '</section>')
    return ('<section class="card decision" aria-labelledby="decision-title"><h2 id="decision-title">处理</h2>'
            f'<p class="note">该审批为“{_e(approval_cli.STATE_LABELS.get(row["state"], row["state"]))}”，'
            '是终态，不能再操作。</p></section>')


# --- 请求处理 -----------------------------------------------------------------

class _Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ApprovalConsole

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(5)
        self._timer = threading.Timer(5, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def _expire(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        self._timer.cancel()
        super().finish()

    # --- 发送 ---
    def _send(self, status: int, body: bytes | str, *, ctype="text/html; charset=utf-8",
              location: str | None = None, cookie: str | None = None, allow: str | None = None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # 不用 no-referrer：Chrome 在 no-referrer 下对表单 POST 发送 "Origin: null"，
        # 同源校验就无法区分本页与沙箱/跨站页面。same-origin 不向其他站点泄露地址。
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", _CSP)
        if location:
            self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if allow:
            self.send_header("Allow", allow)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        self.close_connection = True

    def _cookie(self, sid: str, max_age: int) -> str:
        return (f"{self.server.cookie_name}={sid}; HttpOnly; SameSite=Strict; Path=/; "
                f"Max-Age={max_age}")

    # --- 边界检查 ---
    def _boundary(self, post: bool) -> None:
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or hosts[0] != self.server.host:
            raise _Refused(403, "主机名不符：请通过 " + self.server.origin + " 访问审批台。")
        origins = self.headers.get_all("Origin", [])
        if len(origins) > 1 or (origins and origins[0] != self.server.origin):
            raise _Refused(403, "请求来源不符（Origin 校验失败），已拒绝。")
        if post and not origins:
            raise _Refused(403, "缺少请求来源（Origin），已拒绝。")
        sites = self.headers.get_all("Sec-Fetch-Site", [])
        allowed = ("same-origin",) if post else ("same-origin", "none")
        if len(sites) > 1 or (sites and sites[0] not in allowed):
            raise _Refused(403, "跨站请求已拒绝。")

    def _sid(self) -> tuple[str | None, dict | None]:
        values = self.headers.get_all("Cookie", [])
        if len(values) != 1:
            return None, None
        try:
            names = [part.strip().split("=", 1)[0] for part in values[0].split(";")]
            if names.count(self.server.cookie_name) != 1:
                return None, None
            jar = SimpleCookie()
            jar.load(values[0])
            sid = jar[self.server.cookie_name].value
        except (KeyError, CookieError, ValueError):
            return None, None
        session = self.server.session(sid)
        return (sid, session) if session is not None else (None, None)

    def _form(self, fields: set[str], required: set[str]) -> dict[str, str]:
        if self.headers.get_all("Transfer-Encoding", []):
            raise _Refused(400, "请求格式无效。")
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            raise _Refused(415, "请求格式无效：只接受表单提交。")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= MAX_BODY:
            raise _Refused(400, "请求格式无效。")
        try:
            raw = self.rfile.read(int(lengths[0]))
            text = raw.decode("utf-8")
            parsed = parse_qs(text, keep_blank_values=True, strict_parsing=True, max_num_fields=8)
        except (OSError, UnicodeDecodeError, ValueError):
            raise _Refused(400, "请求格式无效。") from None
        if any(len(v) != 1 for v in parsed.values()) or not set(parsed) <= fields \
                or not required <= set(parsed):
            raise _Refused(400, "请求字段无效。")
        return {k: v[0] for k, v in parsed.items()}

    def _csrf(self, session: dict, form: dict) -> None:
        token = form.get("csrf", "")
        if not hmac.compare_digest(session["csrf"].encode(), token.encode("utf-8")):
            raise _Refused(403, "请求校验失败（CSRF 令牌无效），未执行任何操作。请刷新页面后重试。")

    # --- 方法 ---
    def _not_allowed(self):
        self._send(405, _error_page("不支持的请求方法。"), allow="GET, POST")

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_TRACE = do_CONNECT = _not_allowed

    def do_GET(self):
        session = None
        try:
            self._boundary(post=False)
            parsed = urlsplit(self.path)
            if parsed.path == "/approval.css" and not parsed.query:
                return self._send(200, CSS, ctype="text/css; charset=utf-8")
            if parsed.path == "/approval.js" and not parsed.query:
                return self._send(200, JS, ctype="text/javascript; charset=utf-8")
            sid, session = self._sid()
            if session is None:
                if parsed.path == "/":
                    return self._send(200, _login_page())
                return self._send(401, _login_page("会话已失效或未登录，请重新进入。"))
            args = self._query(parsed.query, {"state", "done"})
            if parsed.path == "/":
                state = args.get("state", "PENDING")
                if state not in dict(FILTERS) or "done" in args:
                    raise _Refused(400, "筛选条件无效。")
                return self._list(session, state)
            if parsed.path.startswith("/approval/"):
                aid = parsed.path[len("/approval/"):]
                done = args.get("done")
                if "state" in args or (done is not None and done not in (aw.APPROVED, aw.REJECTED)):
                    raise _Refused(400, "参数无效。")
                notice = _outcome_notice(done) if done in (aw.APPROVED, aw.REJECTED) else ""
                return self._detail(session, aid, notice)
            raise _Refused(404, "页面不存在。")
        except _Refused as refused:
            self._send(refused.status, _error_page(refused.message, session))
        except (aw.ApprovalStoreUnavailable, sqlite3.Error):
            self._send(503, _error_page(aw.RESULT_MESSAGES[aw.APPROVAL_STORE_UNAVAILABLE], session))
        except Exception as exc:  # SecurityStoreError 等：不猜测
            if _is_store_error(exc):
                return self._send(503, _error_page(aw.RESULT_MESSAGES[aw.APPROVAL_STORE_UNAVAILABLE], session))
            raise

    def _query(self, query: str, allowed: set[str]) -> dict[str, str]:
        if not query:
            return {}
        if len(query) > 256:
            raise _Refused(400, "参数无效。")
        try:
            parsed = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=4)
        except ValueError:
            raise _Refused(400, "参数无效。") from None
        if any(len(v) != 1 for v in parsed.values()) or not set(parsed) <= allowed:
            raise _Refused(400, "参数无效。")
        return {k: v[0] for k, v in parsed.items()}

    def _list(self, session, state, notice="", status=200):
        rows = aw.list_approvals(self.server.store, state=None if state == "ALL" else state)
        everything = rows if state == "ALL" else aw.list_approvals(self.server.store)
        counts: dict[str, int] = {}
        for row in everything:
            counts[row["state"]] = counts.get(row["state"], 0) + 1
        return self._send(status, _list_page(self.server, session, state, rows, counts, notice))

    def _detail(self, session, aid, notice="", status=200):
        row = aw.get_approval(self.server.store, aid) if aw.valid_approval_id(aid) else None
        if row is None:
            raise _Refused(404, aw.RESULT_MESSAGES[aw.APPROVAL_NOT_FOUND] + "。")
        events = aw.approval_events(self.server.store, aid)
        return self._send(status, _detail_page(self.server, session, row, events, notice))

    def do_POST(self):
        session = None
        try:
            self._boundary(post=True)
            path = urlsplit(self.path)
            if path.query:
                raise _Refused(400, "参数无效。")
            if path.path == "/login":
                form = self._form({"token"}, {"token"})
                sid = self.server.login(form["token"])
                if sid is None:
                    return self._send(401, _login_page(
                        "凭据无效、已使用或已过期。请在终端重新启动审批台以获取新的一次性凭据。"))
                return self._send(303, b"", location="/", cookie=self._cookie(sid, self.server._session_seconds))
            sid, session = self._sid()
            if session is None:
                return self._send(401, _login_page("会话已失效或未登录，请重新进入。"))
            if path.path == "/logout":
                form = self._form({"csrf"}, {"csrf"})
                self._csrf(session, form)
                self.server.revoke(sid)
                return self._send(303, b"", location="/", cookie=self._cookie("", 0))
            if path.path == "/expire":
                form = self._form({"csrf"}, {"csrf"})
                self._csrf(session, form)
                count = aw.expire_stale(self.server.store)
                return self._list(session, "ALL", _notice(
                    "ok", "已清理", f"已将 {count} 条到期记录标记为“已过期”。"))
            parts = path.path.split("/")
            if len(parts) == 4 and parts[1] == "approval" and parts[3] in ("approve", "reject"):
                aid, action = parts[2], parts[3]
                fields = {"csrf", "approver", "note"} | ({"ttl"} if action == "approve" else set())
                form = self._form(fields, {"csrf", "approver"})
                self._csrf(session, form)
                return self._decide(sid, session, aid, action, form)
            raise _Refused(404, "页面不存在。")
        except _Refused as refused:
            self._send(refused.status, _error_page(refused.message, session))
        except (aw.ApprovalStoreUnavailable, sqlite3.Error):
            self._send(503, _error_page(aw.RESULT_MESSAGES[aw.APPROVAL_STORE_UNAVAILABLE], session))
        except Exception as exc:
            if _is_store_error(exc):
                return self._send(503, _error_page(aw.RESULT_MESSAGES[aw.APPROVAL_STORE_UNAVAILABLE], session))
            raise

    def _decide(self, sid, session, aid, action, form):
        store = self.server.store
        if not aw.valid_approval_id(aid):
            raise _Refused(404, aw.RESULT_MESSAGES[aw.APPROVAL_NOT_FOUND] + "。")
        approver = form["approver"].strip()
        note = form.get("note", "").strip() or None
        extra = None
        if action == "approve":
            ttl_text = form.get("ttl", str(int(aw.DEFAULT_APPROVAL_TTL_SECONDS)))
            if not ttl_text.isascii() or not ttl_text.isdigit() or len(ttl_text) > 6:
                result = aw.ApprovalActionResult(aw.APPROVAL_INVALID_ARGUMENT)
            else:
                # 与 approval_cli.cmd_approve 相同：先取记录，按当前策略重算指纹，无法加载即不批准。
                row = aw.get_approval(store, aid)
                if row is None:
                    result = aw.ApprovalActionResult(aw.APPROVAL_NOT_FOUND)
                else:
                    current = self.server.fingerprint(row["principal_id"])
                    if current is None:
                        result, extra = aw.ApprovalActionResult(aw.APPROVAL_STORE_UNAVAILABLE), "POLICY_UNAVAILABLE"
                    else:
                        result = aw.approve(store, aid, approver, note=note, ttl_seconds=int(ttl_text),
                                            current_policy_fingerprint=current)
        else:
            result = aw.reject(store, aid, approver, note=note)
        if result.ok:
            self.server.remember_approver(sid, approver)
            return self._send(303, b"", location=f"/approval/{quote(aid)}?done={result.code}")
        status = _OUTCOMES.get(result.code, (409,))[0]
        if result.code == aw.APPROVAL_NOT_FOUND:
            raise _Refused(404, aw.RESULT_MESSAGES[aw.APPROVAL_NOT_FOUND] + "。")
        notice = _outcome_notice(result.code, extra)
        if result.code == aw.APPROVAL_STORE_UNAVAILABLE and extra is None:
            return self._send(503, _error_page(aw.RESULT_MESSAGES[aw.APPROVAL_STORE_UNAVAILABLE], session))
        return self._detail(session, aid, notice, status=status)


def _is_store_error(exc: BaseException) -> bool:
    from sqlite_store import SecurityStoreError
    return isinstance(exc, SecurityStoreError)


def main(argv: list[str] | None = None) -> int:
    import argparse
    import getpass
    parser = argparse.ArgumentParser(prog="approval_console.py",
                                     description="AI 360 本机审批台（仅 127.0.0.1）")
    parser.add_argument("--db", help="SQLite 权威库路径（默认取 AI360_SQLITE_DB）")
    parser.add_argument("--port", type=int, default=0, help="监听端口（默认随机）")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("端口无效")
    try:
        store = approval_cli._store(args.db)
    except aw.ApprovalStoreUnavailable as exc:
        print(f"审批存储不可用：{exc}", file=sys.stderr)
        return approval_cli.EXIT_UNAVAILABLE
    token = getpass.getpass("一次性启动凭据（至少 32 个 ASCII 字符，不会回显）：")
    try:
        server = ApprovalConsole(("127.0.0.1", args.port), store, bootstrap_token=token)
    except ValueError as exc:
        print(f"无法启动：{exc}", file=sys.stderr)
        return approval_cli.EXIT_USAGE
    del token
    with server:
        print("审批台：", server.origin, "（Ctrl+C 退出）", flush=True)
        try:
            server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
