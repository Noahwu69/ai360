"""审批台（approval_console.py）HTTP 层测试。

覆盖：仅 127.0.0.1、Host/Origin/Sec-Fetch-Site 边界、一次性登录、会话 Cookie 属性、
CSRF、请求方法、批准/驳回/撤销流程、自批与策略变化的拒绝、各类错误码、
严格 CSP（无内联脚本或样式）、HTML 转义，以及只读审批审计展示。
所有状态变化都由 approval_workflow 完成，这里只核对 HTTP 行为与落库结果。
"""
from __future__ import annotations

import http.client
import re
import sqlite3
import threading
from urllib.parse import urlencode

import pytest

import agent_policies
import approval_console as ac
import approval_workflow as aw
from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway

AGENT = "Assistant-001"
TOOL = "execute_action"
RESOURCE = "ops/restart-service"
APPROVER = "admin-zhang"
TOKEN = "t" * 40


@pytest.fixture
def review_policy(monkeypatch):
    policy = agent_policies.AGENT_POLICIES[AGENT]
    monkeypatch.setitem(policy, "allowed_resources", list(policy["allowed_resources"]) + [RESOURCE])
    monkeypatch.setitem(policy, "tools", {**policy["tools"], TOOL: {"risk_level": "high", "action": "review"}})
    return policy


@pytest.fixture
def store(tmp_path):
    db = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    db.initialize()
    return db


class Host:
    def __init__(self, store):
        self.gateway = ToolGateway(store=store)
        self.adapter = self.gateway.enroll_local_agent(adapter_id="adp-1", principal_id=AGENT, source_id="src-1")
        self._n = 0

    def call(self, resource=RESOURCE, *, approval_id=None):
        self._n += 1
        op = self.gateway.register_local_operation(self.adapter, operation_id=f"op-{self._n}",
                                                   tool_name=TOOL, resource=resource)
        return self.adapter.submit(AgentIntent(f"c-{self._n}", TOOL, resource, approval_id=approval_id),
                                   operation=op)

    def pending(self, resource=RESOURCE):
        result = self.call(resource)
        assert result.reason_code == "APPROVAL_PENDING"
        return aw.approval_id_for_request(result.request_id)


class Client:
    """直接用 http.client 发请求，便于构造任意 Host / Origin / Cookie。"""

    def __init__(self, server):
        self.server = server
        self.cookie = None
        self.csrf = None

    def request(self, method, path, *, body=None, headers=None, host=None, origin="same",
                cookie="same", ctype="application/x-www-form-urlencoded"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host or self.server.host)
        if origin == "same":
            origin = self.server.origin if method == "POST" else None
        if origin:
            conn.putheader("Origin", origin)
        if cookie == "same":
            cookie = self.cookie
        if cookie:
            conn.putheader("Cookie", cookie)
        data = b""
        if body is not None:
            data = (urlencode(body) if isinstance(body, dict) else body).encode("utf-8")
            conn.putheader("Content-Type", ctype)
        if body is not None or method == "POST":
            conn.putheader("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            conn.putheader(k, v)
        conn.endheaders(data)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8")
        conn.close()
        return resp, text

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, body, **kw):
        return self.request("POST", path, body=body, **kw)

    def login(self):
        resp, _ = self.post("/login", {"token": TOKEN})
        assert resp.status == 303
        self.cookie = resp.getheader("Set-Cookie").split(";", 1)[0]
        resp, page = self.get("/")
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        return resp, page

    def decide(self, approval_id, action, approver=APPROVER, **extra):
        body = {"csrf": self.csrf, "approver": approver, **extra}
        return self.post(f"/approval/{approval_id}/{action}", body)


@pytest.fixture
def console(store):
    server = ac.ApprovalConsole(("127.0.0.1", 0), store, bootstrap_token=TOKEN)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def client(console):
    c = Client(console)
    c.login()
    return c


def state_of(store, approval_id):
    return aw.get_approval(store, approval_id)["state"]


def actions_of(store, approval_id):
    return [e["action"] for e in aw.approval_events(store, approval_id)]


# --- 配置与静态资源 -------------------------------------------------------------

def test_refuses_non_loopback_and_weak_tokens(store):
    for address in (("0.0.0.0", 0), ("localhost", 0), ("::1", 0)):
        with pytest.raises(ValueError):
            ac.ApprovalConsole(address, store, bootstrap_token=TOKEN)
    for token in ("short", "x" * 300, "密" * 40, None):
        with pytest.raises(ValueError):
            ac.ApprovalConsole(("127.0.0.1", 0), store, bootstrap_token=token)
    with pytest.raises(ValueError):
        ac.ApprovalConsole(("127.0.0.1", 0), store, bootstrap_token=TOKEN, session_seconds=3600)


def test_strict_csp_and_no_inline_script_or_style(console, review_policy, store):
    Host(store).pending()
    c = Client(console)
    resp, page = c.get("/")
    assert resp.status == 200 and "管理员登录" in page
    csp = resp.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "style-src 'self'" in csp
    assert "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp and "form-action 'self'" in csp
    assert resp.getheader("X-Frame-Options") == "DENY"
    assert resp.getheader("X-Content-Type-Options") == "nosniff"
    assert resp.getheader("Cache-Control") == "no-store"
    # no-referrer 会让浏览器在表单 POST 上发送 "Origin: null"，使同源校验失效。
    assert resp.getheader("Referrer-Policy") == "same-origin"
    c.login()
    aid = aw.list_approvals(store)[0]["approval_id"]
    for path in ("/", "/?state=ALL", f"/approval/{aid}"):
        _, page = c.get(path)
        assert "<style" not in page and " style=" not in page
        assert re.findall(r"<script(?![^>]*\bsrc=)", page) == []
        assert re.search(r"\son[a-z]+=", page) is None  # 无内联事件处理器
    for path, ctype in (("/approval.css", "text/css"), ("/approval.js", "text/javascript")):
        resp, body = Client(console).get(path)
        assert resp.status == 200 and resp.getheader("Content-Type").startswith(ctype) and body


# --- 边界：Host / Origin / Sec-Fetch-Site / 方法 ---------------------------------

@pytest.mark.parametrize("host", ["localhost:{port}", "evil.example", "127.0.0.1", "127.0.0.1:1"])
def test_host_header_must_be_exact_loopback(console, host):
    resp, page = Client(console).get("/", host=host.format(port=console.server_port))
    assert resp.status == 403 and "主机名不符" in page


def test_origin_and_fetch_site_checks(client, review_policy, store):
    aid = Host(store).pending()
    resp, page = client.get("/", origin="http://evil.example")
    assert resp.status == 403 and "Origin" in page
    resp, _ = client.get("/", headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status == 403
    resp, _ = client.get("/", headers={"Sec-Fetch-Site": "none"})
    assert resp.status == 200
    # POST：缺 Origin、跨源 Origin、跨站 Sec-Fetch-Site 都在 CSRF 之前被拒。
    body = {"csrf": client.csrf, "approver": APPROVER}
    for kw in ({"origin": None}, {"origin": "http://evil.example"}, {"origin": "null"},
               {"headers": {"Sec-Fetch-Site": "same-site"}},
               {"origin": "http://localhost:%d" % client.server.server_port}):
        resp, _ = client.post(f"/approval/{aid}/approve", body, **kw)
        assert resp.status == 403, kw
    assert state_of(store, aid) == "PENDING" and actions_of(store, aid) == ["PENDING"]


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE"])
def test_only_get_and_post_are_allowed(client, method):
    resp, _ = client.request(method, "/")
    assert resp.status == 405 and resp.getheader("Allow") == "GET, POST"


# --- 登录与会话 ----------------------------------------------------------------

def test_login_is_one_time_and_cookie_is_strict(console):
    c = Client(console)
    resp, page = c.post("/login", {"token": "x" * 40})
    assert resp.status == 401 and "凭据无效" in page
    resp, _ = c.post("/login", {"token": TOKEN}, origin=None)
    assert resp.status == 403  # 登录也要求同源 Origin
    resp, _ = c.post("/login", {"token": TOKEN})
    assert resp.status == 303 and resp.getheader("Location") == "/"
    cookie = resp.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie and "Max-Age=900" in cookie
    resp, _ = Client(console).post("/login", {"token": TOKEN})
    assert resp.status == 401  # 一次性


def test_requests_without_session_are_refused(console, review_policy, store):
    aid = Host(store).pending()
    c = Client(console)
    resp, page = c.get(f"/approval/{aid}")
    assert resp.status == 401 and "会话已失效" in page
    resp, _ = c.post(f"/approval/{aid}/approve", {"csrf": "x", "approver": APPROVER})
    assert resp.status == 401
    resp, page = c.get("/", cookie=console.cookie_name + "=forged")
    assert resp.status == 200 and "管理员登录" in page  # 伪造会话 = 未登录
    assert state_of(store, aid) == "PENDING"


def test_duplicate_cookie_is_not_a_session(client, review_policy, store):
    aid = Host(store).pending()
    resp, _ = client.get(f"/approval/{aid}", cookie=client.cookie + "; " + client.cookie)
    assert resp.status == 401


def test_logout_requires_csrf_and_revokes_session(client):
    resp, _ = client.post("/logout", {"csrf": "wrong"})
    assert resp.status == 403
    resp, _ = client.post("/logout", {"csrf": client.csrf})
    assert resp.status == 303 and "Max-Age=0" in resp.getheader("Set-Cookie")
    resp, page = client.get("/?state=ALL")
    assert "管理员登录" in page and 'name="csrf"' not in page
    resp, _ = client.post("/expire", {"csrf": client.csrf})
    assert resp.status == 401


# --- CSRF ---------------------------------------------------------------------

def test_csrf_token_is_required_and_bound_to_session(client, console, review_policy, store):
    aid = Host(store).pending()
    resp, page = client.decide(aid, "approve", csrf="0" * 43)
    assert resp.status == 403 and "CSRF" in page
    resp, _ = client.post(f"/approval/{aid}/approve", {"approver": APPROVER})
    assert resp.status == 400  # 缺 csrf 字段
    # 另一个会话的令牌不能用在本会话上。
    other_token_server = client.csrf
    console._bootstrap = TOKEN  # 测试内重新发放一次性凭据
    second = Client(console)
    second.login()
    assert second.csrf != other_token_server
    resp, _ = second.decide(aid, "approve", csrf=other_token_server)
    assert resp.status == 403
    assert state_of(store, aid) == "PENDING" and actions_of(store, aid) == ["PENDING"]


# --- 批准 / 驳回 / 撤销流程 ------------------------------------------------------

def test_list_shows_binding_details(client, review_policy, store):
    aid = Host(store).pending()
    row = aw.get_approval(store, aid)
    resp, page = client.get("/")
    assert resp.status == 200
    for text in ("待审批", AGENT, TOOL, RESOURCE, row["parameter_sha256"][:12], "与当前策略一致",
                 "待审剩余", f"/approval/{aid}"):
        assert text in page, text
    resp, page = client.get(f"/approval/{aid}")
    assert resp.status == 200
    for text in (aid, "规范资源", row["parameter_sha256"][:16], row["policy_fingerprint"][:16],
                 "与当前策略一致", "生成待审", "批准（单次有效）", "驳回", 'data-forbidden="Assistant-001 adp-1"'):
        assert text in page, text


def test_approve_flow_then_agent_executes_once(client, review_policy, store):
    host = Host(store)
    aid = host.pending()
    resp, _ = client.decide(aid, "approve", note="已电话确认", ttl="300")
    assert resp.status == 303 and resp.getheader("Location") == f"/approval/{aid}?done=APPROVED"
    row = aw.get_approval(store, aid)
    assert row["state"] == "APPROVED" and row["decided_by"] == APPROVER and row["decision_note"] == "已电话确认"
    assert 290 < row["expires_at"] - row["decided_at"] <= 300
    resp, page = client.get(resp.getheader("Location"))
    assert "已批准" in page and "可用剩余" in page and "撤销批准" in page
    assert f'value="{APPROVER}"' in page  # 会话记住审批人，便于下一次填写
    assert host.call(approval_id=aid).execution_outcome == "succeeded"
    _, page = client.get(f"/approval/{aid}")
    assert "已使用" in page and "凭审批执行" in page and "终态" in page
    _, page = client.get("/?state=CONSUMED")
    assert aid in page


def test_reject_and_revoke_flows(client, review_policy, store):
    host = Host(store)
    first, second = host.pending(), host.pending()
    resp, _ = client.decide(first, "reject", note="非业务需要")
    assert resp.status == 303 and resp.getheader("Location").endswith("done=REJECTED")
    assert state_of(store, first) == "REJECTED"
    assert client.decide(second, "approve")[0].status == 303
    resp, _ = client.decide(second, "reject", approver="admin-li")
    assert resp.status == 303
    row = aw.get_approval(store, second)
    assert row["state"] == "REJECTED" and row["decided_by"] == APPROVER and "admin-li 撤销" in row["decision_note"]
    assert host.call(approval_id=second).reason_code == "APPROVAL_DENIED"


def test_self_approval_is_refused_in_chinese(client, review_policy, store):
    aid = Host(store).pending()
    for who in (AGENT, "adp-1"):
        for action in ("approve", "reject"):
            resp, page = client.decide(aid, action, approver=who)
            assert resp.status == 403
            assert "不能自批" in page and "职责分离" in page and "APPROVAL_SELF_APPROVAL_FORBIDDEN" in page
    assert state_of(store, aid) == "PENDING"
    assert actions_of(store, aid).count("DECISION_REFUSED") == 4
    assert "审批操作被拒" in client.get(f"/approval/{aid}")[1]


def test_stale_policy_is_shown_and_approval_refused(client, review_policy, store, monkeypatch):
    aid = Host(store).pending()
    monkeypatch.setitem(review_policy, "tools", {**review_policy["tools"],
                                                 TOOL: {"risk_level": "critical", "action": "review"}})
    _, page = client.get("/")
    assert "策略已变化" in page
    _, page = client.get(f"/approval/{aid}")
    assert "策略已变化" in page and "批准会直接作废" in page
    assert re.search(r'<button class="primary" type="submit" disabled>', page)
    resp, page = client.decide(aid, "approve")  # 例如旧页面上直接提交
    assert resp.status == 409 and "策略已变化" in page and "APPROVAL_POLICY_CHANGED" in page
    assert state_of(store, aid) == "INVALIDATED"


def test_unavailable_policy_fails_closed(store, review_policy):
    aid = Host(store).pending()
    server = ac.ApprovalConsole(("127.0.0.1", 0), store, bootstrap_token=TOKEN, fingerprint=lambda p: None)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        c = Client(server)
        c.login()
        _, page = c.get(f"/approval/{aid}")
        assert "无法加载当前策略" in page
        resp, page = c.decide(aid, "approve")
        assert resp.status == 503 and "失败即拒绝" in page
        assert state_of(store, aid) == "PENDING" and actions_of(store, aid) == ["PENDING"]
    finally:
        server.shutdown()
        server.server_close()


# --- 错误码 --------------------------------------------------------------------

def test_error_codes(client, review_policy, store, monkeypatch):
    host = Host(store)
    aid = host.pending()
    resp, page = client.decide(aid, "approve", approver="bad name!")
    assert resp.status == 400 and "审批人主体格式无效" in page
    resp, page = client.decide(aid, "approve", ttl="99999999")
    assert resp.status == 400 and "参数无效" in page
    resp, _ = client.decide(aid, "approve", ttl="-5")
    assert resp.status == 400
    resp, _ = client.decide(aid, "approve", note="x" * 201)
    assert resp.status == 400
    resp, _ = client.decide("apr-" + "0" * 64, "approve")
    assert resp.status == 404
    resp, _ = client.decide("not-an-id", "approve")
    assert resp.status == 404
    resp, _ = client.get("/approval/apr-" + "0" * 64)
    assert resp.status == 404
    resp, _ = client.get("/nope")
    assert resp.status == 404
    assert state_of(store, aid) == "PENDING"

    assert client.decide(aid, "reject")[0].status == 303
    resp, page = client.decide(aid, "approve")
    assert resp.status == 409 and "已处理" in page

    late = host.pending()
    real = aw._clock
    monkeypatch.setattr(aw, "_clock", lambda: real() + aw.DEFAULT_PENDING_TTL_SECONDS + 5)
    _, page = client.get(f"/approval/{late}")
    assert "已到期" in page
    resp, page = client.decide(late, "approve")
    assert resp.status == 409 and "已过期" in page
    assert state_of(store, late) == "EXPIRED"


def test_malformed_requests(client, review_policy, store):
    aid = Host(store).pending()
    path = f"/approval/{aid}/approve"
    body = {"csrf": client.csrf, "approver": APPROVER}
    assert client.post(path, body, ctype="application/json")[0].status == 415
    assert client.post(path, {**body, "extra": "1"})[0].status == 400
    assert client.post(path, urlencode(body) + "&approver=x")[0].status == 400  # 重复字段
    assert client.post(path, "csrf=" + "a" * 5000)[0].status == 400  # 超长
    assert client.post(path + "?x=1", body)[0].status == 400
    assert client.post(f"/approval/{aid}/delete", body)[0].status == 404
    assert client.get("/?state=BOGUS")[0].status == 400
    assert client.get("/?state=PENDING&state=ALL")[0].status == 400
    assert client.get(f"/approval/{aid}?done=<x>")[0].status == 400
    assert state_of(store, aid) == "PENDING"


def test_expire_sweep(client, review_policy, store, monkeypatch):
    aid = Host(store).pending()
    real = aw._clock
    monkeypatch.setattr(aw, "_clock", lambda: real() + aw.DEFAULT_PENDING_TTL_SECONDS + 5)
    resp, _ = client.post("/expire", {"csrf": "bad"})
    assert resp.status == 403 and state_of(store, aid) == "PENDING"
    resp, page = client.post("/expire", {"csrf": client.csrf})
    assert resp.status == 200 and "已将 1 条到期记录" in page
    assert state_of(store, aid) == "EXPIRED"


def test_store_without_approval_tables_is_unavailable(tmp_path):
    store = SQLiteSecurityStore(tmp_path / "old.sqlite3")
    store.initialize()
    with sqlite3.connect(store.path) as con:
        for name in ("trg_approval_requests_transition", "trg_approval_requests_no_delete",
                     "trg_approval_events_no_update", "trg_approval_events_no_delete"):
            con.execute(f"DROP TRIGGER {name}")
        con.execute("DROP TABLE approval_events")
        con.execute("DROP TABLE approval_requests")
    server = ac.ApprovalConsole(("127.0.0.1", 0), store, bootstrap_token=TOKEN)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        c = Client(server)
        c.login()
        resp, page = c.get("/")
        assert resp.status == 503 and "审批存储不可用" in page
    finally:
        server.shutdown()
        server.server_close()


def test_values_are_html_escaped(client, review_policy, store, monkeypatch):
    nasty = "ops/<script>alert(1)</script>"
    monkeypatch.setitem(review_policy, "allowed_resources", list(review_policy["allowed_resources"]) + [nasty])
    host = Host(store)
    result = host.call(nasty)
    if result.reason_code != "APPROVAL_PENDING":
        pytest.skip("此分支的资源校验不接受该字符串")
    aid = aw.approval_id_for_request(result.request_id)
    for path in ("/?state=ALL", f"/approval/{aid}"):
        _, page = client.get(path)
        assert "<script>alert" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
