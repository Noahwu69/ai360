"""End-to-end MCP stdio tests: spawn the server and speak real JSON-RPC to it."""
from __future__ import annotations

import json
import queue
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from agent_request import GatewayResult
from mcp_gateway_server import DecisionDetail, build_tool_result
from sqlite_store import SQLiteSecurityStore

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "mcp_gateway_server.py"
AGENT = "Assistant-001"
ALLOWED = "demo_files/guide.txt"
SECRET = "demo_files/secret.txt"
TIMEOUT = 20


class McpProcess:
    """Minimal MCP client over a real child process' stdin/stdout."""

    def __init__(self, *args: str, env: dict | None = None, cwd: Path | None = None):
        self.proc = subprocess.Popen(
            [sys.executable, str(SERVER), *args], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=env)
        self.lines: queue.Queue = queue.Queue()
        self.raw_lines: list[bytes] = []
        self.err_lines: list[bytes] = []
        self._threads = [threading.Thread(target=self._pump, daemon=True),
                         # Drain stderr continuously so a chatty server never blocks on it.
                         threading.Thread(target=lambda: self.err_lines.extend(self.proc.stderr),
                                          daemon=True)]
        for thread in self._threads:
            thread.start()

    def _pump(self):
        for line in self.proc.stdout:
            self.raw_lines.append(line)
            self.lines.put(line)
        self.lines.put(None)

    def send_raw(self, data: bytes):
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, message: dict):
        self.send_raw(json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n")

    def recv(self) -> dict:
        line = self.lines.get(timeout=TIMEOUT)
        assert line is not None, "server closed stdout: " + self.stderr()
        return json.loads(line)

    def request(self, request_id, method, params=None) -> dict:
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        response = self.recv()
        assert response["id"] == request_id
        return response

    def initialize(self, version="2025-06-18") -> dict:
        response = self.request(0, "initialize", {
            "protocolVersion": version, "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return response

    def call(self, request_id, name, arguments) -> dict:
        return self.request(request_id, "tools/call", {"name": name, "arguments": arguments})

    def close(self) -> int:
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            return self.proc.wait(timeout=TIMEOUT)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
            for thread in self._threads:
                thread.join(timeout=TIMEOUT)

    def stderr(self) -> str:
        return b"".join(self.err_lines).decode("utf-8", "replace")


@pytest.fixture()
def db(tmp_path):
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    return store


@pytest.fixture()
def server(db):
    proc = McpProcess("--agent-id", AGENT, "--db", str(db.path))
    yield proc
    proc.close()


def _audit_actions(store, request_id):
    return [record["action"] for record in store.audit_for_request(request_id)]


def test_full_session_initialize_list_allow_deny(server, db):
    init = server.initialize()["result"]
    assert init["protocolVersion"] == "2025-06-18"
    assert init["capabilities"] == {"tools": {"listChanged": False}}
    assert init["serverInfo"]["name"] == "ai360-gateway"

    # notifications/initialized got no response: the next answer is the ping.
    assert server.request(1, "ping") == {"jsonrpc": "2.0", "id": 1, "result": {}}

    tools = server.request(2, "tools/list")["result"]["tools"]
    assert [t["name"] for t in tools] == ["read_file", "search_knowledge", "execute_action"]
    for tool in tools:
        schema = tool["inputSchema"]
        assert schema["required"] == ["resource"]
        assert schema["additionalProperties"] is False
        assert "agent_id" not in schema["properties"]
        assert "outputSchema" in tool

    allowed = server.call(3, "read_file", {"resource": ALLOWED})["result"]
    assert allowed["isError"] is False
    sc = allowed["structuredContent"]
    assert (sc["decision"], sc["executed"], sc["execution_outcome"]) == ("allow", True, "succeeded")
    assert sc["receipt"]["safe_summary"] == "Authorized simulated tool completed"
    assert "模拟执行成功" not in json.dumps(allowed, ensure_ascii=False)  # no raw output
    assert _audit_actions(db, sc["request_id"]) == ["DECIDED", "EXECUTION_CLAIMED", "SUCCEEDED"]

    denied = server.call(4, "read_file", {"resource": SECRET})["result"]
    assert denied["isError"] is True
    sd = denied["structuredContent"]
    assert (sd["decision"], sd["executed"], sd["execution_outcome"]) == ("deny", False, "not_executed")
    assert sd["reason"] == "资源未授权"
    assert "资源未授权" in denied["content"][0]["text"]
    assert sd["receipt"] is None
    assert _audit_actions(db, sd["request_id"]) == ["DECIDED"]
    decided = db.audit_for_request(sd["request_id"])[0]["details"]
    assert decided["decision"] == "deny"
    assert decided["audit_context"]["principal_id"] == AGENT
    assert decided["audit_context"]["source_id"] == "mcp-stdio"
    event = db.query_events(event_id=sd["event_id"], limit=2)
    assert len(event) == 1 and event[0]["actor"] == {"kind": "agent", "id": AGENT}

    high_risk = server.call(5, "execute_action", {"resource": "erp/payments"})["result"]
    assert high_risk["isError"] is True
    assert high_risk["structuredContent"]["decision"] == "deny"
    assert "工具策略要求" in high_risk["structuredContent"]["reason"]

    # Nothing in any response leaks the internal policy snapshot.
    assert not any(b"policy_snapshot" in line or b"allowed_resources" in line
                   for line in server.raw_lines)
    assert server.close() == 0
    log = server.stderr()
    assert "tools/call tool=read_file decision=deny" in log
    assert SECRET not in log  # resources are not echoed to host logs


def test_malformed_input_and_unknown_methods(server):
    server.send_raw(b"{not json\n")
    assert server.recv() == {"jsonrpc": "2.0", "id": None,
                             "error": {"code": -32700, "message": "Parse error: 消息不是有效的 JSON"}}
    server.send_raw(b"\xff\xfe\n")
    assert server.recv()["error"]["code"] == -32700
    server.send_raw(b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}\n')  # duplicate keys
    assert server.recv()["error"]["code"] == -32700
    server.send_raw(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}\n')
    assert server.recv()["error"]["code"] == -32700
    server.send([{"jsonrpc": "2.0", "id": 1, "method": "ping"}])  # batches removed in 2025-06-18
    assert server.recv()["error"]["code"] == -32600
    server.send({"id": 2, "method": "ping"})  # missing jsonrpc
    assert server.recv() == {"jsonrpc": "2.0", "id": 2, "error": {
        "code": -32600, "message": 'Invalid Request: 需要 jsonrpc="2.0" 与字符串 method'}}
    server.send({"jsonrpc": "2.0", "id": None, "method": "ping"})  # null id is not allowed
    assert server.recv()["error"]["code"] == -32600
    server.send({"jsonrpc": "2.0", "id": True, "method": "ping"})
    assert server.recv()["error"]["code"] == -32600

    # Before initialize only ping is served.
    assert server.request(3, "tools/list")["error"]["code"] == -32002
    assert server.request(4, "ping")["result"] == {}
    assert server.request(5, "initialize", {})["error"]["code"] == -32602
    server.initialize()
    assert server.request(6, "initialize", {"protocolVersion": "2025-06-18"})["error"]["code"] == -32600

    assert server.request(7, "resources/list")["error"] == {
        "code": -32601, "message": "Method not found: resources/list"}
    assert server.request(8, "tools/list", [1])["error"]["code"] == -32602
    assert server.request(9, "tools/list", {"cursor": "abc"})["error"]["code"] == -32602
    unknown = server.call(10, "delete_everything", {"resource": ALLOWED})
    assert unknown["error"]["code"] == -32602 and "Unknown tool" in unknown["error"]["message"]
    assert server.request(11, "tools/call", {"arguments": {}})["error"]["code"] == -32602
    assert server.call(12, "read_file", ["x"])["error"]["code"] == -32602
    assert server.call(13, "read_file", {})["error"]["code"] == -32602
    assert server.call(14, "read_file", {"resource": 7})["error"]["code"] == -32602
    assert server.call(15, "read_file", {"resource": ALLOWED,
                                         "idempotency_key": "bad key!"})["error"]["code"] == -32602

    # Notifications never get a response, even unknown or malformed ones.
    server.send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                 "params": {"requestId": 3}})
    server.send({"jsonrpc": "2.0", "method": "notifications/whatever"})
    server.send({"jsonrpc": "1.0", "method": "notifications/initialized"})
    # A client response (to nothing we sent) is ignored as well.
    server.send({"jsonrpc": "2.0", "id": 99, "result": {}})
    assert server.request(16, "ping")["result"] == {}

    # Oversized line: one error, the stream stays usable.
    server.send_raw(b'{"x":"' + b"a" * (1 << 20) + b'"}\n')
    assert server.recv()["error"]["code"] == -32600
    assert server.request(17, "ping")["result"] == {}
    # Every byte on stdout is a JSON-RPC message.
    assert all(json.loads(line)["jsonrpc"] == "2.0" for line in server.raw_lines)


def test_client_cannot_choose_its_identity(server, db):
    server.initialize()
    smuggled = server.call(1, "read_file", {"resource": ALLOWED, "agent_id": "Admin"})
    assert smuggled["error"]["code"] == -32602
    assert smuggled["error"]["data"] == {"unexpected": ["agent_id"]}
    with sqlite3.connect(db.path) as con:
        assert con.execute("SELECT COUNT(*) FROM security_requests").fetchone() == (0,)


def test_identity_comes_from_cli_and_is_policy_checked(db):
    proc = McpProcess("--agent-id", "Unknown-Agent", "--db", str(db.path))
    try:
        proc.initialize()
        result = proc.call(1, "read_file", {"resource": ALLOWED})["result"]
        assert result["isError"] is True
        assert result["structuredContent"]["reason"] == "未知 Agent"
        decided = db.audit_for_request(result["structuredContent"]["request_id"])[0]["details"]
        assert decided["audit_context"]["principal_id"] == "Unknown-Agent"
    finally:
        assert proc.close() == 0


def test_environment_configuration(db, tmp_path):
    import os
    env = {**os.environ, "AI360_AGENT_ID": AGENT, "AI360_SQLITE_DB": str(db.path),
           "AI360_SOURCE_ID": "codex-laptop"}
    proc = McpProcess(env=env, cwd=tmp_path)
    try:
        proc.initialize()
        result = proc.call(1, "search_knowledge", {"resource": "knowledge/general"})["result"]
        assert result["isError"] is False
        decided = db.audit_for_request(result["structuredContent"]["request_id"])[0]["details"]
        assert decided["audit_context"]["source_id"] == "codex-laptop"
    finally:
        proc.close()


def test_replayed_jsonrpc_id_is_not_executed_twice(server, db):
    server.initialize()
    first = server.call(1, "read_file", {"resource": ALLOWED})["result"]
    again = server.call(1, "read_file", {"resource": ALLOWED})["result"]
    assert first["isError"] is False
    assert again["isError"] is True
    sa = again["structuredContent"]
    assert (sa["status"], sa["reason_code"], sa["executed"]) == (
        "duplicate_request", "PRIOR_REQUEST_REDACTED", False)
    assert sa["receipt"] is None
    # Same id with DIFFERENT arguments must not open a new execution slot either.
    swapped = server.call(1, "search_knowledge", {"resource": "knowledge/general"})["result"]
    assert swapped["isError"] is True
    with sqlite3.connect(db.path) as con:
        assert con.execute("SELECT COUNT(*) FROM security_requests WHERE state='SUCCEEDED'").fetchone() == (1,)


def test_idempotency_key_survives_server_restart(db):
    args = ("--agent-id", AGENT, "--db", str(db.path))
    call = {"resource": ALLOWED, "idempotency_key": "invoice-2026-0001"}
    first = McpProcess(*args)
    first.initialize()
    assert first.call(1, "read_file", call)["result"]["isError"] is False
    first.close()

    second = McpProcess(*args)
    second.initialize()
    replay = second.call(1, "read_file", call)["result"]
    second.close()
    assert replay["isError"] is True
    assert replay["structuredContent"]["status"] == "duplicate_request"
    with sqlite3.connect(db.path) as con:
        assert con.execute("SELECT COUNT(*) FROM security_requests WHERE state='SUCCEEDED'").fetchone() == (1,)


def test_semantically_invalid_resource_is_rejected_by_gateway(server):
    server.initialize()
    for i, resource in enumerate(["   ", "x" * 513]):
        result = server.call(i, "read_file", {"resource": resource})["result"]
        assert result["isError"] is True
        assert result["structuredContent"]["reason_code"] == "INVALID_AGENT_INTENT"
        assert result["structuredContent"]["execution_outcome"] == "not_executed"


@pytest.mark.parametrize("resource", [
    "demo_files/guide.txt\u202e", "demo_files//guide.txt", "demo_files/../demo_files/guide.txt",
    "DEMO_FILES/guide.txt", "demo_files/guide.txt\x00"])
def test_lookalike_resources_never_execute(server, resource):
    # Whichever layer refuses it (policy allow-list today, canonicalization
    # in the gateway once that lands), an alias of an allowed name never runs.
    server.initialize()
    result = server.call(1, "read_file", {"resource": resource})["result"]
    assert result["isError"] is True
    assert result["structuredContent"]["executed"] is False


def test_missing_database_fails_closed(tmp_path):
    proc = McpProcess("--agent-id", AGENT, "--db", str(tmp_path / "absent.sqlite3"))
    try:
        proc.initialize()
        result = proc.call(1, "read_file", {"resource": ALLOWED})["result"]
        assert result["isError"] is True
        assert result["structuredContent"]["reason_code"] == "SQLITE_AUTHORITY_UNAVAILABLE"
        assert not (tmp_path / "absent.sqlite3").exists()  # never created implicitly
    finally:
        proc.close()


def test_init_db_flag_bootstraps_explicitly(tmp_path):
    path = tmp_path / "data" / "new.sqlite3"
    proc = McpProcess("--agent-id", AGENT, "--db", str(path), "--init-db")
    try:
        proc.initialize()
        assert proc.call(1, "read_file", {"resource": ALLOWED})["result"]["isError"] is False
    finally:
        proc.close()


@pytest.mark.parametrize("args", [(), ("--agent-id", "bad id"), ("--agent-id", AGENT, "--source-id", "")])
def test_invalid_identity_configuration_refuses_to_start(tmp_path, args):
    import os
    env = {k: v for k, v in os.environ.items() if not k.startswith("AI360_")}
    done = subprocess.run([sys.executable, str(SERVER), *args, "--db", str(tmp_path / "x.db")],
                          input=b"", capture_output=True, env=env, timeout=TIMEOUT)
    assert done.returncode == 2
    assert done.stdout == b""


def test_older_protocol_versions_are_negotiated(db):
    proc = McpProcess("--agent-id", AGENT, "--db", str(db.path))
    try:
        assert proc.initialize("2024-11-05")["result"]["protocolVersion"] == "2024-11-05"
        tool = proc.request(1, "tools/list")["result"]["tools"][0]
        assert "outputSchema" not in tool and "annotations" not in tool
        result = proc.call(2, "read_file", {"resource": SECRET})["result"]
        assert result["isError"] is True and "structuredContent" not in result
        assert "资源未授权" in result["content"][0]["text"]
    finally:
        proc.close()
    proc = McpProcess("--agent-id", AGENT, "--db", str(db.path))
    try:
        assert proc.initialize("1999-01-01")["result"]["protocolVersion"] == "2025-06-18"
    finally:
        proc.close()


# --- result mapping (in-process): states the mock policy cannot produce ---

def _result(decision, status, executed=False, outcome="not_executed", code="SQLITE_EXECUTOR_RESULT"):
    return GatewayResult("evt:abc", "evt-abc", decision, status, executed, True, code, outcome)


def test_review_and_restrict_are_errors_with_reason():
    review = build_tool_result("execute_action", _result("review", "denied"),
                               DecisionDetail("POLICY_REVIEW", "工具策略要求: review", "high"))
    assert review["isError"] is True
    assert "人工审核" in review["content"][0]["text"]
    assert review["structuredContent"]["risk_level"] == "high"
    restrict = build_tool_result("execute_action", _result("restrict", "denied"), None)
    assert restrict["isError"] is True and "限制" in restrict["content"][0]["text"]


def test_allow_with_unknown_outcome_is_an_error_and_warns_against_retry():
    unknown = build_tool_result("read_file", _result("allow", "execution_state_unknown",
                                                     outcome="unknown"), None)
    assert unknown["isError"] is True
    assert "请不要自动重试" in unknown["content"][0]["text"]
    assert unknown["structuredContent"]["receipt"] is None


def test_gateway_failure_is_explained_in_chinese():
    failure = build_tool_result("read_file", _result("deny", "processing_error", outcome="unknown",
                                                     code="GATEWAY_PROCESSING_FAILURE"), None)
    text = failure["content"][0]["text"]
    assert failure["isError"] is True and "网关处理失败" in text and "请不要自动重试" in text
