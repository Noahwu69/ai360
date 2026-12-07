"""AI 360 MCP stdio server: expose the mock tools to real Agent hosts.

Real Agent harnesses (Claude Code, Codex, ...) speak the Model Context
Protocol: newline-delimited JSON-RPC 2.0 over the child process' stdin/stdout.
This module is a *trusted host* for :class:`tool_gateway.ToolGateway`:

* The Agent identity (principal), source and adapter IDs come from the command
  line or environment chosen by whoever configured the server -- never from
  the MCP client. A client cannot name another Agent in a request.
* Every ``tools/call`` for a registered tool is turned into an ``AgentIntent``
  and submitted through ``LocalAgentAdapter.submit()``; the existing gateway
  decides allow/deny/review, writes the SQLite audit and enforces replay
  protection. No policy logic lives here.
* A denied/held/unknown call is answered with ``isError: true`` and a Chinese
  reason taken from the decision that was just audited. The mock executor
  never opens real resources and the response never carries resource
  contents, the policy snapshot or another request's history.

Standard library only. Protocol version 2025-06-18 (2025-03-26 and 2024-11-05
are accepted for older clients). Requests are handled one at a time.

This is still the local simulation boundary: the server process is trusted
host code and the MCP client is the untrusted Agent. It is NOT a sandbox for
tools the Agent host runs natively (its own shell, file reads, ...); see
``docs/mcp.md`` and ``hooks/ai360_pretool_hook.py`` for that gap.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import traceback
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Iterator

if __package__ in (None, ""):
    # Flat repository layout: make sibling modules importable when this file
    # is launched by absolute path from an arbitrary working directory.
    _HERE = str(Path(__file__).resolve().parent)
    if _HERE not in sys.path:
        sys.path.insert(0, _HERE)

from agent_request import AgentIntent, GatewayResult, valid_id  # noqa: E402
from execution_runtime import configured_path  # noqa: E402
from sqlite_store import SQLiteSecurityStore  # noqa: E402
from tool_gateway import ToolGateway  # noqa: E402
from tool_registry import MockToolDefinition, MockToolRegistry, default_mock_tools  # noqa: E402

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_NAME = "ai360-gateway"
SERVER_TITLE = "AI 360 安全网关"
SERVER_VERSION = "0.1.0"
MAX_MESSAGE_BYTES = 1 << 20  # one JSON-RPC message per line, at most 1 MiB

AGENT_ENV = "AI360_AGENT_ID"
PROXY_CONFIG_ENV = "AI360_MCP_PROXY_CONFIG"
SOURCE_ENV = "AI360_SOURCE_ID"
ADAPTER_ENV = "AI360_ADAPTER_ID"
DEFAULT_SOURCE_ID = "mcp-stdio"
DEFAULT_ADAPTER_ID = "ai360-mcp-stdio"

# JSON-RPC 2.0 error codes (-32000..-32099 are implementation defined).
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
SERVER_NOT_INITIALIZED = -32002

IDEMPOTENCY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$"
_ARGUMENT_KEYS = frozenset({"resource", "idempotency_key"})


@dataclass(frozen=True)
class _ToolDoc:
    title: str
    description: str
    resource_hint: str
    read_only: bool


# Presentation metadata only. Which tools exist is decided by the gateway's
# MockToolRegistry; whether a call is allowed is decided by the policy engine.
_TOOL_DOCS = {
    "read_file": _ToolDoc(
        "读取文件（受控）",
        "经 AI360 安全网关授权与审计后，模拟读取一个企业文件资源。"
        "当前为模拟执行器：不会打开真实文件，也不会返回文件内容，只返回授权决定与执行回执。",
        "要读取的资源标识，例如 demo_files/guide.txt", True),
    "search_knowledge": _ToolDoc(
        "检索知识库（受控）",
        "经 AI360 安全网关授权与审计后，模拟检索企业知识库。"
        "当前为模拟执行器：不返回检索内容，只返回授权决定与执行回执。",
        "要检索的知识库资源标识，例如 knowledge/general", True),
    "execute_action": _ToolDoc(
        "执行业务操作（受控、高风险）",
        "经 AI360 安全网关授权与审计后，模拟执行一个有副作用的业务操作。"
        "高风险工具，默认策略为拒绝。",
        "操作目标的资源标识", False),
}

# Chinese explanations for the gateway's own (pre-decision) reason codes.
# Policy decisions carry their own audited Chinese reason instead.
GATEWAY_REASONS = {
    "UNTRUSTED_LOCAL_BINDING": "网关内部绑定无效",
    "INVALID_AGENT_INTENT": "请求参数无效（资源须为 1–512 字符的非空字符串）",
    "UNKNOWN_TOOL": "工具未在网关登记",
    "MISSING_RESOURCE": "缺少资源参数",
    "UNTRUSTED_BUSINESS_OPERATION": "业务操作未经可信宿主登记",
    "OPERATION_INTENT_CONFLICT": "请求与已登记的业务操作不一致",
    "NON_CANONICAL_RESOURCE": "资源名称包含不安全或非规范字符",
    "SQLITE_AUTHORITY_UNAVAILABLE": "安全审计库不可用，已按失败关闭处理",
    "PRIOR_REQUEST_REDACTED": "重复请求：该请求标识已被处理过，出于安全原因不返回历史结果，也不会再次执行",
    "GATEWAY_PROCESSING_FAILURE": "网关处理失败",
}


class ProtocolError(Exception):
    """A JSON-RPC error answer (never a tool result)."""

    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def tool_input_schema(tool_name: str) -> dict:
    doc = _TOOL_DOCS[tool_name]
    return {
        "type": "object",
        "properties": {
            "resource": {"type": "string", "minLength": 1, "maxLength": 512,
                         "description": doc.resource_hint},
            "idempotency_key": {
                "type": "string", "pattern": IDEMPOTENCY_PATTERN,
                "description": "可选幂等键。重试同一业务操作时传入相同的值：网关只会执行一次，"
                               "之后的重复请求被拒绝且不返回历史结果。",
            },
        },
        "required": ["resource"],
        "additionalProperties": False,
    }


OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "decision": {"type": "string", "enum": ["allow", "deny", "review", "restrict"]},
        "status": {"type": "string"},
        "executed": {"type": "boolean"},
        "execution_outcome": {"type": "string", "enum": ["not_executed", "succeeded", "unknown"]},
        "reason_code": {"type": "string"},
        "reason": {"type": "string"},
        "risk_level": {"type": ["string", "null"]},
        "request_id": {"type": ["string", "null"]},
        "event_id": {"type": ["string", "null"]},
        "receipt": {"type": ["object", "null"]},
    },
    "required": ["decision", "status", "executed", "execution_outcome", "reason_code", "reason"],
    "additionalProperties": False,
}


@dataclass(frozen=True)
class DecisionDetail:
    """The public part of the audited decision; never the policy snapshot."""
    reason_code: str
    reason: str
    risk_level: str | None


def _bounded_text(value: object, limit: int = 256) -> str | None:
    if type(value) is str and value.strip() and len(value) <= limit:
        return value
    return None


class GatewaySession:
    """Trusted host wiring: one gateway, one enrolled adapter, one MCP session.

    ``agent_id`` is the principal the policy engine evaluates. It is fixed for
    the life of the process and cannot be influenced by the MCP client.
    """

    def __init__(self, store: SQLiteSecurityStore, *, agent_id: str,
                 source_id: str = DEFAULT_SOURCE_ID, adapter_id: str = DEFAULT_ADAPTER_ID,
                 tools: MockToolRegistry | None = None, extra_tool_names: tuple[str, ...] = ()):
        for label, value in (("agent_id", agent_id), ("source_id", source_id),
                             ("adapter_id", adapter_id)):
            if not valid_id(value):
                raise ValueError(f"invalid {label}")
        self._store = store
        if tools is None and extra_tool_names:
            # Proxy mode: the administrator's pinned upstream tools are
            # registered next to AI360's own tools. Whether a call is allowed
            # is still decided by the Agent's policy (default: not listed = deny).
            tools = MockToolRegistry(tuple(MockToolDefinition(name) for name in
                                           (*_TOOL_DOCS, *extra_tool_names)))
        self._tools = tools if tools is not None else default_mock_tools()
        self._gateway = ToolGateway(store=store, tools=self._tools)
        # Stable adapter/principal/source => stable V2 event scope, so an
        # idempotency key keeps its replay protection across server restarts.
        self._adapter = self._gateway.enroll_local_agent(
            adapter_id=adapter_id, principal_id=agent_id, source_id=source_id)
        self.agent_id = agent_id
        self.session_id = uuid.uuid4().hex
        self.correlation_id = "mcp-session." + self.session_id

    def tool_names(self) -> list[str]:
        return [name for name in _TOOL_DOCS if self._tools.get(name) is not None]

    def has_tool(self, name: object) -> bool:
        return type(name) is str and name in _TOOL_DOCS and self._tools.get(name) is not None

    def client_request_id(self, jsonrpc_id: object, idempotency_key: str | None) -> str:
        """Map an MCP call to the gateway's per-scope replay identity.

        * With an idempotency key the identity is stable across sessions, so a
          retried business operation is executed at most once.
        * Otherwise it is bound to this session and the JSON-RPC id: a client
          that re-sends the same request id gets a redacted replay, not a
          second execution. The two namespaces cannot collide.
        """
        if idempotency_key is not None:
            return "mcp.k." + idempotency_key
        digest = hashlib.sha256(json.dumps(["jsonrpc-id", jsonrpc_id]).encode("utf-8")).hexdigest()
        return f"mcp.s.{self.session_id}.{digest[:24]}"

    def authorize(self, tool_name: str, resource: str,
                  client_request_id: str) -> tuple[GatewayResult, DecisionDetail | None]:
        """Submit one call through the existing gateway decision path."""
        intent = AgentIntent(client_request_id, tool_name, resource, self.correlation_id)
        try:
            # Trusted host registration of the business operation this MCP
            # call represents. If the gateway refuses to register it (bad
            # resource, unsafe text, ...) we still submit without one so the
            # gateway itself produces the canonical, fail-closed rejection.
            operation = self._gateway.register_local_operation(
                self._adapter, operation_id=client_request_id,
                tool_name=tool_name, resource=resource)
        except (ValueError, TypeError):
            operation = None
        result = self._adapter.submit(intent, operation=operation)
        return result, self._decision_detail(result)

    def _decision_detail(self, result: GatewayResult) -> DecisionDetail | None:
        """Read back the reason of the decision this call just produced.

        Only for a freshly processed request (never for a redacted replay),
        and only the bounded public fields. A failure to read is not fatal:
        the gateway result stays the authority for allow/deny.
        """
        if (result.request_id is None or not result.audit_saved
                or result.status in {"duplicate_request", "rejected"}):
            return None
        try:
            records = self._store.audit_for_request(result.request_id)
        except Exception:
            return None
        decided = [r["details"] for r in records
                   if r.get("action") == "DECIDED" and isinstance(r.get("details"), dict)]
        if not decided or decided[-1].get("decision") != result.decision:
            return None
        details = decided[-1]
        code = _bounded_text(details.get("reason_code"), 128)
        reason = _bounded_text(details.get("reason"))
        if code is None or reason is None:
            return None
        risk = details.get("risk_level")
        return DecisionDetail(code, reason, risk if risk in {"low", "medium", "high", "critical"} else None)


def _reason_for(result: GatewayResult, detail: DecisionDetail | None) -> tuple[str, str]:
    if detail is not None:
        return detail.reason_code, detail.reason
    code = result.reason_code if _bounded_text(result.reason_code, 128) else "GATEWAY_PROCESSING_FAILURE"
    return code, GATEWAY_REASONS.get(code, f"请求被安全网关拒绝（{code}）")


def build_tool_result(tool_name: str, result: GatewayResult, detail: DecisionDetail | None, *,
                      structured: bool = True) -> dict:
    """Translate a GatewayResult into an MCP CallToolResult.

    Only a confirmed, audited success is ``isError: false``. Everything else
    (deny, review, restrict, replay, unknown execution state) is an error so
    that the Agent cannot mistake it for data.
    """
    code, reason = _reason_for(result, detail)
    succeeded = (result.decision == "allow" and result.executed is True
                 and result.execution_outcome == "succeeded")
    if succeeded:
        text = (f"AI360 已授权并完成受控执行：{tool_name}。"
                "当前为模拟执行器，不返回资源内容，只记录审计回执。")
    elif result.status == "duplicate_request":
        text = "AI360 拒绝：" + GATEWAY_REASONS["PRIOR_REQUEST_REDACTED"] + "。"
    elif result.decision == "allow":
        text = ("AI360 执行状态未知：策略已允许，但无法确认受控执行的结果。"
                "为避免重复副作用，请不要自动重试，联系管理员核对审计记录。")
    elif result.decision == "review":
        text = f"AI360 要求人工审核，本次调用未执行：{reason}（{code}）。"
    elif result.decision == "restrict":
        text = f"AI360 限制了此次调用，本次未执行：{reason}（{code}）。"
    else:
        text = f"AI360 拒绝了此次工具调用，未执行：{reason}（{code}）。"
    if not succeeded and result.decision != "allow" and result.execution_outcome == "unknown" \
            and result.status != "duplicate_request":
        text += "执行状态无法确认，请不要自动重试。"
    if result.request_id:
        text += f"\n审计请求 ID：{result.request_id}"
    payload: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": not succeeded}
    if structured:
        payload["structuredContent"] = {
            "decision": result.decision if result.decision in {"allow", "deny", "review", "restrict"} else "deny",
            "status": str(result.status),
            "executed": result.executed is True,
            "execution_outcome": result.execution_outcome
            if result.execution_outcome in {"not_executed", "succeeded", "unknown"} else "unknown",
            "reason_code": code,
            "reason": reason,
            "risk_level": detail.risk_level if detail is not None else None,
            "request_id": result.request_id,
            "event_id": result.event_id,
            # A bounded, fixed-shape receipt (result_receipt.py), never output.
            "receipt": result.result_receipt if succeeded else None,
        }
    return payload


def _reject_constant(token: str):
    raise ValueError(f"non-standard JSON constant {token}")


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = value
    return obj


def _valid_request_id(value: object) -> bool:
    # MCP: request ids are strings or integers, never null; bool is not int here.
    return (type(value) is str and len(value) <= 256) or (type(value) is int and abs(value) < 2 ** 63)


class McpStdioServer:
    """Sequential MCP protocol state machine. Transport-agnostic for tests."""

    def __init__(self, session: GatewaySession, *, log=None, proxy=None):
        self._session = session
        self._proxy = proxy  # mcp_proxy.ProxyHub in proxy mode, else None
        self._log = log if log is not None else sys.stderr
        self._initialized = False
        self._protocol_version = PROTOCOL_VERSION

    # -- transport -----------------------------------------------------
    def handle_line(self, raw: bytes | None) -> dict | None:
        """One framed line in, at most one JSON-RPC message out."""
        if raw is None:
            return self._error(None, INVALID_REQUEST, "消息过大（超过 1 MiB）")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return self._error(None, PARSE_ERROR, "Parse error: 消息不是有效的 UTF-8")
        if not text.strip():
            return None
        try:
            message = json.loads(text, parse_constant=_reject_constant,
                                 object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            return self._error(None, PARSE_ERROR, "Parse error: 消息不是有效的 JSON")
        return self.handle_message(message)

    def serve(self, instream: BinaryIO, outstream: BinaryIO) -> None:
        for raw in _read_lines(instream, MAX_MESSAGE_BYTES):
            response = self.handle_line(raw)
            if response is not None:
                data = json.dumps(response, ensure_ascii=False, separators=(",", ":"),
                                  allow_nan=False)
                outstream.write(data.encode("utf-8") + b"\n")
                outstream.flush()

    # -- dispatch ------------------------------------------------------
    def handle_message(self, message: object) -> dict | None:
        if isinstance(message, list):
            # JSON-RPC batching was removed from MCP in 2025-06-18.
            return self._error(None, INVALID_REQUEST, "Invalid Request: 不支持批量请求")
        if not isinstance(message, dict):
            return self._error(None, INVALID_REQUEST, "Invalid Request: 消息必须是 JSON 对象")
        if "method" not in message and ("result" in message or "error" in message):
            return None  # a response to a request we never send; ignore
        has_id = "id" in message
        request_id = message.get("id")
        if has_id and not _valid_request_id(request_id):
            return self._error(None, INVALID_REQUEST, "Invalid Request: id 必须是字符串或整数")
        method = message.get("method")
        if message.get("jsonrpc") != "2.0" or type(method) is not str:
            if not has_id:
                return None  # malformed notification: never answered
            return self._error(request_id, INVALID_REQUEST,
                               "Invalid Request: 需要 jsonrpc=\"2.0\" 与字符串 method")
        params = message.get("params", {})
        if params is None:
            params = {}
        if not has_id:
            self._notification(method, params)
            return None
        if not isinstance(params, dict):
            return self._error(request_id, INVALID_PARAMS, "Invalid params: params 必须是对象")
        try:
            return {"jsonrpc": "2.0", "id": request_id, "result": self._request(method, params, request_id)}
        except ProtocolError as exc:
            return self._error(request_id, exc.code, exc.message, exc.data)
        except Exception:
            # Never leak internals to the client; the gateway already failed closed.
            traceback.print_exc(file=self._log)
            return self._error(request_id, INTERNAL_ERROR, "Internal error")

    def _notification(self, method: str, params: object) -> None:
        # notifications/initialized needs no action: requests are accepted
        # once initialize has been answered. notifications/cancelled has
        # nothing to cancel because requests are handled synchronously.
        # Unknown notifications are ignored, as JSON-RPC requires.
        return None

    def _request(self, method: str, params: dict, request_id: object) -> dict:
        if method == "ping":
            return {}
        if method == "initialize":
            return self._initialize(params)
        if not self._initialized:
            raise ProtocolError(SERVER_NOT_INITIALIZED, "Server not initialized: 请先发送 initialize")
        if method == "tools/list":
            return self._tools_list(params)
        if method == "tools/call":
            return self._tools_call(params, request_id)
        raise ProtocolError(METHOD_NOT_FOUND, f"Method not found: {method[:100]}")

    def _initialize(self, params: dict) -> dict:
        if self._initialized:
            raise ProtocolError(INVALID_REQUEST, "Invalid Request: 会话已初始化")
        requested = params.get("protocolVersion")
        if type(requested) is not str:
            raise ProtocolError(INVALID_PARAMS, "Invalid params: 缺少 protocolVersion")
        # Version negotiation: echo a supported version, else offer ours.
        self._protocol_version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        self._initialized = True
        client = params.get("clientInfo")
        name = client.get("name") if isinstance(client, dict) else None
        print(f"[ai360-mcp] initialize client={_bounded_text(name, 64) or '?'} "
              f"protocol={self._protocol_version} agent={self._session.agent_id}", file=self._log)
        info = {"name": SERVER_NAME, "version": SERVER_VERSION}
        instructions = ("本服务器的每次工具调用都经过 AI360 安全网关授权并写入审计。"
                        "被拒绝或待审核的调用不会执行，返回 isError 与中文原因；"
                        "请不要通过其他途径绕过被拒绝的操作。")
        if self._proxy is not None:
            instructions += ("名称形如 <服务器>__<工具> 的工具来自管理员登记的上游 MCP 服务器："
                             "调用先经网关授权再转发，返回内容经过敏感信息检测，可能被脱敏或扣留。")
        if self._protocol_version >= "2025-06-18":
            info["title"] = SERVER_TITLE
        return {
            "protocolVersion": self._protocol_version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": info,
            "instructions": instructions,
        }

    @property
    def _structured(self) -> bool:
        return self._protocol_version >= "2025-06-18"

    def _tools_list(self, params: dict) -> dict:
        if params.get("cursor") is not None:
            raise ProtocolError(INVALID_PARAMS, "Invalid params: 无效的 cursor")
        tools = []
        for name in self._session.tool_names():
            doc = _TOOL_DOCS[name]
            tool = {"name": name, "description": doc.description,
                    "inputSchema": tool_input_schema(name)}
            if self._protocol_version >= "2025-03-26":
                tool["annotations"] = {"title": doc.title, "readOnlyHint": doc.read_only,
                                       "destructiveHint": not doc.read_only,
                                       "idempotentHint": doc.read_only, "openWorldHint": False}
            if self._structured:
                tool["title"] = doc.title
                tool["outputSchema"] = OUTPUT_SCHEMA
            tools.append(tool)
        if self._proxy is not None:
            tools.extend(self._proxy.list_tools(self._protocol_version))
        return {"tools": tools}

    def _tools_call(self, params: dict, request_id: object) -> dict:
        name = params.get("name")
        if type(name) is not str:
            raise ProtocolError(INVALID_PARAMS, "Invalid params: 缺少工具名 name")
        if self._proxy is not None and self._proxy.handles(name):
            proxied = self._proxy.call(name, params.get("arguments"), request_id)
            if proxied is None:
                raise ProtocolError(INVALID_PARAMS, f"Unknown tool: {name[:100]}（工具未在网关登记）")
            return proxied
        if not self._session.has_tool(name):
            raise ProtocolError(INVALID_PARAMS, f"Unknown tool: {name[:100]}（工具未在网关登记）")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "Invalid params: arguments 必须是对象")
        extra = sorted(set(arguments) - _ARGUMENT_KEYS)
        if extra:
            # In particular a client cannot smuggle agent_id/principal fields.
            raise ProtocolError(INVALID_PARAMS, "Invalid params: 不支持的参数",
                                {"unexpected": [str(k)[:64] for k in extra[:10]]})
        resource = arguments.get("resource")
        if type(resource) is not str:
            raise ProtocolError(INVALID_PARAMS, "Invalid params: resource 必须是字符串",
                                {"field": "resource"})
        key = arguments.get("idempotency_key")
        if key is not None and (not valid_id(key) or len(key) > 100):
            raise ProtocolError(INVALID_PARAMS, "Invalid params: idempotency_key 格式无效",
                                {"field": "idempotency_key", "pattern": IDEMPOTENCY_PATTERN})
        client_request_id = self._session.client_request_id(request_id, key)
        result, detail = self._session.authorize(name, resource, client_request_id)
        print(f"[ai360-mcp] tools/call tool={name} decision={result.decision} "
              f"status={result.status} outcome={result.execution_outcome} "
              f"request={result.request_id or '-'}", file=self._log)
        return build_tool_result(name, result, detail, structured=self._structured)

    @staticmethod
    def _error(request_id: object, code: int, message: str, data: Any = None) -> dict:
        error: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _read_lines(stream: BinaryIO, limit: int) -> Iterator[bytes | None]:
    """Yield newline-framed messages; ``None`` marks an oversized message."""
    while True:
        line = stream.readline(limit + 1)
        if not line:
            return
        if len(line) > limit and not line.endswith(b"\n"):
            while True:  # discard the rest of the oversized line
                rest = stream.readline(65536)
                if not rest or rest.endswith(b"\n"):
                    break
            yield None
            continue
        yield line


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AI 360 MCP stdio 网关：把受控模拟工具以 MCP 协议暴露给 Agent 宿主。")
    parser.add_argument("--agent-id", default=os.environ.get(AGENT_ENV),
                        help=f"Agent 身份（策略主体），也可用环境变量 {AGENT_ENV}；不接受客户端指定")
    parser.add_argument("--source-id", default=os.environ.get(SOURCE_ENV, DEFAULT_SOURCE_ID),
                        help=f"来源 ID（默认 {DEFAULT_SOURCE_ID}，环境变量 {SOURCE_ENV}）")
    parser.add_argument("--adapter-id", default=os.environ.get(ADAPTER_ENV, DEFAULT_ADAPTER_ID),
                        help=f"适配器 ID（默认 {DEFAULT_ADAPTER_ID}，环境变量 {ADAPTER_ENV}）")
    parser.add_argument("--db", default=None,
                        help="SQLite 安全审计库路径（默认读取 AI360_SQLITE_DB，否则 data/ai360_security.sqlite3）")
    parser.add_argument("--init-db", action="store_true",
                        help="启动前显式初始化审计库（管理员操作；已存在的 V3 库只做校验）")
    parser.add_argument("--proxy-config", default=os.environ.get(PROXY_CONFIG_ENV),
                        help=f"代理模式：上游 MCP 服务器配置 JSON（环境变量 {PROXY_CONFIG_ENV}），"
                             "见 docs/mcp-proxy.md")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    # Protocol bytes go ONLY to the real stdout; anything printed by imported
    # modules is diverted to stderr so it cannot corrupt the JSON-RPC stream.
    protocol_out = sys.stdout.buffer
    sys.stdout = sys.stderr
    if not valid_id(args.agent_id):
        print(f"[ai360-mcp] 缺少或无效的 Agent 身份：请用 --agent-id 或 {AGENT_ENV} 指定", file=sys.stderr)
        return 2
    for label, value in (("--source-id", args.source_id), ("--adapter-id", args.adapter_id)):
        if not valid_id(value):
            print(f"[ai360-mcp] 无效的 {label}", file=sys.stderr)
            return 2
    try:
        path = Path(args.db).resolve() if args.db else configured_path()
        store = SQLiteSecurityStore(path)
        if args.init_db:
            store.initialize()
    except Exception as exc:
        print(f"[ai360-mcp] 审计库配置无效：{type(exc).__name__}", file=sys.stderr)
        return 2
    if not store.path.is_file():
        # Keep serving: every call is then denied SQLITE_AUTHORITY_UNAVAILABLE.
        print(f"[ai360-mcp] 警告：审计库 {store.path} 不存在，所有工具调用将被拒绝；"
              "请先运行 python execution_runtime.py init 或使用 --init-db", file=sys.stderr)
    proxy_config = None
    extra_tools: tuple[str, ...] = ()
    if args.proxy_config:
        from mcp_proxy import pinned_gateway_tool_names
        from mcp_tool_pinning import PinFileError, load_pins
        from mcp_upstream import ProxyConfigError, load_proxy_config
        try:
            proxy_config = load_proxy_config(args.proxy_config)
            extra_tools = pinned_gateway_tool_names(proxy_config, load_pins(proxy_config.pins_file))
        except (ProxyConfigError, PinFileError) as exc:
            print(f"[ai360-mcp] 代理配置无效：{exc}", file=sys.stderr)
            return 2
    session = GatewaySession(store, agent_id=args.agent_id, source_id=args.source_id,
                             adapter_id=args.adapter_id, extra_tool_names=extra_tools)
    proxy = None
    if proxy_config is not None:
        from mcp_proxy import ProxyHub
        try:
            proxy = ProxyHub(proxy_config, session=session, builtin_tool_names=tuple(_TOOL_DOCS))
        except Exception as exc:
            print(f"[ai360-mcp] 代理初始化失败：{type(exc).__name__}", file=sys.stderr)
            return 2
        print(f"[ai360-mcp] 代理模式：{len(proxy_config.servers)} 个上游服务器，"
              f"{len(extra_tools)} 个已固定工具", file=sys.stderr)
    try:
        McpStdioServer(session, proxy=proxy).serve(sys.stdin.buffer, protocol_out)
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    finally:
        if proxy is not None:
            proxy.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
