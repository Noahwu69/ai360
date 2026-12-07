"""AI360 MCP proxy mode: sit in front of upstream MCP servers.

``mcp_gateway_server.py --proxy-config proxy.json`` re-exposes the tools of
one or more upstream stdio MCP servers (see :mod:`mcp_upstream`) under
namespaced names ``<server>__<tool>``. For every proxied ``tools/call``:

1. the call is written to the proxy audit (``CALL_REQUESTED``);
2. the upstream tool list is re-read and the tool's pinned SHA-256 is checked
   (rug-pull detection, :mod:`mcp_tool_pinning`); a changed, unpinned or
   poisoned tool is refused with a stable reason code and never forwarded;
3. the call goes through ``ToolGateway`` exactly like AI360's own tools:
   agent/tool/resource policy, SQLite decision audit, replay protection.
   The namespaced tool name must be in the Agent's policy -- by default it is
   not, so a newly proxied tool is denied until an administrator allows it;
4. ``FORWARDING`` is audited, then the call is forwarded upstream;
5. the upstream result is screened by :mod:`mcp_output_dlp` (redact or
   withhold) and ``RESULT_RETURNED`` / ``RESULT_WITHHELD`` is audited.

Any failure to write the proxy audit before step 4 means the call is not
forwarded; after it, the result is withheld. The proxy audit is a separate,
hash-chained SQLite file: it never stores arguments or tool output, only
digests, counts and reason codes.

Administrator commands (never reachable from the Agent)::

    python mcp_proxy.py pin    --config proxy.json            # review only
    python mcp_proxy.py pin    --config proxy.json --yes      # approve & pin
    python mcp_proxy.py verify --config proxy.json            # exit 1 on drift
    python mcp_proxy.py audit  --config proxy.json --verify-chain
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    _HERE = str(Path(__file__).resolve().parent)
    if _HERE not in sys.path:
        sys.path.insert(0, _HERE)

from mcp_output_dlp import WITHHELD_REASONS, OutputDlp, Withheld  # noqa: E402
from mcp_tool_pinning import (  # noqa: E402
    FINDING_REASONS, PinFileError, ServerPins, ToolPin, blocking_findings, description_findings,
    load_pins, now_iso, save_pins, tool_pin_digest, valid_upstream_tool_name,
)
from mcp_upstream import (  # noqa: E402
    ProxyConfig, ProxyConfigError, UpstreamClient, UpstreamError, UpstreamServerConfig,
    load_proxy_config,
)

NAMESPACE_SEPARATOR = "__"
MAX_ARGUMENT_BYTES = 256 * 1024
GENESIS_HASH = "0" * 64

# Why a proxied tool is hidden from tools/list and refused by tools/call.
TOOL_REASONS = {
    "TOOL_NOT_PINNED": "该上游工具尚未经管理员审核固定（pin）",
    "TOOL_PIN_MISMATCH": "该上游工具的描述或参数定义与管理员固定时不一致（疑似 rug-pull），已停用",
    "PIN_COMMAND_MISMATCH": "上游服务器的启动命令与固定时不一致，该服务器的全部工具已停用",
    "TOOL_POISONED": "该上游工具的描述含可疑的隐藏指令，已停用",
    "TOOL_INVALID_DEFINITION": "该上游工具的定义无效（名称或 inputSchema 不符合要求）",
    "TOOL_DUPLICATE_NAME": "上游服务器返回了重复的工具名，已全部停用",
    "TOOL_REMOVED_UPSTREAM": "该工具已不在上游服务器的工具列表中",
    "UPSTREAM_UNAVAILABLE": "上游服务器不可用",
}
UPSTREAM_REASONS = {
    "UPSTREAM_START_FAILED": "上游服务器无法启动",
    "UPSTREAM_UNAVAILABLE": "上游服务器多次异常退出，已停止重启",
    "UPSTREAM_EXITED": "上游服务器进程意外退出",
    "UPSTREAM_TIMEOUT": "上游服务器响应超时",
    "UPSTREAM_PROTOCOL_ERROR": "上游服务器返回了无效的协议消息",
    "UPSTREAM_JSONRPC_ERROR": "上游服务器返回了协议错误",
    "UPSTREAM_TOO_MANY_TOOLS": "上游服务器返回的工具过多",
}
PROXY_REASONS = {
    "PROXY_AUDIT_UNAVAILABLE": "代理审计不可写，已按失败关闭处理",
    "RESOURCE_ARGUMENT_INVALID": "缺少或无效的资源参数（管理员为该工具指定了资源参数）",
    "ARGUMENTS_TOO_LARGE": "工具参数过大",
}


def namespaced(server_id: str, tool_name: str) -> str:
    return f"{server_id}{NAMESPACE_SEPARATOR}{tool_name}"


def arguments_digest(arguments: dict) -> str:
    text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# -- audit --------------------------------------------------------------------

class ProxyAuditError(Exception):
    pass


class ProxyAuditLog:
    """Append-only, hash-chained proxy audit (separate from the authority DB).

    Each row stores ``record_hash = SHA-256(prev_hash + canonical row)``;
    :meth:`verify_chain` detects an edited, deleted or reordered row. This is
    tamper *evidence* for an honest-but-curious reader, not a signature: whoever
    can write the file can rebuild the whole chain.
    """

    FIELDS = ("recorded_at", "session_id", "agent_id", "server_id", "tool", "event",
              "reason_code", "gateway_request_id", "arguments_sha256", "details")

    def __init__(self, path: Path):
        self.path = Path(path)

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.path), timeout=10.0, isolation_level=None)
        con.execute("PRAGMA busy_timeout=10000")
        return con

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        con = self._connect()
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("""CREATE TABLE IF NOT EXISTS proxy_audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                recorded_at TEXT NOT NULL, session_id TEXT, agent_id TEXT, server_id TEXT,
                tool TEXT, event TEXT NOT NULL, reason_code TEXT, gateway_request_id TEXT,
                arguments_sha256 TEXT, details TEXT NOT NULL,
                prev_hash TEXT NOT NULL, record_hash TEXT NOT NULL)""")
        finally:
            con.close()

    @staticmethod
    def _hash(prev: str, row: dict) -> str:
        canonical = json.dumps([row[f] for f in ProxyAuditLog.FIELDS], ensure_ascii=False,
                               separators=(",", ":"))
        return hashlib.sha256((prev + "\n" + canonical).encode("utf-8")).hexdigest()

    def append(self, event: str, *, session_id=None, agent_id=None, server_id=None, tool=None,
               reason_code=None, gateway_request_id=None, arguments_sha256=None,
               details: dict | None = None) -> None:
        row = {"recorded_at": now_iso(), "session_id": session_id, "agent_id": agent_id,
               "server_id": server_id, "tool": tool, "event": event, "reason_code": reason_code,
               "gateway_request_id": gateway_request_id, "arguments_sha256": arguments_sha256,
               "details": json.dumps(details or {}, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":"))}
        try:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                last = con.execute(
                    "SELECT record_hash FROM proxy_audit ORDER BY seq DESC LIMIT 1").fetchone()
                prev = last[0] if last else GENESIS_HASH
                con.execute(
                    "INSERT INTO proxy_audit (" + ",".join(self.FIELDS) + ",prev_hash,record_hash) "
                    "VALUES (" + ",".join("?" * (len(self.FIELDS) + 2)) + ")",
                    [row[f] for f in self.FIELDS] + [prev, self._hash(prev, row)])
                con.execute("COMMIT")
            except BaseException:
                try:
                    con.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                con.close()
        except sqlite3.Error as exc:
            raise ProxyAuditError(type(exc).__name__) from None

    def records(self, *, limit: int = 1000) -> list[dict]:
        con = self._connect()
        try:
            con.row_factory = sqlite3.Row
            rows = con.execute("SELECT * FROM proxy_audit ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        finally:
            con.close()
        out = []
        for row in reversed(rows):
            item = dict(row)
            item["details"] = json.loads(item["details"])
            out.append(item)
        return out

    def verify_chain(self) -> tuple[bool, int, int | None]:
        """(ok, rows checked, first bad seq)."""
        con = self._connect()
        try:
            con.row_factory = sqlite3.Row
            prev = GENESIS_HASH
            count = 0
            for row in con.execute("SELECT * FROM proxy_audit ORDER BY seq"):
                count += 1
                data = {f: row[f] for f in self.FIELDS}
                if row["prev_hash"] != prev or row["record_hash"] != self._hash(prev, data):
                    return False, count, row["seq"]
                prev = row["record_hash"]
            return True, count, None
        finally:
            con.close()


# -- tool evaluation ----------------------------------------------------------

@dataclass
class ToolState:
    server_id: str
    upstream_name: str
    name: str
    visible: bool
    reason_code: str | None
    digest: str | None = None
    findings: list[str] = field(default_factory=list)
    definition: dict | None = None

    def key(self) -> tuple:
        return (self.visible, self.reason_code, self.digest, tuple(self.findings))


def evaluate_server_tools(server: UpstreamServerConfig, tools: list[dict], pins: ServerPins | None,
                          other_names: set[str]) -> dict[str, ToolState]:
    """Decide visibility for each upstream tool. Pure function (used by CLI too)."""
    states: dict[str, ToolState] = {}
    counts: dict[str, int] = {}
    for tool in tools:
        name = tool.get("name")
        if isinstance(name, str):
            counts[name] = counts.get(name, 0) + 1
    own_names = set(counts)
    others = set(other_names) - own_names
    command_ok = pins is not None and pins.command_sha256 == server.command_sha256
    for tool in tools:
        name = tool.get("name")
        if not valid_upstream_tool_name(name):
            continue  # cannot be named safely; reported by the CLI review only
        state = ToolState(server.server_id, name, namespaced(server.server_id, name), False, None)
        states[name] = state
        try:
            state.digest = tool_pin_digest(tool)
        except (TypeError, ValueError):
            state.reason_code = "TOOL_INVALID_DEFINITION"
            continue
        state.findings = description_findings(tool, other_tool_names=others)
        schema = tool.get("inputSchema")
        if counts[name] > 1:
            state.reason_code = "TOOL_DUPLICATE_NAME"
        elif not isinstance(schema, dict) or schema.get("type") != "object" \
                or (tool.get("description") is not None and type(tool.get("description")) is not str):
            state.reason_code = "TOOL_INVALID_DEFINITION"
        elif blocking_findings(state.findings, server.rule(name).accept_findings):
            state.reason_code = "TOOL_POISONED"
        elif pins is None or name not in pins.tools:
            state.reason_code = "TOOL_NOT_PINNED"
        elif not command_ok:
            state.reason_code = "PIN_COMMAND_MISMATCH"
        elif pins.tools[name].sha256 != state.digest:
            state.reason_code = "TOOL_PIN_MISMATCH"
        else:
            state.visible = True
            state.definition = tool
    if pins is not None:
        for name in pins.tools:
            if name not in states:
                states[name] = ToolState(server.server_id, name, namespaced(server.server_id, name),
                                         False, "TOOL_REMOVED_UPSTREAM")
    return states


def _error_result(text: str, request_id: str | None = None, meta: dict | None = None) -> dict:
    if request_id:
        text += f"\n审计请求 ID：{request_id}"
    result: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": True}
    if meta:
        result["_meta"] = {"ai360/proxy": meta}
    return result


def pinned_gateway_tool_names(config: ProxyConfig, pins: dict[str, ServerPins]) -> tuple[str, ...]:
    """Namespaced names the gateway registry must know: everything an admin pinned."""
    return tuple(sorted(namespaced(sid, name) for sid, server_pins in pins.items()
                        if sid in config.servers for name in server_pins.tools))


class ProxyHub:
    """Proxied tools for one MCP session. Sequential, like the server itself."""

    def __init__(self, config: ProxyConfig, *, session, log=None, dlp: OutputDlp | None = None,
                 builtin_tool_names: tuple[str, ...] = ()):
        self.config = config
        self._session = session
        self._log = log if log is not None else sys.stderr
        self._pins = load_pins(config.pins_file)
        self._audit = ProxyAuditLog(config.audit_db)
        self._audit.initialize()
        self._dlp = dlp if dlp is not None else OutputDlp()
        self._builtins = set(builtin_tool_names)
        self._clients = {sid: UpstreamClient(cfg, log=self._log) for sid, cfg in config.servers.items()}
        self._listed: dict[str, list[str]] = {sid: [] for sid in config.servers}
        self._states: dict[str, ToolState] = {}
        self.gateway_tool_names = pinned_gateway_tool_names(config, self._pins)

    # -- helpers -------------------------------------------------------
    def _audit_event(self, event: str, **kwargs) -> None:
        self._audit.append(event, session_id=getattr(self._session, "session_id", None),
                           agent_id=getattr(self._session, "agent_id", None), **kwargs)

    def _note(self, event: str, **kwargs) -> None:
        """Best-effort audit for state changes (refusals are still enforced)."""
        try:
            self._audit_event(event, **kwargs)
        except ProxyAuditError:
            print(f"[ai360-mcp-proxy] 审计写入失败：{event}", file=self._log)

    @staticmethod
    def split_name(name: object) -> tuple[str, str] | None:
        if type(name) is not str or NAMESPACE_SEPARATOR not in name:
            return None
        server_id, tool = name.split(NAMESPACE_SEPARATOR, 1)
        return (server_id, tool) if server_id and tool else None

    def handles(self, name: object) -> bool:
        parts = self.split_name(name)
        return parts is not None and parts[0] in self.config.servers

    def _other_names(self, server_id: str) -> set[str]:
        names = set(self._builtins)
        for sid, listed in self._listed.items():
            if sid != server_id:
                names.update(listed)
                names.update(namespaced(sid, n) for n in listed)
        return names

    # -- refresh -------------------------------------------------------
    def _list(self, server_id: str) -> list[dict] | UpstreamError:
        try:
            tools = self._clients[server_id].list_tools()
        except UpstreamError as exc:
            self._listed[server_id] = []
            return exc
        self._listed[server_id] = [t.get("name") for t in tools if valid_upstream_tool_name(t.get("name"))]
        return tools

    def _evaluate(self, server_id: str, tools: list[dict] | UpstreamError) -> None:
        if isinstance(tools, UpstreamError):
            pinned = self._pins.get(server_id)
            states = {name: ToolState(server_id, name, namespaced(server_id, name), False,
                                      "UPSTREAM_UNAVAILABLE")
                      for name in (pinned.tools if pinned else {})}
            self._apply(server_id, states, upstream_code=tools.code)
            return
        self._apply(server_id, evaluate_server_tools(
            self.config.servers[server_id], tools, self._pins.get(server_id),
            self._other_names(server_id)))

    def refresh(self, server_id: str) -> None:
        """Re-read one server's tools/list and re-check every pin."""
        self._evaluate(server_id, self._list(server_id))

    def refresh_all(self) -> None:
        # List every server first so cross-server shadowing sees all names.
        listed = {sid: self._list(sid) for sid in self.config.servers}
        for sid, tools in listed.items():
            self._evaluate(sid, tools)

    def _apply(self, server_id: str, states: dict[str, ToolState], upstream_code: str | None = None) -> None:
        current = {s.name: s for s in self._states.values() if s.server_id == server_id}
        for state in states.values():
            previous = current.pop(state.name, None)
            if previous is None or previous.key() != state.key():
                pin = self._pins.get(server_id)
                pinned = pin.tools.get(state.upstream_name) if pin else None
                self._note("TOOL_STATE", server_id=server_id, tool=state.name,
                           reason_code=state.reason_code,
                           details={"visible": state.visible, "sha256": state.digest,
                                    "pinned_sha256": pinned.sha256 if pinned else None,
                                    "findings": state.findings, "upstream_error": upstream_code})
                if not state.visible:
                    print(f"[ai360-mcp-proxy] 停用 {state.name}：{state.reason_code}", file=self._log)
            self._states[state.name] = state
        for gone in current:
            del self._states[gone]

    # -- MCP surface ---------------------------------------------------
    def list_tools(self, protocol_version: str) -> list[dict]:
        self.refresh_all()
        exposed = []
        for name in sorted(self._states):
            state = self._states[name]
            if not state.visible or state.definition is None:
                continue
            tool = state.definition
            description = tool.get("description") or ""
            entry: dict[str, Any] = {
                "name": state.name,
                "description": f"[经 AI360 安全网关代理，上游服务器 {state.server_id}] {description}",
                "inputSchema": tool["inputSchema"],
            }
            if protocol_version >= "2025-03-26" and isinstance(tool.get("annotations"), dict):
                entry["annotations"] = tool["annotations"]
            if protocol_version >= "2025-06-18":
                title = tool.get("title") if type(tool.get("title")) is str else state.upstream_name
                entry["title"] = f"{title}（经 AI360 代理）"
            exposed.append(entry)
        return exposed

    def known(self, name: str) -> bool:
        return name in self._states or name in self.gateway_tool_names

    def call(self, name: str, arguments: object, jsonrpc_id: object) -> dict | None:
        """Handle one proxied tools/call. ``None`` means "unknown tool" (-32602)."""
        from mcp_gateway_server import INVALID_PARAMS, ProtocolError, build_tool_result

        server_id, upstream_name = self.split_name(name)
        server = self.config.servers[server_id]
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "Invalid params: arguments 必须是对象")
        try:
            digest = arguments_digest(arguments)
            size = len(json.dumps(arguments, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError):
            raise ProtocolError(INVALID_PARAMS, "Invalid params: arguments 不是有效 JSON") from None
        if size > MAX_ARGUMENT_BYTES:
            raise ProtocolError(INVALID_PARAMS, "Invalid params: " + PROXY_REASONS["ARGUMENTS_TOO_LARGE"])
        if server.verify_before_call or self._clients[server_id].list_changed or name not in self._states:
            self.refresh(server_id)
        if not self.known(name):
            return None
        audit = {"server_id": server_id, "tool": name, "arguments_sha256": digest}
        try:
            self._audit_event("CALL_REQUESTED", **audit)
        except ProxyAuditError:
            return _error_result("AI360 拒绝：" + PROXY_REASONS["PROXY_AUDIT_UNAVAILABLE"]
                                 + "（PROXY_AUDIT_UNAVAILABLE），未转发。")
        state = self._states.get(name)
        code = state.reason_code if state is not None else "TOOL_REMOVED_UPSTREAM"
        if state is None or not state.visible:
            self._note("CALL_BLOCKED", reason_code=code, **audit)
            return _error_result(f"AI360 拒绝了此次工具调用，未转发：{TOOL_REASONS.get(code, code)}（{code}）。",
                                 meta={"reason_code": code, "forwarded": False})
        rule = server.rule(upstream_name)
        if rule.resource_argument is not None:
            value = arguments.get(rule.resource_argument)
            if type(value) is not str or not value.strip() or len(rule.resource_prefix + value) > 512:
                self._note("CALL_BLOCKED", reason_code="RESOURCE_ARGUMENT_INVALID", **audit)
                return _error_result("AI360 拒绝：" + PROXY_REASONS["RESOURCE_ARGUMENT_INVALID"]
                                     + f"（参数 {rule.resource_argument}，RESOURCE_ARGUMENT_INVALID），未转发。",
                                     meta={"reason_code": "RESOURCE_ARGUMENT_INVALID", "forwarded": False})
            resource = rule.resource_prefix + value
        else:
            resource = f"mcp/{server_id}/{upstream_name}"

        client_request_id = self._session.client_request_id(jsonrpc_id, None)
        result, detail = self._session.authorize(name, resource, client_request_id)
        succeeded = (result.decision == "allow" and result.executed is True
                     and result.execution_outcome == "succeeded")
        audit["gateway_request_id"] = result.request_id
        if not succeeded:
            self._note("GATEWAY_REFUSED", reason_code=(detail.reason_code if detail else result.reason_code),
                       details={"decision": result.decision, "status": result.status}, **audit)
            refused = build_tool_result(name, result, detail, structured=False)
            refused["_meta"] = {"ai360/proxy": {"forwarded": False, "decision": result.decision,
                                                "request_id": result.request_id}}
            return refused
        try:
            self._audit_event("FORWARDING", details={"resource_sha256": hashlib.sha256(
                resource.encode("utf-8")).hexdigest(), "tool_sha256": state.digest}, **audit)
        except ProxyAuditError:
            return _error_result("AI360 拒绝：" + PROXY_REASONS["PROXY_AUDIT_UNAVAILABLE"]
                                 + "（PROXY_AUDIT_UNAVAILABLE），已授权但未转发。", result.request_id)
        print(f"[ai360-mcp-proxy] forward tool={name} request={result.request_id}", file=self._log)
        try:
            upstream_result = self._clients[server_id].call_tool(upstream_name, arguments)
        except UpstreamError as exc:
            self._note("UPSTREAM_FAILED", reason_code=exc.code,
                       details={"maybe_executed": exc.maybe_executed}, **audit)
            reason = UPSTREAM_REASONS.get(exc.code, exc.code)
            if exc.maybe_executed:
                text = (f"AI360：{reason}（{exc.code}）。请求已转发，上游是否执行无法确认；"
                        "为避免重复副作用，请不要自动重试，联系管理员核对审计记录。")
            else:
                text = f"AI360：{reason}（{exc.code}），请求未转发给上游。"
            return _error_result(text, result.request_id,
                                 {"forwarded": exc.maybe_executed, "reason_code": exc.code,
                                  "execution_outcome": "unknown" if exc.maybe_executed else "not_executed"})
        try:
            screened = self._dlp.screen_result(upstream_result, max_chars=server.max_output_chars,
                                               mode=server.output_dlp,
                                               allow_source_code=server.allow_source_code)
        except Withheld as withheld:
            self._note("RESULT_WITHHELD", reason_code=withheld.code, **audit)
            return _error_result(
                f"AI360 已扣留上游工具的返回内容：{WITHHELD_REASONS.get(withheld.code, withheld.code)}"
                f"（{withheld.code}）。上游工具已执行，请不要自动重试。", result.request_id,
                {"forwarded": True, "reason_code": withheld.code, "withheld": True})
        try:
            self._audit_event("RESULT_RETURNED", details={
                "redactions": screened.redactions, "blocked_types": screened.blocked_types,
                "text_chars": screened.text_chars, "upstream_is_error": screened.is_error,
                "dropped_structured_content": screened.dropped_structured}, **audit)
        except ProxyAuditError:
            return _error_result("AI360 已扣留返回内容：" + PROXY_REASONS["PROXY_AUDIT_UNAVAILABLE"]
                                 + "（PROXY_AUDIT_UNAVAILABLE）。上游工具已执行，请不要自动重试。",
                                 result.request_id)
        return {"content": screened.content, "isError": screened.is_error,
                "_meta": {"ai360/proxy": {"forwarded": True, "request_id": result.request_id,
                                          "redactions": screened.redactions,
                                          "blocked_non_text": sum(screened.blocked_types.values())}}}

    def close(self) -> None:
        for client in self._clients.values():
            client.stop()
        self._dlp.close()


# -- administrator CLI ----------------------------------------------------------

def _visible_text(text: object, limit: int = 300) -> str:
    """Show hidden characters to the reviewer instead of rendering them."""
    if not isinstance(text, str):
        return repr(text)
    out = []
    for char in text[:limit]:
        if char in "\n\t":
            out.append({"\n": "\\n", "\t": "\\t"}[char])
        elif not char.isprintable():
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    return "".join(out) + ("…" if len(text) > limit else "")


def _collect(config: ProxyConfig, server_ids: list[str]) -> dict[str, list[dict] | UpstreamError]:
    listed: dict[str, list[dict] | UpstreamError] = {}
    for sid in server_ids:
        client = UpstreamClient(config.servers[sid])
        try:
            listed[sid] = client.list_tools()
        except UpstreamError as exc:
            listed[sid] = exc
        finally:
            client.stop()
    return listed


def _names_by_server(listed: dict) -> dict[str, set[str]]:
    return {sid: {t.get("name") for t in tools if valid_upstream_tool_name(t.get("name"))}
            for sid, tools in listed.items() if isinstance(tools, list)}


def _others(names: dict[str, set[str]], sid: str) -> set[str]:
    from mcp_gateway_server import _TOOL_DOCS
    out = set(_TOOL_DOCS)
    for other, values in names.items():
        if other != sid:
            out |= values | {namespaced(other, v) for v in values}
    return out


def cmd_pin(args, out=sys.stdout) -> int:
    config = load_proxy_config(args.config)
    server_ids = args.server or list(config.servers)
    unknown = [s for s in server_ids if s not in config.servers]
    if unknown:
        print(f"未知服务器：{unknown}", file=out)
        return 2
    pins = load_pins(config.pins_file)
    listed = _collect(config, list(config.servers))
    names = _names_by_server(listed)
    status = 0
    for sid in server_ids:
        server = config.servers[sid]
        tools = listed[sid]
        print(f"== 服务器 {sid}  命令摘要 {server.command_sha256[:16]}", file=out)
        if isinstance(tools, UpstreamError):
            print(f"   无法连接：{tools.code}", file=out)
            status = 1
            continue
        previous = pins.get(sid)
        if previous is not None and previous.command_sha256 != server.command_sha256:
            print("   注意：启动命令与上次固定时不同，本次固定会替换全部记录", file=out)
        selected = set(args.tool) if args.tool else None
        new_tools: dict[str, ToolPin] = {}
        for tool in tools:
            name = tool.get("name")
            if not valid_upstream_tool_name(name):
                print(f"   ✗ {_visible_text(name, 80)}：工具名不合规，跳过", file=out)
                continue
            if selected is not None and name not in selected:
                continue
            digest = tool_pin_digest(tool)
            findings = description_findings(tool, other_tool_names=_others(names, sid) - names[sid])
            blocking = blocking_findings(findings, server.rule(name).accept_findings)
            old = previous.tools.get(name) if previous else None
            print(f"   - {namespaced(sid, name)}  sha256={digest[:16]}…", file=out)
            print(f"     描述：{_visible_text(tool.get('description'))}", file=out)
            for code in findings:
                mark = "阻断" if code in blocking else "已接受"
                print(f"     ⚠ {code}（{mark}）：{FINDING_REASONS.get(code, code)}", file=out)
            if blocking:
                print("     ✗ 拒绝固定：描述含可疑内容", file=out)
                status = 1
                continue
            if old is not None and old.sha256 != digest and not args.repin:
                print(f"     ✗ 与已固定版本不同（旧 {old.sha256[:16]}…）；确认无误后加 --repin", file=out)
                status = 1
                if old is not None:
                    new_tools[name] = old
                continue
            keep = old if (old is not None and old.sha256 == digest) else ToolPin(digest, now_iso())
            new_tools[name] = keep
            print("     ✓ 可固定" if old is None or old.sha256 != digest else "     ✓ 已固定，未变化", file=out)
        if selected is not None and previous is not None and previous.command_sha256 == server.command_sha256:
            for name, pin in previous.tools.items():
                if name not in selected:
                    new_tools.setdefault(name, pin)
        if args.yes:
            pins[sid] = ServerPins(server.command_sha256, new_tools)
    if args.yes:
        save_pins(config.pins_file, pins)
        print(f"已写入 {config.pins_file}（重启 MCP 服务器后生效）", file=out)
    else:
        print("仅审阅，未写入。确认后加 --yes 固定。", file=out)
    return status


def cmd_verify(args, out=sys.stdout) -> int:
    config = load_proxy_config(args.config)
    pins = load_pins(config.pins_file)
    listed = _collect(config, list(config.servers))
    names = _names_by_server(listed)
    bad = 0
    for sid, server in config.servers.items():
        tools = listed[sid]
        if isinstance(tools, UpstreamError):
            print(f"{sid}: 无法连接 {tools.code}", file=out)
            bad += 1
            continue
        states = evaluate_server_tools(server, tools, pins.get(sid), _others(names, sid))
        for name, state in sorted(states.items()):
            flag = "OK" if state.visible else state.reason_code
            print(f"{state.name}: {flag}", file=out)
            bad += 0 if state.visible else 1
    return 1 if bad else 0


def cmd_audit(args, out=sys.stdout) -> int:
    config = load_proxy_config(args.config)
    log = ProxyAuditLog(config.audit_db)
    if not config.audit_db.exists():
        print("审计库不存在", file=out)
        return 1
    if args.verify_chain:
        ok, count, seq = log.verify_chain()
        print(f"哈希链{'完整' if ok else '断裂'}：检查 {count} 条" + ("" if ok else f"，首个异常 seq={seq}"),
              file=out)
        return 0 if ok else 1
    for row in log.records(limit=args.limit):
        print(json.dumps({k: row[k] for k in ("seq", "recorded_at", "event", "tool", "reason_code",
                                                "gateway_request_id", "details")},
                         ensure_ascii=False), file=out)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI360 MCP 代理管理命令（管理员使用）")
    sub = parser.add_subparsers(dest="command", required=True)
    pin = sub.add_parser("pin", help="审阅上游工具并固定其描述哈希")
    pin.add_argument("--config", required=True)
    pin.add_argument("--server", action="append", help="只处理指定服务器（可重复）")
    pin.add_argument("--tool", action="append", help="只固定指定工具（上游原名，可重复）")
    pin.add_argument("--yes", action="store_true", help="确认写入固定记录")
    pin.add_argument("--repin", action="store_true", help="允许替换描述已变化的固定记录")
    verify = sub.add_parser("verify", help="对比当前上游工具与固定记录")
    verify.add_argument("--config", required=True)
    audit = sub.add_parser("audit", help="查看代理审计或校验哈希链")
    audit.add_argument("--config", required=True)
    audit.add_argument("--limit", type=int, default=50)
    audit.add_argument("--verify-chain", action="store_true")
    args = parser.parse_args(argv)
    try:
        return {"pin": cmd_pin, "verify": cmd_verify, "audit": cmd_audit}[args.command](args)
    except (ProxyConfigError, PinFileError) as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
