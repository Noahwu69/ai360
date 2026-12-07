"""Upstream MCP servers behind the AI360 proxy: admin config and stdio client.

The administrator lists upstream MCP servers in a JSON file. Each one is
launched as a child process with a **fixed argv list** (``shell=False``; no
string is ever interpreted by a shell), a minimal environment and its own
working directory. The Agent never chooses a command, an argument, an
environment variable or a server.

:class:`UpstreamClient` speaks MCP (newline-delimited JSON-RPC 2.0 over the
child's stdin/stdout) as a *client*, one request at a time, and treats the
child as untrusted:

* every response is size-limited and strictly parsed; a malformed line, an
  oversized line or a response of the wrong shape is a protocol violation and
  the child is stopped (``UPSTREAM_PROTOCOL_ERROR``);
* every request has a deadline; on timeout a ``notifications/cancelled`` is
  sent and the child is stopped (``UPSTREAM_TIMEOUT``);
* a child that exits is reported as ``UPSTREAM_EXITED`` and restarted lazily,
  at most ``max_restarts`` times per proxy process;
* requests the child sends to us (``sampling/createMessage``,
  ``elicitation/create``, ``roots/list`` ...) are refused with ``-32601``: an
  upstream tool cannot drive the Agent's model or read its roots through the
  proxy. The proxy advertises no client capabilities.

Standard library only.
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_tool_pinning import (
    ACCEPTABLE_FINDINGS, command_digest, strict_json_loads, valid_upstream_tool_name,
)

CONFIG_FORMAT = "ai360-mcp-proxy-v1"
CLIENT_PROTOCOL_VERSION = "2025-06-18"
UPSTREAM_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05", "2025-11-25")
MAX_UPSTREAM_LINE = 1 << 20          # same 1 MiB framing limit as our own server
MAX_TOOLS_PER_SERVER = 256
MAX_LIST_PAGES = 16
PYTHON_PLACEHOLDER = "{python}"

_SERVER_ID = re.compile(r"^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
# Inherited from the proxy's own environment when present. Anything else --
# in particular AI360_* settings, API tokens and cloud credentials -- must be
# passed explicitly in the server's "env" block.
DEFAULT_INHERITED_ENV = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP",
                         "TMPDIR", "HOME", "USERPROFILE", "LANG", "LC_ALL", "PYTHONIOENCODING")

SERVER_KEYS = frozenset({"command", "cwd", "env", "inherit_env", "timeout_seconds",
                         "startup_timeout_seconds", "max_restarts", "max_output_chars",
                         "output_dlp", "allow_source_code", "verify_before_call", "tools",
                         "description"})
TOOL_KEYS = frozenset({"resource_argument", "resource_prefix", "accept_findings"})


class ProxyConfigError(ValueError):
    """The administrator's proxy configuration is invalid (refuse to start)."""


class UpstreamError(Exception):
    """A failed exchange with an upstream server, with a stable reason code.

    ``maybe_executed`` is True when the request had already been written to the
    child: the upstream may have acted on it, so the outcome is *unknown*.
    """

    def __init__(self, code: str, *, maybe_executed: bool = False):
        super().__init__(code)
        self.code = code
        self.maybe_executed = maybe_executed


@dataclass(frozen=True)
class ToolRule:
    resource_argument: str | None = None
    resource_prefix: str = ""
    accept_findings: frozenset[str] = frozenset()


@dataclass(frozen=True)
class UpstreamServerConfig:
    server_id: str
    argv: tuple[str, ...]
    cwd: str | None
    env: dict[str, str]
    timeout_seconds: float = 30.0
    startup_timeout_seconds: float = 10.0
    max_restarts: int = 2
    max_output_chars: int = 16384
    output_dlp: str = "redact"
    allow_source_code: bool = False
    verify_before_call: bool = True
    tools: dict[str, ToolRule] = field(default_factory=dict)

    @property
    def command_sha256(self) -> str:
        return command_digest(list(self.argv), self.cwd)

    def rule(self, tool_name: str) -> ToolRule:
        return self.tools.get(tool_name, ToolRule())


@dataclass(frozen=True)
class ProxyConfig:
    path: Path
    pins_file: Path
    audit_db: Path
    servers: dict[str, UpstreamServerConfig]


def _number(entry: dict, key: str, default: float, low: float, high: float) -> float:
    value = entry.get(key, default)
    if type(value) not in (int, float) or not low < value <= high:
        raise ProxyConfigError(f"{key} must be a number in ({low}, {high}]")
    return float(value)


def _resolve_path(base: Path, value: object, key: str) -> Path:
    if type(value) is not str or not value or "\x00" in value:
        raise ProxyConfigError(f"{key} must be a non-empty path")
    path = Path(value)
    return (path if path.is_absolute() else base / path).resolve()


def _parse_server(server_id: str, entry: object, base: Path, environ: dict) -> UpstreamServerConfig:
    if not _SERVER_ID.fullmatch(server_id) or "--" in server_id:
        raise ProxyConfigError(f"invalid server id {server_id[:40]!r}: use [a-z0-9-], 1-32 chars")
    if not isinstance(entry, dict):
        raise ProxyConfigError(f"server {server_id}: entry must be an object")
    unknown = set(entry) - SERVER_KEYS
    if unknown:
        raise ProxyConfigError(f"server {server_id}: unknown keys {sorted(unknown)[:5]}")
    command = entry.get("command")
    if (not isinstance(command, list) or not 1 <= len(command) <= 64
            or not all(type(a) is str and a and len(a) <= 4096 and "\x00" not in a for a in command)):
        raise ProxyConfigError(f"server {server_id}: command must be a non-empty argv list of strings")
    argv = list(command)
    if argv[0] == PYTHON_PLACEHOLDER:
        argv[0] = sys.executable
    elif not os.path.isabs(argv[0]):
        found = shutil.which(argv[0], path=environ.get("PATH"))
        if found is None:
            raise ProxyConfigError(f"server {server_id}: executable {argv[0][:80]!r} not found")
        argv[0] = found
    argv[0] = str(Path(argv[0]).resolve())
    cwd = entry.get("cwd")
    cwd_path = str(_resolve_path(base, cwd, "cwd")) if cwd is not None else None
    env_block = entry.get("env", {})
    if not isinstance(env_block, dict) or not all(
            type(k) is str and _ENV_NAME.fullmatch(k) and type(v) is str and "\x00" not in v
            for k, v in env_block.items()):
        raise ProxyConfigError(f"server {server_id}: env must map NAME to string")
    inherit = entry.get("inherit_env", list(DEFAULT_INHERITED_ENV))
    if not isinstance(inherit, list) or not all(type(k) is str and _ENV_NAME.fullmatch(k) for k in inherit):
        raise ProxyConfigError(f"server {server_id}: inherit_env must be a list of names")
    env = {k: environ[k] for k in inherit if k in environ}
    env.update(env_block)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    max_restarts = entry.get("max_restarts", 2)
    if type(max_restarts) is not int or not 0 <= max_restarts <= 20:
        raise ProxyConfigError(f"server {server_id}: max_restarts must be 0-20")
    max_output = entry.get("max_output_chars", 16384)
    if type(max_output) is not int or not 1 <= max_output <= 262144:
        raise ProxyConfigError(f"server {server_id}: max_output_chars must be 1-262144")
    mode = entry.get("output_dlp", "redact")
    if mode not in ("redact", "withhold"):
        raise ProxyConfigError(f"server {server_id}: output_dlp must be redact or withhold")
    for key in ("allow_source_code", "verify_before_call"):
        if key in entry and type(entry[key]) is not bool:
            raise ProxyConfigError(f"server {server_id}: {key} must be boolean")
    if "description" in entry and type(entry["description"]) is not str:
        raise ProxyConfigError(f"server {server_id}: description must be a string")
    tools_block = entry.get("tools", {})
    if not isinstance(tools_block, dict):
        raise ProxyConfigError(f"server {server_id}: tools must be an object")
    rules = {}
    for tool_name, rule in tools_block.items():
        if not valid_upstream_tool_name(tool_name) or not isinstance(rule, dict) or set(rule) - TOOL_KEYS:
            raise ProxyConfigError(f"server {server_id}: invalid tool rule {str(tool_name)[:40]!r}")
        argument = rule.get("resource_argument")
        prefix = rule.get("resource_prefix", "")
        accepted = rule.get("accept_findings", [])
        if argument is not None and (type(argument) is not str or not argument or len(argument) > 128):
            raise ProxyConfigError(f"server {server_id}: resource_argument must be an argument name")
        if type(prefix) is not str or len(prefix) > 256 or "\x00" in prefix:
            raise ProxyConfigError(f"server {server_id}: resource_prefix must be a string")
        if not isinstance(accepted, list) or not all(code in ACCEPTABLE_FINDINGS for code in accepted):
            raise ProxyConfigError(
                f"server {server_id}: accept_findings may only contain {sorted(ACCEPTABLE_FINDINGS)}")
        rules[tool_name] = ToolRule(argument, prefix, frozenset(accepted))
    return UpstreamServerConfig(
        server_id=server_id, argv=tuple(argv), cwd=cwd_path, env=env,
        timeout_seconds=_number(entry, "timeout_seconds", 30.0, 0, 600),
        startup_timeout_seconds=_number(entry, "startup_timeout_seconds", 10.0, 0, 120),
        max_restarts=max_restarts, max_output_chars=max_output, output_dlp=mode,
        allow_source_code=entry.get("allow_source_code", False),
        verify_before_call=entry.get("verify_before_call", True), tools=rules)


def load_proxy_config(path: str | Path, *, environ: dict | None = None) -> ProxyConfig:
    """Strictly parse the administrator's proxy config (see docs/mcp-proxy.md)."""
    config_path = Path(path).resolve()
    environ = dict(os.environ if environ is None else environ)
    try:
        data = strict_json_loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProxyConfigError(f"cannot read proxy config: {type(exc).__name__}") from None
    if not isinstance(data, dict) or data.get("format") != CONFIG_FORMAT:
        raise ProxyConfigError(f"proxy config must be an object with format={CONFIG_FORMAT!r}")
    unknown = set(data) - {"format", "pins_file", "audit_db", "servers"}
    if unknown:
        raise ProxyConfigError(f"unknown top-level keys {sorted(unknown)[:5]}")
    base = config_path.parent
    pins_file = _resolve_path(base, data.get("pins_file", "mcp-pins.json"), "pins_file")
    audit_db = _resolve_path(base, data.get("audit_db", "mcp-proxy-audit.sqlite3"), "audit_db")
    servers_block = data.get("servers")
    if not isinstance(servers_block, dict) or not 1 <= len(servers_block) <= 32:
        raise ProxyConfigError("servers must be an object with 1-32 entries")
    servers = {sid: _parse_server(sid, entry, base, environ) for sid, entry in servers_block.items()}
    return ProxyConfig(config_path, pins_file, audit_db, servers)


# -- stdio client -------------------------------------------------------------

_EOF = object()
_MALFORMED = object()
_OVERSIZED = object()


class UpstreamClient:
    """One upstream child process. Not thread-safe: the proxy is sequential."""

    def __init__(self, config: UpstreamServerConfig, *, log=None):
        self.config = config
        self._log = log if log is not None else sys.stderr
        self._proc: subprocess.Popen | None = None
        self._queue: queue.Queue = queue.Queue()
        self._next_id = 0
        self._starts = 0
        self.list_changed = False
        self.server_info: dict | None = None
        self.protocol_version: str | None = None

    # -- lifecycle -----------------------------------------------------
    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def ensure_started(self) -> None:
        if self.running:
            return
        if self._proc is not None:
            self._reap()
        if self._starts > self.config.max_restarts:
            raise UpstreamError("UPSTREAM_UNAVAILABLE")
        self._starts += 1
        self._spawn()
        try:
            self._handshake()
        except UpstreamError:
            self.stop()
            raise

    def _spawn(self) -> None:
        kwargs: dict[str, Any] = {}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            kwargs["start_new_session"] = True  # no signals from the Agent's terminal
        try:
            self._proc = subprocess.Popen(
                list(self.config.argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, cwd=self.config.cwd, env=dict(self.config.env),
                shell=False, close_fds=True, **kwargs)
        except (OSError, ValueError):
            self._proc = None
            raise UpstreamError("UPSTREAM_START_FAILED") from None
        self._queue = queue.Queue()
        proc, q = self._proc, self._queue
        threading.Thread(target=self._pump_stdout, args=(proc, q), daemon=True).start()
        threading.Thread(target=self._pump_stderr, args=(proc,), daemon=True).start()

    def _pump_stdout(self, proc: subprocess.Popen, q: queue.Queue) -> None:
        stream = proc.stdout
        try:
            while True:
                line = stream.readline(MAX_UPSTREAM_LINE + 1)
                if not line:
                    break
                if len(line) > MAX_UPSTREAM_LINE and not line.endswith(b"\n"):
                    q.put(_OVERSIZED)
                    break
                if not line.strip():
                    continue
                try:
                    q.put(strict_json_loads(line.decode("utf-8")))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    q.put(_MALFORMED)
        except (OSError, ValueError):
            pass
        q.put(_EOF)

    def _pump_stderr(self, proc: subprocess.Popen) -> None:
        sid = self.config.server_id
        try:
            for raw in proc.stderr:
                text = raw.decode("utf-8", "replace").rstrip()[:300]
                print(f"[ai360-mcp-proxy:{sid}] {text}", file=self._log)
        except (OSError, ValueError):
            pass

    def stop(self) -> None:
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        self._reap()

    def kill(self) -> None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        self._reap()

    def _reap(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass

    # -- protocol ------------------------------------------------------
    def _write(self, message: dict) -> None:
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        try:
            self._proc.stdin.write(data.encode("utf-8") + b"\n")
            self._proc.stdin.flush()
        except (OSError, ValueError, AttributeError):
            raise UpstreamError("UPSTREAM_EXITED") from None

    def _refuse_server_request(self, message: dict) -> None:
        method = str(message.get("method"))[:64]
        print(f"[ai360-mcp-proxy:{self.config.server_id}] 拒绝上游发起的请求 {method}", file=self._log)
        try:
            self._write({"jsonrpc": "2.0", "id": message.get("id"), "error": {
                "code": -32601, "message": "AI360 代理不向上游服务器开放客户端能力"}})
        except UpstreamError:
            pass

    def request(self, method: str, params: dict | None, timeout: float) -> dict:
        """Send one request and wait for its result object (or raise)."""
        if not self.running:
            raise UpstreamError("UPSTREAM_EXITED")
        self._next_id += 1
        request_id = self._next_id
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self._write(message)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                try:
                    self._write({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                 "params": {"requestId": request_id, "reason": "ai360 proxy timeout"}})
                except UpstreamError:
                    pass
                self.kill()
                raise UpstreamError("UPSTREAM_TIMEOUT", maybe_executed=True)
            try:
                item = self._queue.get(timeout=remaining)
            except queue.Empty:
                continue
            if item is _EOF:
                self.kill()
                raise UpstreamError("UPSTREAM_EXITED", maybe_executed=True)
            if item is _MALFORMED or item is _OVERSIZED or not isinstance(item, dict):
                self.kill()
                raise UpstreamError("UPSTREAM_PROTOCOL_ERROR", maybe_executed=True)
            if "method" in item:
                if "id" in item:
                    self._refuse_server_request(item)
                elif item.get("method") == "notifications/tools/list_changed":
                    self.list_changed = True
                continue  # other notifications (progress, logging, ...) are dropped
            if item.get("id") != request_id:
                continue  # a late answer to a request we already gave up on
            if item.get("jsonrpc") != "2.0":
                self.kill()
                raise UpstreamError("UPSTREAM_PROTOCOL_ERROR", maybe_executed=True)
            if "error" in item:
                error = item["error"]
                if not isinstance(error, dict) or type(error.get("code")) is not int:
                    self.kill()
                    raise UpstreamError("UPSTREAM_PROTOCOL_ERROR", maybe_executed=True)
                # The upstream's error message is never relayed (it is untrusted
                # text). An internal error may have happened after a side effect.
                raise UpstreamError("UPSTREAM_JSONRPC_ERROR",
                                    maybe_executed=error["code"] == -32603)
            result = item.get("result")
            if not isinstance(result, dict):
                self.kill()
                raise UpstreamError("UPSTREAM_PROTOCOL_ERROR", maybe_executed=True)
            return result

    def _handshake(self) -> None:
        try:
            result = self.request("initialize", {
                "protocolVersion": CLIENT_PROTOCOL_VERSION, "capabilities": {},
                "clientInfo": {"name": "ai360-mcp-proxy", "version": "0.1.0"}},
                self.config.startup_timeout_seconds)
        except UpstreamError as exc:
            raise UpstreamError(exc.code if exc.code != "UPSTREAM_JSONRPC_ERROR"
                                else "UPSTREAM_PROTOCOL_ERROR") from None
        version = result.get("protocolVersion")
        capabilities = result.get("capabilities")
        if version not in UPSTREAM_PROTOCOL_VERSIONS or not isinstance(capabilities, dict) \
                or not isinstance(capabilities.get("tools", {}), dict):
            raise UpstreamError("UPSTREAM_PROTOCOL_ERROR")
        info = result.get("serverInfo")
        self.server_info = info if isinstance(info, dict) else None
        self.protocol_version = version
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def list_tools(self) -> list[dict]:
        """All tools (paginated, bounded). Raises UpstreamError."""
        self.ensure_started()
        self.list_changed = False
        tools: list[dict] = []
        cursor = None
        for _ in range(MAX_LIST_PAGES):
            try:
                result = self.request("tools/list", {"cursor": cursor} if cursor else {},
                                      self.config.startup_timeout_seconds)
            except UpstreamError as exc:
                raise UpstreamError(exc.code) from None  # listing has no side effect
            page = result.get("tools")
            if not isinstance(page, list) or not all(isinstance(t, dict) for t in page):
                self.kill()
                raise UpstreamError("UPSTREAM_PROTOCOL_ERROR")
            tools.extend(page)
            if len(tools) > MAX_TOOLS_PER_SERVER:
                self.kill()
                raise UpstreamError("UPSTREAM_TOO_MANY_TOOLS")
            cursor = result.get("nextCursor")
            if cursor is None:
                return tools
            if type(cursor) is not str or not cursor or len(cursor) > 1024:
                self.kill()
                raise UpstreamError("UPSTREAM_PROTOCOL_ERROR")
        self.kill()
        raise UpstreamError("UPSTREAM_TOO_MANY_TOOLS")

    def call_tool(self, name: str, arguments: dict) -> dict:
        """Forward one tools/call. ``maybe_executed`` on errors after sending."""
        try:
            self.ensure_started()
        except UpstreamError as exc:
            raise UpstreamError(exc.code, maybe_executed=False) from None
        return self.request("tools/call", {"name": name, "arguments": arguments},
                            self.config.timeout_seconds)
