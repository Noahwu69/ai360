#!/usr/bin/env python3
"""Claude Code PreToolUse hook: ask the AI 360 policy before a NATIVE tool runs.

The MCP gateway (``mcp_gateway_server.py``) only governs the tools it serves.
Claude Code also has native tools (Read, Bash, ...) that never pass through
MCP. This hook maps a small, reviewed set of them onto AI 360 tool names and
asks the SAME decision function the controlled executor uses
(``permission_query.check_agent_permission`` -> ``evaluate_security_request``
with ``security_engine.make_decision``). No policy logic is duplicated here.

Contract (https://docs.claude.com/en/docs/claude-code/hooks):
  stdin  : hook JSON (``hook_event_name``, ``tool_name``, ``tool_input``, ``cwd``...)
  stdout : nothing (no opinion), or ``hookSpecificOutput`` with
           ``permissionDecision`` deny / ask and a Chinese reason.
  exit   : always 0; a decision is expressed in JSON, never by crashing.

Mapping of decisions:
  allow            -> no output: Claude Code's normal permission flow continues
                      (the hook only restricts; it never auto-approves)
  review           -> "ask"  (the user must confirm)
  deny / restrict  -> "deny"
  any hook failure -> "deny" (fail closed) for mapped tools

Limits, stated plainly: this is an ADVISORY pre-check. It writes no SQLite
audit record and does not execute anything; the real tool is run by Claude
Code after the hook returns. Agent identity comes from ``--agent-id`` or
``AI360_AGENT_ID`` in the hook command line, never from the hook payload.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

AGENT_ENV = "AI360_AGENT_ID"
MAX_STDIN_BYTES = 1 << 20

# Claude Code tool -> (AI 360 tool, tool_input field that names the resource).
# Unlisted tools (including mcp__* tools, which the MCP gateway already
# enforces) get no opinion from this hook. Extend deliberately and review.
TOOL_MAP = {
    "Read": ("read_file", "file_path"),
    "Bash": ("execute_action", "command"),
}


def _emit(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def _project_root(payload: dict) -> Path:
    base = os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd")
    if type(base) is not str or not base:
        base = os.getcwd()
    return Path(os.path.realpath(base))


def file_resource(file_path: str, root: Path) -> str:
    """Express a file path the way policies name resources.

    Symlinks and ``..`` are resolved first, so a link inside the project that
    points at a secret elsewhere is evaluated as that secret's real path. A
    file outside the project keeps its absolute path, which no relative
    allow-list entry can match.
    """
    raw = Path(file_path)
    if not raw.is_absolute():
        raw = root / raw
    real = Path(os.path.realpath(raw))
    try:
        return real.relative_to(root).as_posix()
    except ValueError:
        return real.as_posix()


def decide(payload: object, *, agent_id: str | None) -> dict | None:
    """Return the hook's JSON answer, or None for "no opinion"."""
    if not isinstance(payload, dict):
        return _emit("deny", "AI360 钩子无法解析 Claude Code 输入，已按失败关闭拒绝")
    if payload.get("hook_event_name") not in (None, "PreToolUse"):
        return None
    tool = payload.get("tool_name")
    if type(tool) is not str or tool not in TOOL_MAP:
        return None
    ai360_tool, field = TOOL_MAP[tool]
    if not agent_id:
        return _emit("deny", f"AI360 钩子未配置 Agent 身份（--agent-id 或 {AGENT_ENV}），已按失败关闭拒绝")
    tool_input = payload.get("tool_input")
    value = tool_input.get(field) if isinstance(tool_input, dict) else None
    if type(value) is not str or not value.strip():
        return _emit("deny", f"AI360 拒绝：{tool} 缺少有效的 {field}")
    resource = file_resource(value, _project_root(payload)) if field == "file_path" else value

    # Late import: a broken checkout or policy must still produce a deny.
    from permission_query import AgentRequest, check_agent_permission
    verdict = check_agent_permission(AgentRequest(agent_id, ai360_tool, resource))
    decision = verdict.get("decision")
    reason = verdict.get("reason") if type(verdict.get("reason")) is str else "未知原因"
    code = verdict.get("reason_code") if type(verdict.get("reason_code")) is str else "UNKNOWN"
    if decision == "allow":
        return None
    if decision == "review":
        return _emit("ask", f"AI360 要求人工确认：{reason}（{code}）")
    return _emit("deny", f"AI360 拒绝：{reason}（{code}）")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI 360 Claude Code PreToolUse 钩子")
    parser.add_argument("--agent-id", default=os.environ.get(AGENT_ENV))
    args = parser.parse_args(argv)
    real_stdout = sys.stdout
    sys.stdout = sys.stderr  # nothing but the decision may reach Claude Code
    try:
        data = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        payload = (json.loads(data.decode("utf-8"))
                   if len(data) <= MAX_STDIN_BYTES else None)
    except (ValueError, UnicodeDecodeError):
        payload = None
    try:
        answer = decide(payload, agent_id=args.agent_id)
    except Exception as exc:  # fail closed, without leaking details
        print(f"[ai360-hook] {type(exc).__name__}", file=sys.stderr)
        answer = _emit("deny", "AI360 钩子内部错误，已按失败关闭拒绝")
    if answer is not None:
        real_stdout.write(json.dumps(answer, ensure_ascii=False) + "\n")
        real_stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
