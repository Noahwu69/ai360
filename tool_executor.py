"""Trusted-host executor contract for tools that touch real resources.

The gateway's default tools are text-only mocks (``controlled_executor.
simulate_operation``). A *real* executor is opt-in: trusted host code attaches
one to a tool definition in ``tool_registry`` during startup, the gateway binds
it into the host-issued ``TrustedOperationContext`` and ``controlled_executor``
calls it only after the policy decision is ``allow`` and the request has been
durably CLAIMED in SQLite. Allow/deny, audit and replay protection therefore
stay exactly where they were; an executor never decides anything itself.

An executor never receives Agent-controlled objects other than the already
authorised ``resource`` string, and it must treat that string as untrusted
input (it is the *policy* that authorised it, not a parser that checked it).

Contract for ``execute``:

* return an :class:`ExecutorOutput` (bounded text that has already passed DLP);
* raise :class:`ExecutorRefused` when it deliberately refused the request
  **before any content left the executor and without any write side effect**.
  The request is then finalised as ``FAILED`` with ``execution_outcome =
  not_executed`` and the stable refusal code is returned to the Agent;
* any other exception is treated as an unknown execution state (``UNKNOWN``),
  exactly as for the mock.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from agent_request import valid_id

# Same bound as the mock result and as the shared DLP detector's text limit.
MAX_TOOL_OUTPUT_CHARS = 2048

_REFUSAL_CODE = re.compile(r"^(?:FS|DLP)_[A-Z][A-Z0-9_]{0,47}$")
_KIND = re.compile(r"^[a-z][a-z0-9_]{0,47}$")


def valid_refusal_code(value: object) -> bool:
    return type(value) is str and _REFUSAL_CODE.fullmatch(value) is not None


class ExecutorRefused(Exception):
    """A deliberate, side-effect free refusal with a stable public code.

    ``opened`` records (for the audit trail only) whether a resource handle had
    been opened before the refusal. It never changes the Agent-facing result:
    in every case no content was returned.
    """

    def __init__(self, code: str, *, opened: bool = False):
        if not valid_refusal_code(code):
            code = "FS_IO_ERROR"
        super().__init__(code)
        self.code = code
        self.opened = bool(opened)


@dataclass(frozen=True)
class ExecutorOutput:
    """Bounded text an executor hands back; already redacted by DLP."""
    text: str
    redactions: int = 0
    source_bytes: int = 0

    def validate(self) -> None:
        if type(self.text) is not str or len(self.text) > MAX_TOOL_OUTPUT_CHARS:
            raise ValueError("unsupported executor output")
        for value in (self.redactions, self.source_bytes):
            if type(value) is not int or value < 0:
                raise ValueError("invalid executor output metadata")


class ToolExecutor:
    """Base class; subclasses are registered by trusted host code only.

    ``tool_name`` binds the executor to exactly one tool definition.
    ``receipt_kind`` selects one of the fixed, non-sensitive receipt kinds in
    ``result_receipt``. ``executor_kind`` is a short audit label.
    """

    tool_name: str = ""
    receipt_kind: str = ""
    executor_kind: str = ""

    def execute(self, resource: str) -> ExecutorOutput:  # pragma: no cover - interface
        raise NotImplementedError

    def check_binding(self, tool_name: object) -> bool:
        return (valid_id(self.tool_name) and type(tool_name) is str
                and tool_name == self.tool_name
                and type(self.receipt_kind) is str and _KIND.fullmatch(self.receipt_kind) is not None
                and type(self.executor_kind) is str and _KIND.fullmatch(self.executor_kind) is not None)
