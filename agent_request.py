"""Core 0.4-B: untrusted local Agent intent and bounded gateway response."""
from __future__ import annotations

import re
from dataclasses import dataclass

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_APPROVAL_ID = re.compile(r"^apr-[0-9a-f]{64}$")


def valid_id(value: object) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


@dataclass(frozen=True)
class AgentIntent:
    client_request_id: str
    tool_name: str
    resource: str
    correlation_id: str | None = None
    # 凭审批重新发起时带上审批编号（见 approval_workflow.approval_id_for_request）。
    # 它不是授权凭证：网关只在库内绑定、状态、有效期和当前策略都匹配时才执行。
    approval_id: str | None = None

    def validate(self) -> None:
        if not valid_id(self.client_request_id):
            raise ValueError("invalid client request ID")
        if not valid_id(self.tool_name):
            raise ValueError("invalid tool name")
        if type(self.resource) is not str or not self.resource.strip() or len(self.resource) > 512:
            raise ValueError("invalid resource")
        if self.correlation_id is not None and not valid_id(self.correlation_id):
            raise ValueError("invalid correlation ID")
        if self.approval_id is not None and (
                type(self.approval_id) is not str
                or _APPROVAL_ID.fullmatch(self.approval_id) is None):
            raise ValueError("invalid approval ID")


@dataclass(frozen=True)
class GatewayResult:
    request_id: str | None
    event_id: str | None
    decision: str
    status: str
    executed: bool
    audit_saved: bool
    reason_code: str
    # Stronger evidence than the historical `executed` bool.
    # `unknown` means the side effect cannot safely be ruled out.
    execution_outcome: str = "unknown"
    result_receipt: dict | None = None
    receipt_status: str = "unavailable"
