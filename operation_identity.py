"""Trusted-host local operation bindings (not remote authentication)."""
from __future__ import annotations
import hashlib
import json
import weakref
from dataclasses import dataclass
from agent_request import valid_id


def fingerprint(tool_name: str, resource: str | None) -> str:
    """Versioned, exact mock-tool semantics; never infer identity from content."""
    if not valid_id(tool_name) or (resource is not None and (type(resource) is not str or not resource.strip() or len(resource)>512)):
        raise ValueError("invalid operation parameters")
    canonical = json.dumps({"version": 1, "tool": tool_name, "resource": resource},
                           ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(b"AI360:C3:op:v1:" + canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TrustedOperationContext:
    """Issued by the gateway's trusted host registry, never AgentIntent."""
    scope_id: str
    operation_id: str
    operation_kind: str
    parameter_sha256: str
    principal_id: str
    adapter_id: str
    source_id: str
    issuer: object  # unique per-gateway object, checked before dispatch
    # Opt-in real executor (tool_executor.ToolExecutor) bound by the trusted
    # gateway from its own registry at registration time; None = the mock.
    # Never derived from AgentIntent and never part of the fingerprint.
    executor: object = None


def stable_scope(adapter_id: str, principal_id: str, source_id: str) -> str:
    payload = json.dumps([adapter_id, principal_id, source_id], ensure_ascii=False,
                         separators=(",", ":"))
    return "scope-" + hashlib.sha256(b"AI360:C3:scope:v1:" + payload.encode()).hexdigest()

# In-process provenance guard. This is NOT isolation from malicious Python code.
_issued: weakref.WeakValueDictionary[int, TrustedOperationContext] = weakref.WeakValueDictionary()

def _register_issued(context: TrustedOperationContext) -> TrustedOperationContext:
    _issued[id(context)] = context
    return context

def is_issued(context: object) -> bool:
    return type(context) is TrustedOperationContext and _issued.get(id(context)) is context
