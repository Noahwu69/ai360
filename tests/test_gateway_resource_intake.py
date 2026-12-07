"""ToolGateway resource intake: aliases fail closed; hazardous text is never stored."""
import hashlib

import pytest

from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway, stable_event_id

PRINCIPAL = "Assistant-001"


@pytest.fixture()
def gateway(tmp_path):
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    gw = ToolGateway(store=store)
    adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id=PRINCIPAL,
                                    source_id="source-1")
    return gw, adapter, store


def _submit(gw, adapter, request_id, resource, *, operation_id=None, tool="read_file"):
    op = gw.register_local_operation(adapter, operation_id=operation_id or "op-" + request_id,
                                     tool_name=tool, resource=resource)
    return adapter.submit(AgentIntent(request_id, tool, resource), operation=op)


def test_canonical_allowed_resource_still_executes(gateway):
    gw, adapter, _ = gateway
    result = _submit(gw, adapter, "req-ok", "demo_files/guide.txt")
    assert (result.decision, result.executed, result.execution_outcome) == ("allow", True, "succeeded")


@pytest.mark.parametrize("alias", [
    "demo_files/../demo_files/guide.txt",
    "demo_files//guide.txt",
    "./demo_files/guide.txt",
    "demo_files\\guide.txt",
    "demo_files/guide.txt.",
    "demo_files/guide.txt/",
    "demo_files%2Fguide.txt",
    "DEMO_FILES/guide.txt",
    "knowledge/general/../../secret",
])
def test_structural_alias_is_denied_and_not_executed(gateway, alias):
    gw, adapter, _ = gateway
    result = _submit(gw, adapter, "req-alias", alias)
    assert result.decision == "deny"
    assert result.executed is False
    assert result.execution_outcome == "not_executed"


HAZARDOUS = [
    "demo_files/guide\u202etxt.exe",    # RLO: renders as ...exe.txt in audit views
    "demo_files/gu\u200bide.txt",       # zero-width
    "demo_files/guide.txt\x00",          # NUL
    "demo_files/guide.txt\r\nforged",    # line injection
    "\uff44emo_files/guide.txt",         # fullwidth homoglyph
    "demo_files/guide.txt\u00a0",        # non-ASCII whitespace
    "demo_files/guide.txt ",             # trailing whitespace
    "e\u0301.txt",                       # combining sequence (not NFKC-stable)
]


@pytest.mark.parametrize("resource", HAZARDOUS)
def test_hazardous_resource_is_rejected_before_persistence(gateway, resource):
    gw, adapter, store = gateway
    # A trusted host must not be able to issue an operation for such text either.
    with pytest.raises(ValueError):
        gw.register_local_operation(adapter, operation_id="op-hazard",
                                    tool_name="read_file", resource=resource)
    # Even with a (legitimate) operation handle, the untrusted intent is refused
    # before an event/audit row containing the attacker string is written.
    op = gw.register_local_operation(adapter, operation_id="op-legit",
                                     tool_name="read_file", resource="demo_files/guide.txt")
    result = adapter.submit(AgentIntent("req-hazard", "read_file", resource), operation=op)
    assert result.decision == "deny"
    assert result.status == "rejected"
    assert result.reason_code == "NON_CANONICAL_RESOURCE"
    binding = gw._bindings.resolve(adapter._handle)
    event_id = stable_event_id(binding, "req-hazard")
    assert store.query_events(event_id=event_id, limit=2) == []
    request_id = "evt:" + hashlib.sha256(event_id.encode()).hexdigest()
    assert store.get_request(request_id) is None


def test_resource_optional_tool_registration_without_resource_still_works(tmp_path):
    from tool_registry import MockToolDefinition, MockToolRegistry
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    gw = ToolGateway(store=store, tools=MockToolRegistry(
        (MockToolDefinition("execute_action", requires_resource=False),)))
    adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id=PRINCIPAL,
                                    source_id="source-1")
    assert gw.register_local_operation(adapter, operation_id="op-none",
                                       tool_name="execute_action", resource=None) is not None
