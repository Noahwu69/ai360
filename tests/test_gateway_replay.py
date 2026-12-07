"""Replay protection regression tests for ToolGateway (behaviour locked, not changed)."""
import pytest

from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway

RESOURCE = "demo_files/guide.txt"


@pytest.fixture()
def env(tmp_path):
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    gw = ToolGateway(store=store)
    adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id="Assistant-001",
                                    source_id="source-1")
    op = gw.register_local_operation(adapter, operation_id="op-1", tool_name="read_file",
                                     resource=RESOURCE)
    first = adapter.submit(AgentIntent("req-1", "read_file", RESOURCE), operation=op)
    assert first.executed is True
    return gw, adapter, op, store


def _assert_redacted(result):
    assert result.decision == "deny"
    assert result.executed is False
    assert result.status == "duplicate_request"
    assert result.reason_code == "PRIOR_REQUEST_REDACTED"
    assert result.result_receipt is None


def test_same_client_request_id_is_redacted_replay(env):
    _, adapter, op, _ = env
    _assert_redacted(adapter.submit(AgentIntent("req-1", "read_file", RESOURCE), operation=op))


def test_new_client_request_id_cannot_rerun_same_operation(env):
    _, adapter, op, _ = env
    _assert_redacted(adapter.submit(AgentIntent("req-2", "read_file", RESOURCE), operation=op))


def test_case_variant_request_id_cannot_rerun_operation(env):
    _, adapter, op, _ = env
    _assert_redacted(adapter.submit(AgentIntent("REQ-1", "read_file", RESOURCE), operation=op))


def test_alias_resource_cannot_reuse_operation_handle(env):
    _, adapter, op, _ = env
    result = adapter.submit(AgentIntent("req-3", "read_file", "demo_files//guide.txt"), operation=op)
    assert (result.decision, result.executed, result.reason_code) == (
        "deny", False, "OPERATION_INTENT_CONFLICT")


def test_operation_handle_is_bound_to_its_adapter(env):
    gw, _, op, _ = env
    other = gw.enroll_local_agent(adapter_id="adapter-2", principal_id="Assistant-001",
                                  source_id="source-1")
    result = other.submit(AgentIntent("req-x", "read_file", RESOURCE), operation=op)
    assert (result.executed, result.reason_code) == (False, "UNTRUSTED_BUSINESS_OPERATION")


def test_re_registering_same_operation_id_does_not_grant_second_execution(env):
    gw, adapter, _, _ = env
    again = gw.register_local_operation(adapter, operation_id="op-1", tool_name="read_file",
                                        resource=RESOURCE)
    _assert_redacted(adapter.submit(AgentIntent("req-4", "read_file", RESOURCE), operation=again))


def test_re_registering_operation_id_with_other_resource_is_conflict(env):
    gw, adapter, _, _ = env
    other = gw.register_local_operation(adapter, operation_id="op-1", tool_name="search_knowledge",
                                        resource="knowledge/general")
    result = adapter.submit(AgentIntent("req-5", "search_knowledge", "knowledge/general"),
                            operation=other)
    _assert_redacted(result)
