"""Gateway-level rejections must leave a bounded audit row and never execute."""
from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway


def make_gateway(tmp_path):
    store = SQLiteSecurityStore(tmp_path / "authority.db")
    store.initialize()
    gateway = ToolGateway(store=store)
    agent = gateway.enroll_local_agent(adapter_id="test-adapter", principal_id="Assistant-001",
                                       source_id="test-source")
    return store, gateway, agent


def test_unknown_tool_is_audited(tmp_path):
    store, _, agent = make_gateway(tmp_path)
    result = agent.submit(AgentIntent("req-1", "delete_everything", "x"))
    assert result.reason_code == "UNKNOWN_TOOL"
    assert result.executed is False and result.audit_saved is True
    assert store.query_rejection_diagnostics() == [{"reason_code": "UNKNOWN_TOOL"}]


def test_untrusted_operation_is_audited_without_input(tmp_path):
    store, _, agent = make_gateway(tmp_path)
    secret_resource = "confidential/salary.xlsx"
    result = agent.submit(AgentIntent("req-2", "read_file", secret_resource))
    assert result.reason_code == "UNTRUSTED_BUSINESS_OPERATION"
    assert result.audit_saved is True
    rows = store.query_rejection_diagnostics()
    assert rows == [{"reason_code": "UNTRUSTED_BUSINESS_OPERATION"}]
    assert secret_resource not in repr(rows)


def test_operation_intent_conflict_is_audited(tmp_path):
    store, gateway, agent = make_gateway(tmp_path)
    op = gateway.register_local_operation(agent, operation_id="op-1", tool_name="read_file",
                                          resource="docs/a.txt")
    result = agent.submit(AgentIntent("req-3", "read_file", "docs/b.txt"), operation=op)
    assert result.reason_code == "OPERATION_INTENT_CONFLICT"
    assert result.audit_saved is True and result.executed is False


def test_missing_store_file_does_not_create_db(tmp_path):
    store, _, agent = make_gateway(tmp_path)
    store.path.unlink()
    result = agent.submit(AgentIntent("req-4", "nope", "x"))
    assert result.reason_code == "UNKNOWN_TOOL"
    assert result.audit_saved is False
    assert not store.path.exists()
