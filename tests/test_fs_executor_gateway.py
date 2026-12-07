"""End-to-end: the sandboxed fs executor behind the unchanged ToolGateway.

Uses the real shared DLP detectors (spawned TextClassifier/BoundedRedactor).
"""
import os

import pytest

import controlled_executor
import policy_loader
import sandboxed_fs
from agent_request import AgentIntent
from m1_text_classification import ClassificationOutcome
from operation_identity import TrustedOperationContext, _register_issued, fingerprint, stable_scope
from sandboxed_fs import DlpGuard, FsSandboxConfig, ListDirExecutor, SandboxedFs, sandboxed_fs_tools
from sqlite_store import SQLiteSecurityStore
from tool_executor import ExecutorOutput
from tool_gateway import ToolGateway

pytestmark = pytest.mark.skipif(not sandboxed_fs.secure_walk_supported(),
                                reason="POSIX dir_fd walking required")

AGENT = "Assistant-001"
GUIDE = "demo_files/guide.txt"
PHONE = "13800138000"
TOKEN = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"
SECRET = "OUTSIDE-SECRET-VALUE"


@pytest.fixture(scope="module")
def dlp():
    guard = DlpGuard()
    yield guard
    guard.close()


@pytest.fixture()
def env(tmp_path, dlp):
    root = tmp_path / "workspace"
    (root / "demo_files").mkdir(parents=True)
    (root / "demo_files" / "guide.txt").write_text("员工指南：请勿外传。\n", encoding="utf-8")
    (root / "demo_files" / "secret.txt").write_text(SECRET, encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text(SECRET, encoding="utf-8")
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    config = FsSandboxConfig(root=str(root), enable_list_dir=True)
    sandbox = SandboxedFs(config, dlp=dlp)
    gateway = ToolGateway(store=store, tools=sandboxed_fs_tools(config, sandbox=sandbox))
    adapter = gateway.enroll_local_agent(adapter_id="adapter-1", principal_id=AGENT, source_id="source-1")
    return {"root": root, "outside": outside, "store": store, "gateway": gateway,
            "adapter": adapter, "tmp": tmp_path, "sandbox": sandbox}


def submit(env, tool, resource, request="req-1", operation_id=None):
    op = env["gateway"].register_local_operation(
        env["adapter"], operation_id=operation_id or ("op-" + request), tool_name=tool, resource=resource)
    return env["adapter"].submit(AgentIntent(request, tool, resource), operation=op), op


def stored_bytes(env):
    blob = b""
    for name in os.listdir(env["tmp"]):
        if name.startswith("authority.sqlite3"):
            with open(env["tmp"] / name, "rb") as handle:
                blob += handle.read()
    return blob


def final_audit(env, result):
    return env["store"].audit_for_request(result.request_id)[-1]


@pytest.fixture()
def open_spy(monkeypatch):
    calls = []
    real = os.open

    def spy(path, flags, *args, **kwargs):
        calls.append(path)
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(sandboxed_fs.os, "open", spy)
    return calls


def allow_policy(monkeypatch, resources, tools=("read_file", "list_dir")):
    policies = {AGENT: {
        "enabled": True, "allowed_resources": list(resources), "default_action": "deny",
        "tools": {name: {"risk_level": "low", "action": "allow"} for name in tools},
    }}
    monkeypatch.setattr(policy_loader, "AGENT_POLICIES", policies)


# --- the default stays the mock -----------------------------------------------------

def test_default_gateway_is_unchanged_mock(tmp_path, open_spy):
    store = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    store.initialize()
    gateway = ToolGateway(store=store)
    adapter = gateway.enroll_local_agent(adapter_id="a", principal_id=AGENT, source_id="s")
    op = gateway.register_local_operation(adapter, operation_id="op", tool_name="read_file", resource=GUIDE)
    result = adapter.submit(AgentIntent("r", "read_file", GUIDE), operation=op)
    assert (result.decision, result.executed, result.execution_outcome) == ("allow", True, "succeeded")
    assert result.tool_output is None
    assert result.result_receipt["result_kind"] == "mock_operation"
    assert open_spy == []


# --- allow: content returned only after DLP ---------------------------------------

def test_allowed_read_returns_clear_text(env):
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.decision, result.status, result.executed, result.execution_outcome) == (
        "allow", "executed", True, "succeeded")
    assert result.tool_output == "员工指南：请勿外传。\n"
    assert result.result_receipt["result_kind"] == "sandboxed_fs_readonly"
    assert result.receipt_status == "available"
    audit = final_audit(env, result)
    assert audit["action"] == "SUCCEEDED"
    assert audit["details"] == {"status": "success", "executed": True, "executor": "sandboxed_fs_read",
                                "output_chars": 11, "source_bytes": len("员工指南：请勿外传。\n".encode()),
                                "redactions": 0}
    # Content is never persisted anywhere in the authority database.
    assert "员工指南".encode() not in stored_bytes(env)


def test_sensitive_values_are_redacted_before_reaching_the_agent(env):
    (env["root"] / "demo_files" / "guide.txt").write_text(
        f"联系人\nphone: {PHONE}\n部署令牌 {TOKEN}\n", encoding="utf-8")
    result, _ = submit(env, "read_file", GUIDE)
    assert result.execution_outcome == "succeeded"
    assert PHONE not in result.tool_output and TOKEN not in result.tool_output
    assert "[PHONE REDACTED]" in result.tool_output
    assert "[GITHUB TOKEN REDACTED]" in result.tool_output
    assert final_audit(env, result)["details"]["redactions"] == 2
    blob = stored_bytes(env)
    assert PHONE.encode() not in blob and TOKEN.encode() not in blob


@pytest.mark.parametrize("content", [
    "内部资料 ai360-synthetic-restricted 不得外发\n",
    "def leak(value):\n    return value * 2\n",
])
def test_restricted_or_source_content_is_withheld(env, content):
    (env["root"] / "demo_files" / "guide.txt").write_text(content, encoding="utf-8")
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.decision, result.status, result.executed, result.execution_outcome) == (
        "allow", "executor_refused", False, "not_executed")
    assert result.reason_code == "DLP_BLOCKED"
    assert result.tool_output is None and result.result_receipt is None
    audit = final_audit(env, result)
    assert audit["action"] == "FAILED"
    assert audit["details"]["refusal"] == "DLP_BLOCKED" and audit["details"]["opened"] is True


def test_dlp_unavailable_fails_closed(env, monkeypatch):
    monkeypatch.setattr(env["sandbox"]._dlp._classifier, "classify",
                        lambda text: ClassificationOutcome.TIMEOUT)
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.reason_code, result.tool_output, result.execution_outcome) == (
        "DLP_UNAVAILABLE", None, "not_executed")


def test_residual_after_redaction_is_withheld(env, monkeypatch):
    (env["root"] / "demo_files" / "guide.txt").write_text(f"phone: {PHONE}\n", encoding="utf-8")
    # A redactor that "succeeds" but leaves the value in place must not leak it.
    monkeypatch.setattr(env["sandbox"]._dlp._redactor, "classify", lambda text: (text, 1))
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.reason_code, result.tool_output) == ("DLP_REDACTION_FAILED", None)


def test_sensitive_category_the_redactor_cannot_handle_is_withheld(env, monkeypatch):
    # Classifier flags content the redactor finds nothing to replace in (e.g. a
    # category added to the detector without redaction support): withheld.
    real = env["sandbox"]._dlp._classifier.classify
    monkeypatch.setattr(env["sandbox"]._dlp._classifier, "classify",
                        lambda text: ClassificationOutcome.GITHUB_PAT if "指南" in text else real(text))
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.reason_code, result.tool_output, result.execution_outcome) == (
        "DLP_REDACTION_FAILED", None, "not_executed")


# --- deny: never opened ------------------------------------------------------------

def test_policy_denied_resource_is_never_opened(env, open_spy):
    result, _ = submit(env, "read_file", "demo_files/secret.txt")
    assert (result.decision, result.executed, result.tool_output) == ("deny", False, None)
    assert open_spy == []
    assert SECRET.encode() not in stored_bytes(env)


def test_policy_denied_tool_is_never_run(env, open_spy):
    result, _ = submit(env, "list_dir", "demo_files")  # list_dir not in the default policy
    assert (result.decision, result.executed, result.tool_output) == ("deny", False, None)
    assert open_spy == []


def test_policy_allowed_escape_is_still_refused_before_open(env, monkeypatch, open_spy):
    """Defence in depth: even a policy that lists '../' never reaches open()."""
    escape = "demo_files/../../outside/secret.txt"
    allow_policy(monkeypatch, [escape])
    result, _ = submit(env, "read_file", escape)
    assert result.executed is False and result.tool_output is None
    if result.decision == "allow":
        assert (result.status, result.reason_code) == ("executor_refused", "FS_PATH_INVALID")
    assert open_spy == []


def test_symlink_escape_is_refused_and_audited(env):
    guide = env["root"] / "demo_files" / "guide.txt"
    guide.unlink()
    guide.symlink_to(env["outside"] / "secret.txt")
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.decision, result.status, result.reason_code, result.execution_outcome) == (
        "allow", "executor_refused", "FS_SYMLINK_REJECTED", "not_executed")
    assert result.tool_output is None
    details = final_audit(env, result)["details"]
    assert details == {"status": "executor_refused", "executed": False, "executor": "sandboxed_fs_read",
                       "refusal": "FS_SYMLINK_REJECTED", "opened": False}
    assert SECRET.encode() not in stored_bytes(env)


# --- replay ------------------------------------------------------------------------------

def test_replay_never_reads_again(env, open_spy):
    first, op = submit(env, "read_file", GUIDE)
    assert first.tool_output is not None
    opens = len(open_spy)
    again = env["adapter"].submit(AgentIntent("req-1", "read_file", GUIDE), operation=op)
    other = env["adapter"].submit(AgentIntent("req-2", "read_file", GUIDE), operation=op)
    for replay in (again, other):
        assert (replay.decision, replay.status, replay.reason_code) == (
            "deny", "duplicate_request", "PRIOR_REQUEST_REDACTED")
        assert replay.tool_output is None and replay.result_receipt is None
    assert len(open_spy) == opens


def test_refused_request_is_not_retried_by_replay(env, open_spy):
    (env["root"] / "demo_files" / "guide.txt").write_bytes(b"\x00binary")
    first, op = submit(env, "read_file", GUIDE)
    assert first.reason_code == "FS_BINARY_REJECTED"
    opens = len(open_spy)
    replay = env["adapter"].submit(AgentIntent("req-1", "read_file", GUIDE), operation=op)
    assert replay.status == "duplicate_request" and len(open_spy) == opens


# --- executor faults -------------------------------------------------------------------

def test_unexpected_executor_failure_is_unknown(env, monkeypatch):
    def boom(self, resource):
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(SandboxedFs, "read_text", boom)
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.decision, result.status, result.execution_outcome, result.tool_output) == (
        "allow", "execution_state_unknown", "unknown", None)
    assert final_audit(env, result)["action"] == "UNKNOWN"


def test_oversized_executor_output_is_never_returned(env, monkeypatch):
    monkeypatch.setattr(SandboxedFs, "read_text", lambda self, resource: ExecutorOutput("x" * 4096))
    result, _ = submit(env, "read_file", GUIDE)
    assert (result.execution_outcome, result.tool_output) == ("unknown", None)


def test_context_bound_to_wrong_executor_is_rejected_before_claim(env, open_spy):
    lister = ListDirExecutor(env["sandbox"])
    context = _register_issued(TrustedOperationContext(
        stable_scope("adapter-1", AGENT, "source-1"), "op-forged", "read_file",
        fingerprint("read_file", GUIDE), AGENT, "adapter-1", "source-1", object(), lister))
    result = controlled_executor.execute_request(
        AGENT, "read_file", GUIDE, request_id="req-forged", store=env["store"],
        operation_context=context)
    assert result["status"] == "operation_binding_invalid" and result["executed"] is False
    assert env["store"].get_request("req-forged") is None
    assert open_spy == []


# --- list_dir --------------------------------------------------------------------------

def test_list_dir_through_gateway(env, monkeypatch):
    allow_policy(monkeypatch, ["demo_files"])
    (env["root"] / "demo_files" / "sub").mkdir()
    (env["root"] / "demo_files" / "escape").symlink_to(env["outside"])
    result, _ = submit(env, "list_dir", "demo_files")
    assert result.execution_outcome == "succeeded"
    assert result.tool_output == "escape@\nguide.txt\nsecret.txt\nsub/"
    assert final_audit(env, result)["details"]["executor"] == "sandboxed_fs_list"


# --- receipts ----------------------------------------------------------------------------

def test_fs_receipt_kind_is_fixed_and_round_trips(env):
    from result_receipt import FS_READONLY_SUMMARY, canonical_receipt, safe_receipt
    result, _ = submit(env, "read_file", GUIDE)
    assert env["store"].get_result_receipt(result.request_id) == result.result_receipt
    receipt = safe_receipt("req-x", "sandboxed_fs_readonly")
    assert receipt["safe_summary"] == FS_READONLY_SUMMARY
    for bad in ({**receipt, "safe_summary": "Authorized simulated tool completed"},
                {**receipt, "result_kind": "sandboxed_fs_write"},
                {**receipt, "safe_summary": "read demo_files/guide.txt"}):
        with pytest.raises(ValueError):
            canonical_receipt(bad)
    with pytest.raises(ValueError):
        safe_receipt("req-x", "anything_else")
