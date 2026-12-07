"""`review` 真审批流程测试（TC260-PG-20266A 8 g 二次确认）。

覆盖路线图第一阶段"真审批"的验收项：批准后换参数被拒、重复使用被拒、
过期被拒、策略收紧后已批准项被拒、发起方自批被拒、并发（线程与多进程）
下只执行一次；以及附加表与既有 V3 校验的兼容性、审计与命令行工具。
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

import agent_policies
import approval_cli
import approval_workflow as aw
from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore, SecurityStoreError, _validate_existing_v3
from tool_gateway import ToolGateway

ROOT = Path(__file__).resolve().parents[1]
AGENT = "Assistant-001"
TOOL = "execute_action"
RESOURCE = "ops/restart-service"
OTHER_RESOURCE = "ops/stop-service"
APPROVER = "admin-zhang"


@pytest.fixture
def review_policy(monkeypatch):
    """让 execute_action 走 review；只在本测试内修改，结束后自动还原。"""
    policy = agent_policies.AGENT_POLICIES[AGENT]
    monkeypatch.setitem(policy, "allowed_resources",
                        list(policy["allowed_resources"]) + [RESOURCE, OTHER_RESOURCE])
    monkeypatch.setitem(policy, "tools", {**policy["tools"],
                                          TOOL: {"risk_level": "high", "action": "review"}})
    return policy


@pytest.fixture
def store(tmp_path):
    db = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    db.initialize()
    return db


class Host:
    """一个可信宿主：一个网关、一个已登记的 Agent 适配器。"""

    def __init__(self, store, *, adapter_id="adp-1", principal_id=AGENT, source_id="src-1"):
        self.gateway = ToolGateway(store=store)
        self.adapter = self.gateway.enroll_local_agent(
            adapter_id=adapter_id, principal_id=principal_id, source_id=source_id)
        self._n = 0

    def call(self, resource=RESOURCE, *, approval_id=None, tool=TOOL, client_id=None,
             operation_id=None):
        self._n += 1
        client_id = client_id or f"c-{self._n}"
        operation = self.gateway.register_local_operation(
            self.adapter, operation_id=operation_id or f"op-{self._n}",
            tool_name=tool, resource=resource)
        return self.adapter.submit(AgentIntent(client_id, tool, resource, approval_id=approval_id),
                                   operation=operation)


def pending(host):
    result = host.call()
    assert (result.decision, result.status, result.reason_code) == (
        "review", "pending_approval", "APPROVAL_PENDING")
    assert result.executed is False and result.execution_outcome == "not_executed"
    return result, aw.approval_id_for_request(result.request_id)


def approved(host, store, **kwargs):
    result, approval_id = pending(host)
    outcome = aw.approve(store, approval_id, APPROVER, **kwargs)
    assert outcome.code == aw.APPROVED, outcome
    return result, approval_id


def succeeded_count(store) -> int:
    with sqlite3.connect(store.path) as con:
        return con.execute("SELECT count(*) FROM security_requests WHERE state='SUCCEEDED'").fetchone()[0]


def actions(store, approval_id):
    return [(e["action"], e["reason_code"]) for e in aw.approval_events(store, approval_id)]


def assert_not_executed(result, reason_code):
    assert result.reason_code == reason_code
    assert result.decision != "allow" and result.executed is False
    assert result.execution_outcome == "not_executed" and result.result_receipt is None


# --- 基本流程 -----------------------------------------------------------------

def test_review_creates_persistent_pending_record_bound_to_call(review_policy, store):
    host = Host(store)
    result, approval_id = pending(host)
    assert store.get_request(result.request_id)["state"] == "BLOCKED"
    assert [a["action"] for a in store.audit_for_request(result.request_id)] == ["DECIDED"]
    row = aw.get_approval(store, approval_id)
    assert row["state"] == "PENDING" and row["review_request_id"] == result.request_id
    assert (row["principal_id"], row["adapter_id"], row["source_id"]) == (AGENT, "adp-1", "src-1")
    assert (row["tool_name"], row["resource"], row["risk_level"]) == (TOOL, RESOURCE, "high")
    assert len(row["parameter_sha256"]) == 64 and len(row["policy_fingerprint"]) == 64
    assert row["expires_at"] > row["created_at"]
    assert actions(store, approval_id) == [("PENDING", "APPROVAL_PENDING")]
    assert succeeded_count(store) == 0


def test_approved_call_executes_once_and_is_fully_audited(review_policy, store):
    host = Host(store)
    _, approval_id = approved(host, store, note="已电话确认")
    result = host.call(approval_id=approval_id)
    assert (result.decision, result.executed, result.execution_outcome) == ("allow", True, "succeeded")
    assert result.result_receipt is not None
    row = aw.get_approval(store, approval_id)
    assert row["state"] == "CONSUMED" and row["consumed_request_id"] == result.request_id
    assert row["decided_by"] == APPROVER and row["decision_note"] == "已电话确认"
    audit = store.audit_for_request(result.request_id)
    assert [a["action"] for a in audit] == ["DECIDED", "EXECUTION_CLAIMED", "SUCCEEDED"]
    decided = audit[0]["details"]
    assert decided["decision"] == "allow" and decided["policy_decision"] == "review"
    assert decided["approval"] == {"version": 1, "approval_id": approval_id}
    assert actions(store, approval_id) == [
        ("PENDING", "APPROVAL_PENDING"), ("APPROVED", "APPROVED"),
        ("CONSUMED", "APPROVAL_CONSUMED")]
    assert succeeded_count(store) == 1


# --- 验收：换参数、重复、过期、策略收紧、自批 -------------------------------------

def test_changed_parameters_are_rejected_and_approval_survives(review_policy, store):
    host = Host(store)
    _, approval_id = approved(host, store)
    changed = host.call(OTHER_RESOURCE, approval_id=approval_id)
    assert_not_executed(changed, "APPROVAL_BINDING_MISMATCH")
    assert store.get_request(changed.request_id)["state"] == "BLOCKED"
    decided = store.audit_for_request(changed.request_id)[0]["details"]
    assert decided["approval_check"] == {"approval_id": approval_id,
                                         "reason_code": "APPROVAL_BINDING_MISMATCH"}
    # 换参数的尝试不会消耗别人批准的那一次。
    assert aw.get_approval(store, approval_id)["state"] == "APPROVED"
    assert host.call(approval_id=approval_id).execution_outcome == "succeeded"
    assert succeeded_count(store) == 1


def test_other_agent_scope_cannot_use_or_spoil_approval(review_policy, store):
    host = Host(store)
    _, approval_id = approved(host, store)
    intruder = Host(store, adapter_id="adp-2", source_id="src-2")
    result = intruder.call(approval_id=approval_id)
    assert_not_executed(result, "APPROVAL_BINDING_MISMATCH")
    assert aw.get_approval(store, approval_id)["state"] == "APPROVED"
    assert host.call(approval_id=approval_id).execution_outcome == "succeeded"


def test_reuse_is_rejected(review_policy, store):
    host = Host(store)
    _, approval_id = approved(host, store)
    assert host.call(approval_id=approval_id).execution_outcome == "succeeded"
    again = host.call(approval_id=approval_id)
    assert_not_executed(again, "APPROVAL_ALREADY_CONSUMED")
    assert succeeded_count(store) == 1
    assert actions(store, approval_id)[-1] == ("CONSUME_REJECTED", "APPROVAL_ALREADY_CONSUMED")


def test_replay_of_same_client_request_does_not_consume(review_policy, store):
    host = Host(store)
    first, approval_id = approved(host, store)
    # 与被拦截的原请求同一个 client_request_id：按重放处理，不消费审批。
    replay = host.call(approval_id=approval_id, client_id="c-1")
    assert replay.status == "duplicate_request" and replay.executed is False
    assert aw.get_approval(store, approval_id)["state"] == "APPROVED"


def test_duplicate_business_operation_does_not_burn_approval(review_policy, store):
    host = Host(store)
    _, first = approved(host, store)
    assert host.call(approval_id=first, operation_id="op-shared").execution_outcome == "succeeded"
    _, second = approved(host, store)
    # 同一业务操作已执行过：按至多一次拒绝，第二条审批不被消耗。
    duplicate = host.call(approval_id=second, operation_id="op-shared")
    assert duplicate.status == "duplicate_request" and duplicate.executed is False
    assert aw.get_approval(store, second)["state"] == "APPROVED"
    assert host.call(approval_id=second).execution_outcome == "succeeded"
    assert succeeded_count(store) == 2


def test_expired_approval_is_rejected(review_policy, store, monkeypatch):
    host = Host(store)
    _, approval_id = approved(host, store, ttl_seconds=60)
    real = time.time
    monkeypatch.setattr(aw, "_clock", lambda: real() + 61)
    result = host.call(approval_id=approval_id)
    assert_not_executed(result, "APPROVAL_EXPIRED")
    assert aw.get_approval(store, approval_id)["state"] == "EXPIRED"
    assert ("EXPIRED", "APPROVAL_EXPIRED") in actions(store, approval_id)
    assert succeeded_count(store) == 0


def test_pending_record_expires_before_approval(review_policy, store, monkeypatch):
    host = Host(store)
    _, approval_id = pending(host)
    real = time.time
    monkeypatch.setattr(aw, "_clock", lambda: real() + aw.DEFAULT_PENDING_TTL_SECONDS + 1)
    assert aw.approve(store, approval_id, APPROVER).code == aw.APPROVAL_EXPIRED
    assert aw.get_approval(store, approval_id)["state"] == "EXPIRED"


def test_expire_stale_sweeps_only_overdue_records(review_policy, store, monkeypatch):
    host = Host(store)
    _, short = approved(host, store, ttl_seconds=10)
    _, long = approved(host, store, ttl_seconds=600)
    real = time.time
    monkeypatch.setattr(aw, "_clock", lambda: real() + 11)
    assert aw.expire_stale(store) == 1
    assert aw.get_approval(store, short)["state"] == "EXPIRED"
    assert aw.get_approval(store, long)["state"] == "APPROVED"


def test_policy_tightened_to_deny_rejects_approved_call(review_policy, store, monkeypatch):
    host = Host(store)
    _, approval_id = approved(host, store)
    monkeypatch.setitem(review_policy, "tools", {**review_policy["tools"],
                                                 TOOL: {"risk_level": "high", "action": "deny"}})
    result = host.call(approval_id=approval_id)
    assert result.decision == "deny"
    assert_not_executed(result, "APPROVAL_POLICY_CHANGED")
    assert aw.get_approval(store, approval_id)["state"] == "INVALIDATED"
    assert ("INVALIDATED", "APPROVAL_POLICY_CHANGED") in actions(store, approval_id)
    # 策略放回 review 也不能复活已作废的审批。
    monkeypatch.setitem(review_policy, "tools", {**review_policy["tools"],
                                                 TOOL: {"risk_level": "high", "action": "review"}})
    assert_not_executed(host.call(approval_id=approval_id), "APPROVAL_INVALIDATED")
    assert succeeded_count(store) == 0


def test_policy_changed_while_still_review_rejects_approved_call(review_policy, store, monkeypatch):
    host = Host(store)
    _, approval_id = approved(host, store)
    # 仍是 review，但风险等级被调高：策略指纹变化，按当前策略的审批必须重新发起。
    monkeypatch.setitem(review_policy, "tools", {**review_policy["tools"],
                                                 TOOL: {"risk_level": "critical", "action": "review"}})
    result = host.call(approval_id=approval_id)
    assert result.decision == "review"
    assert_not_executed(result, "APPROVAL_POLICY_CHANGED")
    assert aw.get_approval(store, approval_id)["state"] == "INVALIDATED"


def test_resource_removed_from_allow_list_rejects_approved_call(review_policy, store, monkeypatch):
    host = Host(store)
    _, approval_id = approved(host, store)
    monkeypatch.setitem(review_policy, "allowed_resources",
                        [r for r in review_policy["allowed_resources"] if r != RESOURCE])
    result = host.call(approval_id=approval_id)
    assert result.decision == "deny"
    assert_not_executed(result, "APPROVAL_POLICY_CHANGED")


def test_approve_refuses_when_policy_changed_since_request(review_policy, store):
    host = Host(store)
    _, approval_id = pending(host)
    outcome = aw.approve(store, approval_id, APPROVER, current_policy_fingerprint="0" * 64)
    assert outcome.code == aw.APPROVAL_POLICY_CHANGED
    assert aw.get_approval(store, approval_id)["state"] == "INVALIDATED"


def test_self_approval_is_rejected(review_policy, store):
    host = Host(store)
    _, approval_id = pending(host)
    for who in (AGENT, "adp-1"):
        outcome = aw.approve(store, approval_id, who)
        assert outcome.code == aw.APPROVAL_SELF_APPROVAL_FORBIDDEN and not outcome.ok
        assert aw.reject(store, approval_id, who).code == aw.APPROVAL_SELF_APPROVAL_FORBIDDEN
    assert aw.get_approval(store, approval_id)["state"] == "PENDING"
    refused = [e for e in aw.approval_events(store, approval_id) if e["action"] == "DECISION_REFUSED"]
    assert len(refused) == 4 and {e["actor_id"] for e in refused} == {AGENT, "adp-1"}
    assert_not_executed(host.call(approval_id=approval_id), "APPROVAL_NOT_APPROVED")


def test_schema_enforces_separation_of_duties_even_for_buggy_callers(review_policy, store):
    host = Host(store)
    _, approval_id = pending(host)
    with sqlite3.connect(store.path) as con, pytest.raises(sqlite3.IntegrityError):
        con.execute("UPDATE approval_requests SET state='APPROVED',decided_by=?,decided_at=1 "
                    "WHERE approval_id=?", (AGENT, approval_id))


# --- 其他状态 -----------------------------------------------------------------

def test_pending_rejected_and_revoked_approvals_cannot_execute(review_policy, store):
    host = Host(store)
    _, waiting = pending(host)
    assert_not_executed(host.call(approval_id=waiting), "APPROVAL_NOT_APPROVED")
    assert aw.reject(store, waiting, APPROVER, note="非业务需要").code == aw.REJECTED
    assert_not_executed(host.call(approval_id=waiting), "APPROVAL_DENIED")
    assert aw.approve(store, waiting, APPROVER).code == aw.APPROVAL_NOT_PENDING

    _, revoked = approved(host, store)
    assert aw.reject(store, revoked, "admin-li").code == aw.REJECTED
    row = aw.get_approval(store, revoked)
    assert row["state"] == "REJECTED" and row["decided_by"] == APPROVER
    assert "admin-li" in row["decision_note"]
    assert ("REJECTED", "APPROVAL_REVOKED") in actions(store, revoked)
    assert_not_executed(host.call(approval_id=revoked), "APPROVAL_DENIED")
    assert succeeded_count(store) == 0


def test_unknown_and_malformed_approval_references(review_policy, store):
    host = Host(store)
    unknown = host.call(approval_id="apr-" + "0" * 64)
    assert_not_executed(unknown, "APPROVAL_NOT_FOUND")
    malformed = host.call(approval_id="apr-xyz")
    assert malformed.status == "rejected" and malformed.reason_code == "INVALID_AGENT_INTENT"


def test_allow_policy_ignores_approval_and_leaves_it_untouched(review_policy, store, monkeypatch):
    host = Host(store)
    _, approval_id = approved(host, store)
    monkeypatch.setitem(review_policy, "tools", {**review_policy["tools"],
                                                 TOOL: {"risk_level": "high", "action": "allow"}})
    assert host.call(approval_id=approval_id).execution_outcome == "succeeded"
    assert aw.get_approval(store, approval_id)["state"] == "APPROVED"


def test_approver_input_validation(review_policy, store):
    host = Host(store)
    _, approval_id = pending(host)
    assert aw.approve(store, approval_id, "bad approver").code == aw.APPROVAL_INVALID_APPROVER
    assert aw.approve(store, approval_id, APPROVER, note="x" * 201).code == aw.APPROVAL_INVALID_ARGUMENT
    assert aw.approve(store, approval_id, APPROVER, ttl_seconds=0).code == aw.APPROVAL_INVALID_ARGUMENT
    assert aw.approve(store, approval_id, APPROVER,
                      ttl_seconds=aw.MAX_TTL_SECONDS + 1).code == aw.APPROVAL_INVALID_ARGUMENT
    assert aw.approve(store, "apr-" + "1" * 64, APPROVER).code == aw.APPROVAL_NOT_FOUND
    assert aw.get_approval(store, approval_id)["state"] == "PENDING"


def test_untrusted_clock_fails_closed(review_policy, store, monkeypatch):
    host = Host(store)
    _, approval_id = approved(host, store)
    monkeypatch.setattr(aw, "_clock", lambda: float("nan"))
    assert_not_executed(host.call(approval_id=approval_id), "APPROVAL_STORE_UNAVAILABLE")
    monkeypatch.setattr(aw, "_clock", time.time)
    assert aw.get_approval(store, approval_id)["state"] == "APPROVED"


# --- 并发：至多执行一次 ---------------------------------------------------------

def test_concurrent_threads_consume_once(review_policy, store):
    host = Host(store)
    _, approval_id = approved(host, store)
    workers = 8
    handles = [host.gateway.register_local_operation(
        host.adapter, operation_id=f"race-{i}", tool_name=TOOL, resource=RESOURCE)
        for i in range(workers)]
    barrier = threading.Barrier(workers)
    results = [None] * workers

    def run(i):
        barrier.wait()
        results[i] = host.adapter.submit(
            AgentIntent(f"race-{i}", TOOL, RESOURCE, approval_id=approval_id), operation=handles[i])

    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert [r.execution_outcome for r in results].count("succeeded") == 1
    assert sorted(r.reason_code for r in results if r.execution_outcome != "succeeded") == \
        ["APPROVAL_ALREADY_CONSUMED"] * (workers - 1)
    assert succeeded_count(store) == 1
    assert [a for a, _ in actions(store, approval_id)].count("CONSUMED") == 1


_CHILD = textwrap.dedent("""
    import json, sys, time
    from pathlib import Path
    sys.path.insert(0, sys.argv[1])
    import agent_policies
    # 与父进程完全相同的策略：策略指纹跨进程一致，审批才可能被使用。
    agent_policies.AGENT_POLICIES["Assistant-001"] = json.loads(sys.argv[6])
    from agent_request import AgentIntent
    from sqlite_store import SQLiteSecurityStore
    from tool_gateway import ToolGateway
    db, approval_id, index, go = sys.argv[2], sys.argv[3], sys.argv[4], Path(sys.argv[5])
    gateway = ToolGateway(store=SQLiteSecurityStore(db))
    adapter = gateway.enroll_local_agent(adapter_id="adp-1", principal_id="Assistant-001",
                                         source_id="src-1")
    handle = gateway.register_local_operation(adapter, operation_id="proc-" + index,
                                              tool_name="execute_action",
                                              resource="ops/restart-service")
    deadline = time.time() + 30
    while not go.exists() and time.time() < deadline:
        time.sleep(0.005)
    result = adapter.submit(AgentIntent("proc-" + index, "execute_action", "ops/restart-service",
                                        approval_id=approval_id), operation=handle)
    print(json.dumps({"outcome": result.execution_outcome, "reason": result.reason_code}))
""")


def test_multiple_processes_consume_once(review_policy, store, tmp_path):
    host = Host(store)
    _, approval_id = approved(host, store)
    go = tmp_path / "go"
    procs = [subprocess.Popen([sys.executable, "-c", _CHILD, str(ROOT), str(store.path),
                               approval_id, str(i), str(go), json.dumps(review_policy)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for i in range(6)]
    time.sleep(1.0)
    go.write_text("go")
    outputs = []
    for proc in procs:
        out, err = proc.communicate(timeout=90)
        assert proc.returncode == 0, err
        outputs.append(json.loads(out.strip().splitlines()[-1]))
    assert [o["outcome"] for o in outputs].count("succeeded") == 1, outputs
    assert sorted(o["reason"] for o in outputs if o["outcome"] != "succeeded") == \
        ["APPROVAL_ALREADY_CONSUMED"] * 5
    assert succeeded_count(store) == 1
    row = aw.get_approval(store, approval_id)
    assert row["state"] == "CONSUMED"
    assert store.get_request(row["consumed_request_id"])["state"] == "SUCCEEDED"


# --- 存储：附加表与既有 V3 校验 ---------------------------------------------------

def _drop_approval_schema(path):
    with sqlite3.connect(path) as con:
        for name, kind in con.execute("SELECT name,type FROM sqlite_master WHERE tbl_name IN "
                                      "('approval_requests','approval_events') AND type='trigger'").fetchall():
            con.execute(f'DROP TRIGGER "{name}"')
        con.execute("DROP TABLE approval_events")
        con.execute("DROP TABLE approval_requests")


def test_v3_validation_unchanged_with_and_without_approval_tables(store):
    with sqlite3.connect(store.path) as con:
        _validate_existing_v3(con)  # 附加表存在时 V3 校验照常通过
        assert con.execute("SELECT version FROM schema_meta").fetchall() == [(3,)]
    _drop_approval_schema(store.path)
    with sqlite3.connect(store.path) as con:
        _validate_existing_v3(con)
    store.initialize()  # 旧 V3 库：显式 initialize 时追加审批表
    store.initialize()  # 幂等：再次 initialize 逐条比对通过
    with sqlite3.connect(store.path) as con:
        _validate_existing_v3(con)
        assert con.execute("SELECT version FROM schema_meta").fetchall() == [(3,)]


def test_old_v3_database_without_approval_tables_still_blocks_review(review_policy, store):
    _drop_approval_schema(store.path)
    host = Host(store)
    result = host.call()
    assert (result.decision, result.executed, result.execution_outcome) == ("review", False, "not_executed")
    assert result.reason_code == "APPROVAL_STORE_UNAVAILABLE"
    assert store.get_request(result.request_id)["state"] == "BLOCKED"
    with pytest.raises(aw.ApprovalStoreUnavailable):
        aw.list_approvals(store)
    assert_not_executed(host.call(approval_id="apr-" + "0" * 64), "APPROVAL_STORE_UNAVAILABLE")


@pytest.mark.parametrize("tamper", [
    "DROP TRIGGER trg_approval_requests_no_delete",
    "DROP INDEX ix_approval_events_approval",
    "DROP TRIGGER trg_approval_events_no_update",
])
def test_tampered_approval_schema_is_refused_not_repaired(store, tamper):
    with sqlite3.connect(store.path) as con:
        con.execute(tamper)
    with pytest.raises(SecurityStoreError):
        store.initialize()


def test_partial_approval_schema_is_refused(store):
    with sqlite3.connect(store.path) as con:
        con.execute("DROP TRIGGER trg_approval_events_no_update")
        con.execute("DROP TRIGGER trg_approval_events_no_delete")
        con.execute("DROP TABLE approval_events")
    with pytest.raises(SecurityStoreError):
        store.initialize()


def test_triggers_block_illegal_transitions_and_deletion(review_policy, store):
    host = Host(store)
    _, approval_id = approved(host, store)
    assert host.call(approval_id=approval_id).execution_outcome == "succeeded"
    with sqlite3.connect(store.path) as con:
        for statement in (
            "UPDATE approval_requests SET state='APPROVED',consumed_request_id=NULL WHERE approval_id=?",
            "UPDATE approval_requests SET resource='other' WHERE approval_id=?",
            "DELETE FROM approval_requests WHERE approval_id=?",
            "UPDATE approval_events SET reason_code='X' WHERE approval_id=?",
            "DELETE FROM approval_events WHERE approval_id=?",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                con.execute(statement, (approval_id,))


# --- 命令行工具 -----------------------------------------------------------------

def test_cli_list_show_approve_reject(review_policy, store, capsys):
    host = Host(store)
    _, approval_id = pending(host)
    _, other = pending(host)
    db = ["--db", str(store.path)]
    assert approval_cli.main(db + ["list"]) == 0
    out = capsys.readouterr().out
    assert approval_id in out and "待审批" in out and "共 2 条" in out

    assert approval_cli.main(db + ["show", approval_id]) == 0
    out = capsys.readouterr().out
    assert "发起 Agent：Assistant-001" in out and "当前策略：与发起时一致" in out and "生成待审" in out

    assert approval_cli.main(db + ["approve", approval_id, "--approver", AGENT]) == 1
    assert "APPROVAL_SELF_APPROVAL_FORBIDDEN" in capsys.readouterr().err

    assert approval_cli.main(db + ["approve", approval_id, "--approver", APPROVER,
                                   "--note", "已确认", "--ttl", "120"]) == 0
    assert "结果：APPROVED" in capsys.readouterr().out
    assert approval_cli.main(db + ["reject", other, "--approver", APPROVER, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["code"] == "REJECTED"

    assert approval_cli.main(db + ["list", "--state", "ALL", "--json"]) == 0
    states = {r["approval_id"]: r["state"] for r in json.loads(capsys.readouterr().out)}
    assert states == {approval_id: "APPROVED", other: "REJECTED"}
    assert host.call(approval_id=approval_id).execution_outcome == "succeeded"


def test_cli_approve_refuses_when_policy_changed(review_policy, store, capsys, monkeypatch):
    host = Host(store)
    _, approval_id = pending(host)
    monkeypatch.setitem(review_policy, "tools", {**review_policy["tools"],
                                                 TOOL: {"risk_level": "critical", "action": "review"}})
    assert approval_cli.main(["--db", str(store.path), "approve", approval_id,
                              "--approver", APPROVER]) == 1
    assert "APPROVAL_POLICY_CHANGED" in capsys.readouterr().err
    assert aw.get_approval(store, approval_id)["state"] == "INVALIDATED"


def test_cli_exit_codes_for_missing_store_and_bad_arguments(tmp_path, capsys):
    assert approval_cli.main(["--db", str(tmp_path / "missing.sqlite3"), "list"]) == 3
    assert "APPROVAL_STORE_UNAVAILABLE" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        approval_cli.main(["approve", "apr-x"])  # 缺 --approver
    assert exc.value.code == 2
    assert "参数错误" in capsys.readouterr().err


def test_cli_runs_as_separate_process(review_policy, store):
    host = Host(store)
    _, approval_id = pending(host)
    env = {**os.environ, "AI360_SQLITE_DB": str(store.path), "PYTHONIOENCODING": "utf-8"}
    listed = subprocess.run([sys.executable, str(ROOT / "approval_cli.py"), "list"],
                            capture_output=True, text=True, env=env, cwd=ROOT, timeout=60)
    assert listed.returncode == 0 and approval_id in listed.stdout
    rejected = subprocess.run([sys.executable, str(ROOT / "approval_cli.py"), "reject", approval_id,
                               "--approver", APPROVER], capture_output=True, text=True, env=env,
                              cwd=ROOT, timeout=60)
    assert rejected.returncode == 0 and "已驳回" in rejected.stdout
    assert aw.get_approval(store, approval_id)["state"] == "REJECTED"
