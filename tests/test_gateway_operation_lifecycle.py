"""Bounded lifecycle of trusted-host operation handles held by ToolGateway.

Handles are leases that expire (TTL), are evicted oldest-first once a cap is
reached, can be released explicitly, and can be single-use. Every one of those
ends fails closed, and none of them weakens replay protection, which lives in
SQLite rather than in the in-memory handle table.
"""
import gc
from unittest.mock import patch

import pytest

import controlled_executor
from agent_request import AgentIntent
from operation_identity import is_issued
from sqlite_store import SQLiteSecurityStore
from tool_gateway import (DEFAULT_MAX_LIVE_OPERATIONS, DEFAULT_OPERATION_TTL_SECONDS,
                          ToolGateway)

RESOURCE = "demo_files/guide.txt"


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now


@pytest.fixture()
def store(tmp_path):
    s = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    s.initialize()
    return s


def _gateway(store, **kwargs):
    gw = ToolGateway(store=store, **kwargs)
    adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id="Assistant-001",
                                    source_id="source-1")
    return gw, adapter


def _register(gw, adapter, operation_id="op-1", **kwargs):
    return gw.register_local_operation(adapter, operation_id=operation_id, tool_name="read_file",
                                       resource=RESOURCE, **kwargs)


def _submit(adapter, request_id, op):
    return adapter.submit(AgentIntent(request_id, "read_file", RESOURCE), operation=op)


def _untrusted(result):
    return (result.decision, result.status, result.executed, result.reason_code,
            result.execution_outcome) == (
        "deny", "rejected", False, "UNTRUSTED_BUSINESS_OPERATION", "not_executed")


def _redacted(result):
    return (result.decision, result.status, result.executed, result.reason_code) == (
        "deny", "duplicate_request", False, "PRIOR_REQUEST_REDACTED")


def _successes(store):
    import sqlite3
    with sqlite3.connect(store.path) as con:
        return con.execute("SELECT count(*) FROM security_requests WHERE state='SUCCEEDED'").fetchone()[0]


# ---- defaults and configuration ------------------------------------------------

def test_defaults_are_bounded():
    assert 0 < DEFAULT_OPERATION_TTL_SECONDS < float("inf")
    assert 1 <= DEFAULT_MAX_LIVE_OPERATIONS <= 100_000


@pytest.mark.parametrize("kwargs", [
    {"operation_ttl_seconds": 0}, {"operation_ttl_seconds": -1},
    {"operation_ttl_seconds": float("nan")}, {"operation_ttl_seconds": float("inf")},
    {"operation_ttl_seconds": True}, {"operation_ttl_seconds": "60"},
    {"max_live_operations": 0}, {"max_live_operations": True}, {"max_live_operations": 1.5},
])
def test_invalid_lifecycle_configuration_is_refused(store, kwargs):
    with pytest.raises(ValueError):
        ToolGateway(store=store, **kwargs)


def test_non_callable_clock_is_refused(store):
    with pytest.raises(TypeError):
        ToolGateway(store=store, clock=123)


def test_single_use_flag_must_be_bool(store):
    gw, adapter = _gateway(store)
    with pytest.raises(ValueError):
        _register(gw, adapter, single_use=1)
    assert gw.live_operation_count() == 0


# ---- backward compatibility -------------------------------------------------------

def test_default_handle_stays_reusable_within_ttl(store):
    """Existing hosts reuse a handle; replays still come back redacted from SQLite."""
    gw, adapter = _gateway(store)
    op = _register(gw, adapter)
    assert _submit(adapter, "req-1", op).executed is True
    assert _redacted(_submit(adapter, "req-1", op))
    assert _redacted(_submit(adapter, "req-2", op))
    assert gw.live_operation_count() == 1
    assert _successes(store) == 1


# ---- TTL ---------------------------------------------------------------------------

def test_expired_handle_never_executes(store):
    clock = FakeClock()
    gw, adapter = _gateway(store, operation_ttl_seconds=30, clock=clock)
    op = _register(gw, adapter)
    clock.now += 30  # exactly at expiry counts as expired
    with patch.object(controlled_executor, "simulate_operation") as tool:
        assert _untrusted(_submit(adapter, "req-1", op))
    tool.assert_not_called()
    assert store.query_events(limit=10) == []
    assert gw.live_operation_count() == 0


def test_handle_just_before_expiry_still_works(store):
    clock = FakeClock()
    gw, adapter = _gateway(store, operation_ttl_seconds=30, clock=clock)
    op = _register(gw, adapter)
    clock.now += 29.999
    assert _submit(adapter, "req-1", op).executed is True


def test_expired_entries_are_purged_on_register(store):
    clock = FakeClock()
    gw, adapter = _gateway(store, operation_ttl_seconds=10, clock=clock)
    for i in range(50):
        _register(gw, adapter, operation_id=f"op-{i}")
    assert gw.live_operation_count() == 50
    clock.now += 10
    _register(gw, adapter, operation_id="op-fresh")
    assert gw.live_operation_count() == 1


def test_replay_protection_survives_expiry_and_re_registration(store):
    """Expiry frees memory only: SQLite still refuses a second execution."""
    clock = FakeClock()
    gw, adapter = _gateway(store, operation_ttl_seconds=5, clock=clock)
    op = _register(gw, adapter)
    assert _submit(adapter, "req-1", op).executed is True
    clock.now += 60
    assert gw.live_operation_count() == 0
    again = _register(gw, adapter)
    with patch.object(controlled_executor, "simulate_operation") as tool:
        assert _redacted(_submit(adapter, "req-1", again))
        assert _redacted(_submit(adapter, "req-2", again))
    tool.assert_not_called()
    assert _successes(store) == 1


def test_replay_protection_survives_gateway_restart(store):
    """A new gateway (new process, empty handle table) cannot re-run an operation."""
    gw, adapter = _gateway(store)
    assert _submit(adapter, "req-1", _register(gw, adapter)).executed is True
    gw2, adapter2 = _gateway(store)
    with patch.object(controlled_executor, "simulate_operation") as tool:
        assert _redacted(_submit(adapter2, "req-9", _register(gw2, adapter2)))
    tool.assert_not_called()


# ---- broken clock fails closed -----------------------------------------------------

@pytest.mark.parametrize("bad", [float("nan"), float("inf"), None, "1"])
def test_untrusted_clock_value_fails_closed(store, bad):
    clock = FakeClock()
    gw, adapter = _gateway(store, clock=clock)
    op = _register(gw, adapter)
    clock.now = bad
    with patch.object(controlled_executor, "simulate_operation") as tool:
        assert _untrusted(_submit(adapter, "req-1", op))
    tool.assert_not_called()
    with pytest.raises(ValueError):
        _register(gw, adapter, operation_id="op-2")


def test_raising_clock_fails_closed(store):
    state = {"fail": False}

    def clock():
        if state["fail"]:
            raise OSError("clock gone")
        return 5.0

    gw, adapter = _gateway(store, clock=clock)
    op = _register(gw, adapter)
    state["fail"] = True
    assert _untrusted(_submit(adapter, "req-1", op))


# ---- max-count cap -----------------------------------------------------------------

def test_cap_evicts_oldest_and_evicted_handle_fails_closed(store):
    gw, adapter = _gateway(store, max_live_operations=3)
    handles = [_register(gw, adapter, operation_id=f"op-{i}") for i in range(4)]
    assert gw.live_operation_count() == 3
    with patch.object(controlled_executor, "simulate_operation") as tool:
        assert _untrusted(_submit(adapter, "req-0", handles[0]))
    tool.assert_not_called()
    for i in (1, 2, 3):
        assert _submit(adapter, f"req-{i}", handles[i]).executed is True


def test_long_running_host_memory_stays_bounded(store):
    """The MCP pattern: register one handle per call and never release it."""
    gw, adapter = _gateway(store, max_live_operations=16)
    for i in range(2_000):
        _register(gw, adapter, operation_id=f"op-{i}")
        assert gw.live_operation_count() <= 16
    assert gw.live_operation_count() == 16


def test_dropped_context_is_no_longer_issued(store):
    """Releasing the lease lets the issued-context provenance entry go away too."""
    gw, adapter = _gateway(store)
    op = _register(gw, adapter)
    context = gw._operations[op].context
    assert is_issued(context)
    import operation_identity
    key = id(context)
    del context
    assert gw.release_local_operation(op) is True
    gc.collect()
    assert key not in operation_identity._issued


# ---- explicit release ----------------------------------------------------------------

def test_release_after_terminal_result_fails_closed(store):
    gw, adapter = _gateway(store)
    op = _register(gw, adapter)
    assert _submit(adapter, "req-1", op).executed is True
    assert gw.release_local_operation(op) is True
    assert gw.release_local_operation(op) is False
    assert gw.live_operation_count() == 0
    assert _untrusted(_submit(adapter, "req-2", op))


def test_release_before_use_means_never_executes(store):
    gw, adapter = _gateway(store)
    op = _register(gw, adapter)
    assert gw.release_local_operation(op) is True
    with patch.object(controlled_executor, "simulate_operation") as tool:
        assert _untrusted(_submit(adapter, "req-1", op))
    tool.assert_not_called()
    assert store.query_events(limit=10) == []


@pytest.mark.parametrize("bogus", [None, object(), [], {}, "op-1"])
def test_release_of_unknown_or_unhashable_handle_is_false(store, bogus):
    gw, _ = _gateway(store)
    assert gw.release_local_operation(bogus) is False


def test_release_between_validation_and_claim_never_executes(store):
    """TOCTOU: a release landing after the lease was validated must still win."""
    gw, adapter = _gateway(store)
    op = _register(gw, adapter)
    real_query = store.query_events

    def release_midway(*args, **kwargs):
        gw.release_local_operation(op)
        return real_query(*args, **kwargs)

    with patch.object(store, "query_events", side_effect=release_midway), \
            patch.object(controlled_executor, "simulate_operation") as tool:
        assert _untrusted(_submit(adapter, "req-1", op))
    tool.assert_not_called()
    assert real_query(limit=10) == []


def test_expiry_between_validation_and_claim_never_executes(store):
    clock = FakeClock()
    gw, adapter = _gateway(store, operation_ttl_seconds=10, clock=clock)
    op = _register(gw, adapter)
    real_query = store.query_events

    def expire_midway(*args, **kwargs):
        clock.now += 10
        return real_query(*args, **kwargs)

    with patch.object(store, "query_events", side_effect=expire_midway), \
            patch.object(controlled_executor, "simulate_operation") as tool:
        assert _untrusted(_submit(adapter, "req-1", op))
    tool.assert_not_called()


# ---- single-use ------------------------------------------------------------------------

def test_single_use_handle_is_consumed_by_first_dispatch(store):
    gw, adapter = _gateway(store)
    op = _register(gw, adapter, single_use=True)
    assert _submit(adapter, "req-1", op).executed is True
    assert gw.live_operation_count() == 0
    assert _untrusted(_submit(adapter, "req-1", op))
    assert _untrusted(_submit(adapter, "req-2", op))


def test_single_use_handle_is_consumed_even_when_denied(store):
    gw, adapter = _gateway(store)
    op = gw.register_local_operation(adapter, operation_id="op-deny", tool_name="read_file",
                                     resource="confidential/payroll.xlsx", single_use=True)
    first = adapter.submit(AgentIntent("req-1", "read_file", "confidential/payroll.xlsx"),
                           operation=op)
    assert first.executed is False and first.decision != "allow"
    assert gw.live_operation_count() == 0


def test_single_use_handle_survives_a_mismatched_intent(store):
    """A rejected-before-authority intent does not burn the handle (TTL still applies)."""
    gw, adapter = _gateway(store)
    op = _register(gw, adapter, single_use=True)
    wrong = adapter.submit(AgentIntent("req-1", "read_file", "demo_files/other.txt"), operation=op)
    assert wrong.reason_code == "OPERATION_INTENT_CONFLICT"
    assert gw.live_operation_count() == 1
    assert _submit(adapter, "req-2", op).executed is True
    assert gw.live_operation_count() == 0


def test_single_use_handle_not_consumed_by_other_adapter(store):
    gw, adapter = _gateway(store)
    other = gw.enroll_local_agent(adapter_id="adapter-2", principal_id="Assistant-001",
                                  source_id="source-1")
    op = _register(gw, adapter, single_use=True)
    assert _untrusted(_submit(other, "req-x", op))
    assert gw.live_operation_count() == 1
    assert _submit(adapter, "req-1", op).executed is True


# ---- authority availability -------------------------------------------------------------

def test_schema_missing_is_a_definite_non_execution(tmp_path):
    """An empty/half-initialized DB file must not be reported as 'unknown' outcome."""
    path = tmp_path / "authority.sqlite3"
    path.write_bytes(b"")
    gw, adapter = _gateway(SQLiteSecurityStore(path))
    op = _register(gw, adapter)
    with patch.object(controlled_executor, "simulate_operation") as tool:
        result = _submit(adapter, "req-1", op)
    tool.assert_not_called()
    assert (result.decision, result.executed, result.reason_code, result.execution_outcome) == (
        "deny", False, "SQLITE_AUTHORITY_UNAVAILABLE", "not_executed")
