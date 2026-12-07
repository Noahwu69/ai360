"""Concurrency: request -> decide -> execute -> record must run at most once.

Threads share one ToolGateway; processes (spawn, as on Windows) share only the
SQLite file, like two MCP gateway servers launched against the same --db.
Executions are counted at the mock tool itself, not inferred from results.
"""
import multiprocessing
import os
import sqlite3
import sys
import threading
import time
from collections import Counter

import pytest

import controlled_executor
from agent_identity import LocalBindingProvider
from agent_request import AgentIntent
from sqlite_store import SQLiteSecurityStore
from tool_gateway import ToolGateway

RESOURCE = "demo_files/guide.txt"
THREADS = 12
PROCESSES = 6


@pytest.fixture(autouse=True)
def _fast_switching():
    # Make the interpreter switch threads as often as possible so check-then-act
    # windows are actually exercised instead of running each thread to the end.
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(old)


@pytest.fixture()
def store(tmp_path):
    s = SQLiteSecurityStore(tmp_path / "authority.sqlite3")
    s.initialize()
    return s


class CountingTool:
    def __init__(self):
        self.calls = 0
        self._lock = threading.Lock()
        self._real = controlled_executor.simulate_operation

    def __call__(self, tool_name, resource):
        with self._lock:
            self.calls += 1
        time.sleep(0.005)  # widen the execute window
        return self._real(tool_name, resource)


def _states(path):
    with sqlite3.connect(path) as con:
        states = Counter(dict(con.execute(
            "SELECT state,count(*) FROM security_requests GROUP BY state").fetchall()))
        leaders = con.execute("SELECT count(*) FROM business_operations").fetchone()[0]
    return states, leaders


def _run_threads(target, n=THREADS):
    barrier = threading.Barrier(n)
    results, errors = [None] * n, []

    def run(i):
        try:
            barrier.wait()
            results[i] = target(i)
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors, errors
    return results


def _assert_single_execution(results, tool, store, *, leaders=1):
    executed = [r for r in results if r.executed]
    assert len(executed) == 1 and tool.calls == 1
    assert executed[0].execution_outcome == "succeeded"
    for r in results:
        if not r.executed:
            assert r.decision == "deny" and r.result_receipt is None
            assert r.execution_outcome in ("unknown", "not_executed")
    states, leader_rows = _states(store.path)
    assert states["SUCCEEDED"] == 1
    assert states["EXECUTING"] == 0 and states["READY"] == 0
    assert leader_rows == leaders


# ---- threads, one gateway -------------------------------------------------------------

def _thread_env(store):
    gw = ToolGateway(store=store)
    adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id="Assistant-001",
                                    source_id="source-1")
    return gw, adapter


def test_threads_same_handle_same_request_id_execute_once(store, monkeypatch):
    tool = CountingTool()
    monkeypatch.setattr(controlled_executor, "simulate_operation", tool)
    gw, adapter = _thread_env(store)
    op = gw.register_local_operation(adapter, operation_id="op-1", tool_name="read_file",
                                     resource=RESOURCE)
    results = _run_threads(
        lambda i: adapter.submit(AgentIntent("req-1", "read_file", RESOURCE), operation=op))
    _assert_single_execution(results, tool, store)


def test_threads_same_operation_distinct_requests_execute_once(store, monkeypatch):
    tool = CountingTool()
    monkeypatch.setattr(controlled_executor, "simulate_operation", tool)
    gw, adapter = _thread_env(store)

    def call(i):
        # Each thread registers its own handle for the SAME business operation.
        op = gw.register_local_operation(adapter, operation_id="op-1", tool_name="read_file",
                                         resource=RESOURCE)
        return adapter.submit(AgentIntent(f"req-{i}", "read_file", RESOURCE), operation=op)

    _assert_single_execution(_run_threads(call), tool, store)


def test_threads_racing_on_single_use_handle_exactly_one_claims(store, monkeypatch):
    tool = CountingTool()
    monkeypatch.setattr(controlled_executor, "simulate_operation", tool)
    gw, adapter = _thread_env(store)
    op = gw.register_local_operation(adapter, operation_id="op-1", tool_name="read_file",
                                     resource=RESOURCE, single_use=True)
    results = _run_threads(
        lambda i: adapter.submit(AgentIntent(f"req-{i}", "read_file", RESOURCE), operation=op))
    claimed = [r for r in results if r.reason_code != "UNTRUSTED_BUSINESS_OPERATION"]
    # Only one dispatch may get past the in-memory claim; the rest never touch SQLite.
    assert len(claimed) == 1 and claimed[0].executed is True
    assert tool.calls == 1
    assert gw.live_operation_count() == 0
    states, leaders = _states(store.path)
    assert sum(states.values()) == 1 and leaders == 1


def test_threads_registering_past_the_cap_stay_bounded_and_consistent(store, monkeypatch):
    tool = CountingTool()
    monkeypatch.setattr(controlled_executor, "simulate_operation", tool)
    gw = ToolGateway(store=store, max_live_operations=8)
    adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id="Assistant-001",
                                    source_id="source-1")

    def churn(i):
        outcomes = []
        for k in range(25):
            op = gw.register_local_operation(adapter, operation_id=f"op-{i}-{k}",
                                             tool_name="read_file", resource=RESOURCE)
            r = adapter.submit(AgentIntent(f"req-{i}-{k}", "read_file", RESOURCE), operation=op)
            outcomes.append(r)
            assert gw.live_operation_count() <= 8
        return outcomes

    results = [r for batch in _run_threads(churn, n=6) for r in batch]
    executed = sum(r.executed for r in results)
    evicted = sum(r.reason_code == "UNTRUSTED_BUSINESS_OPERATION" for r in results)
    # Eviction may beat a slow thread to its own handle; that is a clean refusal.
    assert executed + evicted == len(results)
    assert tool.calls == executed
    states, _ = _states(store.path)
    assert states["SUCCEEDED"] == executed and states["EXECUTING"] == 0


def test_concurrent_enrollment_of_same_adapter_yields_one_binding():
    """Reproduces the enroll() check-then-insert race with a widened window."""

    class SlowSet(set):
        def __contains__(self, item):
            hit = super().__contains__(item)
            time.sleep(0.02)  # both threads observe "not enrolled yet"
            return hit

    provider = LocalBindingProvider()
    provider._registered = SlowSet()
    outcomes = []

    def enroll(_):
        try:
            provider.enroll(adapter_id="adapter-1", principal_id="Assistant-001",
                            source_id="source-1")
            outcomes.append("ok")
        except ValueError:
            outcomes.append("refused")
        return None

    _run_threads(enroll, n=4)
    assert sorted(outcomes) == ["ok", "refused", "refused", "refused"]
    assert len(provider._bindings) == 1


# ---- processes sharing one SQLite authority ----------------------------------------

def _process_worker(db, log, barrier, index, same_request, queue):
    """Top-level so spawn (the only start method on Windows) can import it."""
    try:
        real = controlled_executor.simulate_operation

        def counted(tool_name, resource):
            fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
            try:
                os.write(fd, b"x")
            finally:
                os.close(fd)
            time.sleep(0.01)
            return real(tool_name, resource)

        controlled_executor.simulate_operation = counted
        gw = ToolGateway(store=SQLiteSecurityStore(db))
        adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id="Assistant-001",
                                        source_id="source-1")
        op = gw.register_local_operation(adapter, operation_id="op-1", tool_name="read_file",
                                         resource=RESOURCE, single_use=True)
        request_id = "req-1" if same_request else f"req-p{index}"
        barrier.wait(60)
        r = adapter.submit(AgentIntent(request_id, "read_file", RESOURCE), operation=op)
        queue.put((r.executed, r.decision, r.status, r.reason_code, r.execution_outcome))
    except BaseException as exc:  # report instead of hanging the parent
        queue.put(("error", repr(exc)))


def _init_worker(db, barrier, queue):
    try:
        barrier.wait(60)
        SQLiteSecurityStore(db).initialize()
        queue.put("ok")
    except BaseException as exc:
        queue.put(repr(exc))


@pytest.mark.parametrize("same_request", [True, False], ids=["same-request-id", "distinct-request-ids"])
def test_processes_sharing_db_execute_operation_once(tmp_path, same_request):
    db = tmp_path / "authority.sqlite3"
    SQLiteSecurityStore(db).initialize()
    log = tmp_path / "executions.log"
    ctx = multiprocessing.get_context("spawn")
    barrier, queue = ctx.Barrier(PROCESSES), ctx.Queue()
    procs = [ctx.Process(target=_process_worker,
                         args=(str(db), str(log), barrier, i, same_request, queue))
             for i in range(PROCESSES)]
    for p in procs:
        p.start()
    try:
        results = [queue.get(timeout=120) for _ in procs]
    finally:
        for p in procs:
            p.join(30)
            if p.is_alive():  # pragma: no cover
                p.kill()
    assert all(r[0] != "error" for r in results), results
    executions = log.read_bytes().count(b"x") if log.exists() else 0
    assert executions == 1
    assert sum(1 for r in results if r[0] is True) == 1
    for executed, decision, status, reason, outcome in results:
        if not executed:
            # The losers are always told "duplicate, state withheld" - never a
            # persistence error, which would mean the claim path itself broke.
            assert (decision, status, reason) == ("deny", "duplicate_request",
                                                  "PRIOR_REQUEST_REDACTED")
    states, leaders = _states(db)
    assert states["SUCCEEDED"] == 1 and states["EXECUTING"] == 0 and leaders == 1


def test_processes_initializing_same_fresh_db_concurrently(tmp_path):
    """Two MCP servers started with --init-db on a new path at the same time."""
    db = tmp_path / "fresh" / "authority.sqlite3"
    ctx = multiprocessing.get_context("spawn")
    barrier, queue = ctx.Barrier(PROCESSES), ctx.Queue()
    procs = [ctx.Process(target=_init_worker, args=(str(db), barrier, queue))
             for _ in range(PROCESSES)]
    for p in procs:
        p.start()
    try:
        results = [queue.get(timeout=120) for _ in procs]
    finally:
        for p in procs:
            p.join(30)
    assert results == ["ok"] * PROCESSES
    with sqlite3.connect(db) as con:
        assert con.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert con.execute("SELECT version FROM schema_meta").fetchall() == [(3,)]


def test_dispatch_during_another_connections_initialization_is_not_executed(tmp_path):
    """While a second process holds the bootstrap transaction, requests are refused
    with a definite not_executed outcome (previously reported as 'unknown')."""
    db = tmp_path / "authority.sqlite3"
    holder = sqlite3.connect(db, isolation_level=None)
    try:
        holder.execute("PRAGMA journal_mode=WAL")
        holder.execute("BEGIN IMMEDIATE")
        holder.execute("CREATE TABLE schema_meta (version INTEGER NOT NULL)")
        gw = ToolGateway(store=SQLiteSecurityStore(db))
        adapter = gw.enroll_local_agent(adapter_id="adapter-1", principal_id="Assistant-001",
                                        source_id="source-1")
        op = gw.register_local_operation(adapter, operation_id="op-1", tool_name="read_file",
                                         resource=RESOURCE)
        r = adapter.submit(AgentIntent("req-1", "read_file", RESOURCE), operation=op)
        assert (r.executed, r.reason_code, r.execution_outcome) == (
            False, "SQLITE_AUTHORITY_UNAVAILABLE", "not_executed")
    finally:
        holder.execute("ROLLBACK")
        holder.close()
