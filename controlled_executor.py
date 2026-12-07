"""AI 360 controlled simulated executor; SQLite is the only execution authority.

The historical JSONL executor was intentionally retired in Core 0.3 cutover.
JSONL remains available solely for reading/import/export of historical events.
By default every tool runs the text-only mock below. Trusted host code may
bind an opt-in real executor (tool_executor.ToolExecutor, e.g. the read-only
sandboxed_fs executor) into the gateway-issued operation context; it is called
at exactly the point the mock would be, after the allow decision and the
SQLite CLAIM, and never otherwise. Arbitrary real tools remain unprotected.
"""
from __future__ import annotations

import hashlib
import re

from security_engine import make_decision
from security_decision_service import evaluate_security_request
from result_receipt import safe_receipt

_LINK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def simulate_operation(tool_name, resource):
    """Demo-only operation; never touches real file or enterprise systems."""
    return f"模拟执行成功: {tool_name}"


def _fail(status, *, request_id=None, reason=None):
    result = {"request_id": request_id, "decision": "deny", "executed": False,
              "status": status, "audit_saved": False,
              "execution_outcome": "not_executed"}
    if reason:
        result["reason"] = reason
    return result


def execute_request(agent_id, tool_name, resource=None, *, event_id=None,
                    correlation_id=None, store=None, request_id=None, operation_context=None):
    """Enforce SQLite on ALL callers, including legacy function name.

    The trusted caller must provide a stable request_id for a direct request,
    or an event_id for event-driven execution. The latter must already exist
    in the validated event store. No implicit schema creation, JSONL fallback,
    or automatically generated retry identity is allowed.
    """
    from operation_identity import TrustedOperationContext, fingerprint, is_issued
    if not is_issued(operation_context):
        return _fail("missing_trusted_operation", request_id=request_id)
    try:
        if (operation_context.principal_id != agent_id
            or operation_context.operation_kind != tool_name
            or operation_context.parameter_sha256 != fingerprint(tool_name, resource)):
            return _fail("operation_binding_invalid", request_id=request_id)
    except (TypeError, ValueError):
        return _fail("operation_binding_invalid", request_id=request_id)
    executor = getattr(operation_context, "executor", None)
    if executor is not None:
        from tool_executor import ToolExecutor
        # Checked before any persistence: a context can only name an executor
        # bound to exactly this tool. Agent input never reaches this field.
        if not isinstance(executor, ToolExecutor) or not executor.check_binding(tool_name):
            return _fail("operation_binding_invalid", request_id=request_id)
    if event_id is None and request_id is None:
        return _fail("missing_stable_identity")
    if any(value is not None and
           (not isinstance(value, str) or _LINK_ID.fullmatch(value) is None)
           for value in (event_id, correlation_id, request_id)):
        return _fail("invalid_event_link")
    try:
        from execution_runtime import require_runtime_store
        from sqlite_store import SQLiteSecurityStore
        repository = store if store is not None else require_runtime_store()
        if not isinstance(repository, SQLiteSecurityStore):
            return _fail("store_unavailable", request_id=request_id)
        if not repository.path.is_file():
            return _fail("store_unavailable", request_id=request_id)
        # A provided object is not proof it has a valid database or schema.
        repository.get_request("__schema_healthcheck__")
    except Exception:
        return _fail("store_unavailable", request_id=request_id)
    return _execute_sqlite_request(
        agent_id, tool_name, resource, event_id=event_id,
        correlation_id=correlation_id, store=repository, request_id=request_id,
        operation_context=operation_context
    )


def _execute_sqlite_request(agent_id, tool_name, resource, *, event_id,
                            correlation_id, store, request_id, operation_context):
    """Trusted in-process SQLite execution path, without JSONL dual-write."""
    if event_id is not None:
        stable_id = "evt:" + hashlib.sha256(event_id.encode("utf-8")).hexdigest()
        if request_id is not None and request_id != stable_id:
            return _fail("invalid_event_link")
    else:
        stable_id = request_id

    def rejected_before_record(status, *, diagnostic_code):
        # No unvalidated IDs or request payload are copied into this log.
        # Failure to persist cannot make an operation executable.
        try:
            store.record_rejection_diagnostic(diagnostic_code)
        except Exception:
            return answer("deny", status, audit_saved=False)
        return answer("deny", status, audit_saved=True)

    def answer(decision, status, executed=False, audit_saved=True,
               execution_outcome="not_executed", **extra):
        # `executed` is the historical "tool returned successfully" bit.
        # It is NOT proof that no side effect happened when it is False.
        return dict(request_id=stable_id, decision=decision, status=status,
                    executed=executed, audit_saved=audit_saved,
                    execution_outcome=execution_outcome, **extra)

    try:
        from security_decision import SecurityDecision
        evaluated = evaluate_security_request(
            agent_id=agent_id, tool_name=tool_name, resource=resource,
            permission_checker=make_decision
        )
        if not isinstance(evaluated, SecurityDecision):
            raise ValueError("invalid security decision")
        details = evaluated.to_audit_dict()
        if not isinstance(details, dict) or details.get("decision") != evaluated.decision:
            raise ValueError("invalid decision payload")
    except Exception:
        return rejected_before_record("decision_error", diagnostic_code="DECISION_ERROR")

    # A submitted event_id is NOT an authorization token: it must refer to
    # an existing validated controlled event whose identity and payload match
    # the requested operation. An observation event cannot grant execution.
    if event_id is not None:
        try:
            matches = store.query_events(event_id=event_id, limit=2)
            if len(matches) != 1:
                return rejected_before_record("event_binding_invalid", diagnostic_code="EVENT_BINDING_INVALID")
            linked = matches[0]
            if (linked.get("event_type") != "tool.call.requested"
                or linked.get("actor") != {"kind": "agent", "id": agent_id}
                # Bind the stored event to the trusted host-issued origin.
                # Validating only source.kind permits an event from a different
                # source_id to reuse a separately issued business operation.
                or linked.get("source") != {
                    "kind": "local_simulator", "id": operation_context.source_id
                }
                or linked.get("correlation_id") != correlation_id
                or linked.get("payload") != {"tool_name": tool_name, "resource": resource}):
                return rejected_before_record("event_binding_invalid", diagnostic_code="EVENT_BINDING_INVALID")
        except Exception:
            return rejected_before_record("event_binding_invalid", diagnostic_code="EVENT_BINDING_INVALID")

    payload = {"agent_id": agent_id, "tool_name": tool_name,
               "resource": resource, "correlation_id": correlation_id,
               "decision": details}
    try:
        state = store.register_and_claim_operation(
            stable_id, payload, evaluated.decision, operation_context,
            event_id=event_id, decision_details=details)
    except Exception:
        return answer("deny", "persistence_failed", audit_saved=False)

    if state == "OPERATION_DUPLICATE":
        return answer("deny", "duplicate_operation", execution_outcome="unknown")
    if state == "OPERATION_CONFLICT":
        return answer("deny", "operation_conflict")
    if state == "REQUEST_EXISTS":
        return answer("deny", "duplicate_request", execution_outcome="unknown")
    if state not in ("CLAIMED", "BLOCKED"):
        previous = state.removeprefix("EXISTS:")
        historical = ("succeeded" if previous == "SUCCEEDED"
                      else "not_executed" if previous in {"READY", "BLOCKED"}
                      else "unknown")
        return answer("deny", "duplicate_request", stored_state=state,
                      execution_outcome=historical)
    if evaluated.decision != "allow":
        return answer(evaluated.decision, "blocked", reason=evaluated.reason)

    # CLAIMED is already committed by SQLite in the SAME transaction as
    # business operation leader registration, request decision and audit.
    if state != "CLAIMED":
        return answer("deny", "execution_not_claimed")

    executor = getattr(operation_context, "executor", None)
    if executor is not None:
        return _run_bound_executor(executor, resource, store=store, stable_id=stable_id,
                                   answer=answer)

    try:
        operation_result = simulate_operation(tool_name, resource)
        # Only the bounded demo result type is supported; malformed results
        # after invocation remain UNKNOWN rather than asserting no effect.
        if type(operation_result) is not str or not operation_result.strip() or len(operation_result) > 2048:
            raise ValueError('unsupported simulated result')
    except Exception:
        final_state, executed, status = "UNKNOWN", False, "execution_state_unknown"
        operation_result = None
    else:
        final_state, executed, status = "SUCCEEDED", True, "success"
    try:
        receipt = safe_receipt(stable_id) if executed else None
        store.finalize_execution(stable_id, final_state,
                                 {"status": status, "executed": executed}, receipt=receipt)
    except Exception:
        return answer("allow", "execution_state_unknown", executed=executed,
                      execution_outcome="unknown", audit_saved=False,
                      reason="执行结果未可靠持久化")
    result = answer("allow", status, executed=executed,
                    execution_outcome="succeeded" if executed else "unknown")
    if executed:
        # Compatibility: original demo-only output remains an in-memory result;
        # only an explicitly bounded receipt is persisted and propagated.
        result["result"] = operation_result
        result["result_receipt"] = receipt
    return result


def _run_bound_executor(executor, resource, *, store, stable_id, answer):
    """Run an opt-in real executor for an already CLAIMED, allowed request.

    Never persists or logs the returned text. Only bounded metadata (executor
    kind, character/byte counts, redaction count, refusal code) is audited.
    """
    from tool_executor import ExecutorOutput, ExecutorRefused, valid_refusal_code
    refusal = None
    output = None
    try:
        produced = executor.execute(resource)
        if type(produced) is not ExecutorOutput:
            raise ValueError("unsupported executor result")
        produced.validate()
        output = produced
    except ExecutorRefused as refused:
        # Deliberate refusal before any content left the executor and with no
        # write side effect: a definite FAILED, not an unknown state.
        refusal = refused
    except Exception:
        output = None
    if refusal is not None:
        code = refusal.code if valid_refusal_code(refusal.code) else "FS_IO_ERROR"
        try:
            store.finalize_execution(stable_id, "FAILED", {
                "status": "executor_refused", "executed": False,
                "executor": executor.executor_kind, "refusal": code,
                "opened": refusal.opened})
        except Exception:
            return answer("allow", "execution_state_unknown", executed=False,
                          execution_outcome="unknown", audit_saved=False,
                          reason="执行结果未可靠持久化")
        return answer("allow", "executor_refused", executed=False,
                      execution_outcome="not_executed", refusal=code)
    if output is None:
        # Unexpected failure or malformed result: as for the mock, the effect
        # cannot be ruled out, so the state is UNKNOWN and no text is returned.
        try:
            store.finalize_execution(stable_id, "UNKNOWN", {
                "status": "execution_state_unknown", "executed": False,
                "executor": executor.executor_kind})
        except Exception:
            return answer("allow", "execution_state_unknown", executed=False,
                          execution_outcome="unknown", audit_saved=False,
                          reason="执行结果未可靠持久化")
        return answer("allow", "execution_state_unknown", executed=False,
                      execution_outcome="unknown")
    try:
        receipt = safe_receipt(stable_id, executor.receipt_kind)
        store.finalize_execution(stable_id, "SUCCEEDED", {
            "status": "success", "executed": True, "executor": executor.executor_kind,
            "output_chars": len(output.text), "source_bytes": output.source_bytes,
            "redactions": output.redactions}, receipt=receipt)
    except Exception:
        # Content is withheld when its execution cannot be durably recorded.
        return answer("allow", "execution_state_unknown", executed=False,
                      execution_outcome="unknown", audit_saved=False,
                      reason="执行结果未可靠持久化")
    result = answer("allow", "success", executed=True, execution_outcome="succeeded")
    result["result_receipt"] = receipt
    result["tool_output"] = output.text
    return result
