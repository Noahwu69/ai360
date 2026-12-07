"""Core 0.2: local-simulation event routing with fail-closed execution.

Only a caller-controlled ProcessingContext may bind a claimed source/actor to
an already authenticated caller. This module is NOT an authentication system.
Validated events are stored in the mandatory SQLite authority before routing.
"""
from __future__ import annotations

from dataclasses import dataclass

from behavior_event import EventValidationError, validate_event
from controlled_executor import execute_request
from event_adapter import EventAdapterError, to_controlled_request
from event_registry import EventRegistry, create_default_registry


@dataclass(frozen=True)
class ProcessingContext:
    """Set by trusted in-process code, never populated from the event JSON."""
    source_kind: str
    source_id: str
    actor_kind: str | None = None
    actor_id: str | None = None
    mode: str = "local_simulation"
    operation_context: object = None


def _result(status: str, *, event_id=None, decision=None, executed=None,
            audit_saved=None, event_saved=None, request_id=None, correlation_id=None,
            execution_outcome="not_executed", result_receipt=None, reason_code: str) -> dict:
    return {
        "event_id": event_id,
        "processing_status": status,
        "decision": decision,
        "executed": executed,
        "request_id": request_id,
        "correlation_id": correlation_id,
        "audit_saved": audit_saved,
        "event_saved": event_saved,
        "reason_code": reason_code,
        "execution_outcome": execution_outcome,
        "result_receipt": result_receipt,
    }


def process_event(raw_event: dict, context: ProcessingContext,
                  registry: EventRegistry | None = None, *, store=None) -> dict:
    """Process one local event; only tool.call.requested may reach executor.

    A valid event is NOT proof of authorization. The Core 0.1 executor still
    controls the actual simulation. Unrecognized kinds fail closed.
    """
    if not isinstance(context, ProcessingContext) or context.mode != "local_simulation":
        return _result("rejected", reason_code="INVALID_PROCESSING_CONTEXT")
    # For this local simulator, prevent accidental unauthenticated contexts.
    if not isinstance(context.source_kind, str) or not context.source_kind or \
       not isinstance(context.source_id, str) or not context.source_id:
        return _result("rejected", reason_code="INVALID_PROCESSING_CONTEXT")
    if (context.actor_kind is None) != (context.actor_id is None):
        return _result("rejected", reason_code="INVALID_PROCESSING_CONTEXT")
    if context.actor_id is not None and (
        not isinstance(context.actor_kind, str) or not isinstance(context.actor_id, str)
        or not context.actor_kind or not context.actor_id
    ):
        return _result("rejected", reason_code="INVALID_PROCESSING_CONTEXT")

    try:
        trusted_registry = registry if registry is not None else create_default_registry()
        if not isinstance(trusted_registry, EventRegistry):
            return _result("rejected", reason_code="INVALID_REGISTRY")
        event = validate_event(raw_event, trusted_registry)
        data = event.to_dict()
    except (EventValidationError, ValueError, TypeError, AttributeError):
        return _result("invalid_event", reason_code="EVENT_VALIDATION_FAILED")
    except Exception:
        return _result("processing_error", reason_code="EVENT_VALIDATION_ERROR")

    event_id = data["event_id"]
    # Identity strings in the JSON are *claims*; in this simulation the caller
    # supplies matching context. Real deployment needs verified credentials.
    if data["source"] != {"kind": context.source_kind, "id": context.source_id}:
        return _result("rejected", event_id=event_id, reason_code="SOURCE_MISMATCH")
    if data["actor"] is not None and data["actor"] != {
        "kind": context.actor_kind, "id": context.actor_id
    }:
        return _result("rejected", event_id=event_id, reason_code="ACTOR_MISMATCH")

    # Every event must reach the same SQLite authority. Never fall back to JSONL.
    try:
        from execution_runtime import require_runtime_store
        from sqlite_store import SQLiteSecurityStore, DuplicateRecordError
        repository = store if store is not None else require_runtime_store()
        if not isinstance(repository, SQLiteSecurityStore) or not repository.path.is_file():
            raise TypeError("SQLite authority is missing or invalid")
        repository.insert_event(event, registry=trusted_registry)
    except DuplicateRecordError:
        return _result("rejected", event_id=event_id,
                       correlation_id=data["correlation_id"], event_saved=False,
                       reason_code="DUPLICATE_EVENT_ID")
    except Exception:
        return _result("persistence_failed", event_id=event_id,
                       correlation_id=data["correlation_id"], event_saved=False,
                       reason_code="EVENT_PERSISTENCE_FAILED")

    try:
        definition = trusted_registry.get_event_definition(data["event_type"])
        if definition is None:
            return _result("invalid_event", event_id=event_id, event_saved=True, reason_code="UNKNOWN_EVENT_TYPE")
        if definition.processing_kind != "controlled_action":
            # No audit persistence or side effect is implied by this result.
            if definition.processing_kind in {"observation", "security_signal", "system_event"}:
                return _result("validated_only", event_id=event_id, correlation_id=data["correlation_id"], event_saved=True, reason_code="NON_EXECUTABLE_EVENT")
            return _result("rejected", event_id=event_id, event_saved=True, reason_code="UNSUPPORTED_PROCESSING_KIND")
        # Core 0.2 does not authenticate remote sources; never execute them.
        if context.source_kind != "local_simulator":
            return _result("rejected", event_id=event_id, event_saved=True, reason_code="UNSUPPORTED_EXECUTION_SOURCE")
        if context.actor_kind != "agent" or context.actor_id is None:
            return _result("rejected", event_id=event_id, event_saved=True, reason_code="UNVERIFIED_AGENT_CONTEXT")
        request = to_controlled_request(event)
        # The executor also independently enforces SQLite; the event's ID
        # deterministically binds its execution identity on every retry.
        execution = execute_request(
            request.agent_id, request.tool_name, request.resource,
            event_id=request.event_id, correlation_id=request.correlation_id,
            store=repository, operation_context=context.operation_context
        )
        if not isinstance(execution, dict):
            raise ValueError("executor returned non-dict")
        decision, executed = execution.get("decision"), execution.get("executed")
        audit_saved = execution.get("audit_saved")
        request_id = execution.get("request_id")
        if (decision not in ("allow", "deny", "review", "restrict")
            or type(executed) is not bool or type(audit_saved) is not bool
            or not isinstance(request_id, str) or not request_id
            or (decision != "allow" and executed)):
            raise ValueError("executor returned invalid result")
        outcome = execution.get("execution_outcome")
        if outcome not in {"not_executed", "succeeded", "unknown"}:
            # Legacy mocked executors may omit a field. Never infer "not
            # executed" merely from executed=False after an ambiguous result.
            outcome = "unknown"
        if outcome == "succeeded" and (not executed or decision != "allow"):
            raise ValueError("contradictory execution outcome")
        if execution.get("status") == "execution_state_unknown" and outcome != "unknown":
            raise ValueError("unknown execution mislabeled as confirmed")
        if execution.get("status") in {
            "execution_state_unknown", "persistence_failed", "duplicate_request",
            "decision_error", "invalid_event_link", "duplicate_operation",
            "operation_conflict", "missing_trusted_operation", "operation_binding_invalid",
            "executor_refused"
        }:
            status = execution["status"]
        elif decision == "allow":
            status = "executed" if executed else "execution_failed"
        else:
            status = "denied"
        receipt = execution.get('result_receipt')
        if receipt is not None:
            from result_receipt import canonical_receipt
            if outcome != 'succeeded':
                raise ValueError('receipt without confirmed execution')
            canonical_receipt(receipt, request_id=request_id)
        reason = {
            'duplicate_operation': 'OPERATION_ALREADY_RECORDED',
            'operation_conflict': 'OPERATION_KEY_CONFLICT',
        }.get(execution.get('status'), 'SQLITE_EXECUTOR_RESULT')
        from tool_executor import MAX_TOOL_OUTPUT_CHARS, valid_refusal_code
        if execution.get('status') == 'executor_refused':
            # A deliberate, side-effect free refusal by an opt-in executor.
            refusal = execution.get('refusal')
            if decision != 'allow' or executed or outcome != 'not_executed' or receipt is not None:
                raise ValueError('contradictory executor refusal')
            reason = refusal if valid_refusal_code(refusal) else 'FS_IO_ERROR'
        tool_output = execution.get('tool_output')
        if tool_output is not None and (
                type(tool_output) is not str or len(tool_output) > MAX_TOOL_OUTPUT_CHARS
                or outcome != 'succeeded' or receipt is None):
            raise ValueError('unexpected tool output')
        processed = _result(status, event_id=event_id, decision=decision,
                            executed=executed, audit_saved=audit_saved, result_receipt=receipt,
                            request_id=request_id, correlation_id=request.correlation_id, event_saved=True,
                            reason_code=reason, execution_outcome=outcome)
        if tool_output is not None:
            # Only present for an opt-in real executor; never stored here.
            processed['tool_output'] = tool_output
        return processed
    except EventAdapterError:
        return _result("rejected", event_id=event_id, event_saved=True, reason_code="UNSUPPORTED_CONTROLLED_ACTION")
    except Exception:
        # No second attempt or fallback execution. The caller must not treat
        # processing_error as proof that nothing ran if executor itself failed.
        return _result("processing_error", event_id=event_id, event_saved=True,
                       execution_outcome="unknown", reason_code="EXECUTION_PROCESSING_ERROR")
