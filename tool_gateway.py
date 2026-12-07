"""Core 0.4-B local gateway backed by Core 0.3's SQLite execution authority.

Trusted host code must enroll adapters during startup. An in-process Python
object handle is NOT remote authentication or a boundary against hostile code
running in the same interpreter. The mock executor never opens real resources.

A tool definition may carry an opt-in real executor (``tool_executor``,
e.g. ``sandboxed_fs``) attached by trusted host code. The gateway binds that
executor into the host-issued operation context; it runs only after the same
allow decision, SQLite claim and audit as the mock, and its DLP-redacted text
is returned in ``GatewayResult.tool_output`` (never persisted).
"""
from __future__ import annotations

import hashlib

from agent_adapter import LocalAgentAdapter
from agent_identity import LocalAgentBinding, LocalBindingProvider
from agent_request import AgentIntent, GatewayResult
from behavior_event import create_event, validate_event
from event_processor import ProcessingContext
from event_registry import create_default_registry
from secure_runtime import process_secure_event
from sqlite_store import SQLiteSecurityStore
from tool_registry import MockToolRegistry, default_mock_tools
from operation_identity import TrustedOperationContext, fingerprint, stable_scope, _register_issued, is_issued
from agent_request import valid_id


def _event_id(version: int, values: tuple[str, ...]) -> str:
    # Versioned, length-framed tuple. Never reuse a V1 digest as a V2 identity.
    framed = f"AI360:core04b:v{version}:".encode("ascii")
    for value in values:
        encoded = value.encode("utf-8")
        framed += len(encoded).to_bytes(4, "big") + encoded
    return "evt-" + hashlib.sha256(framed).hexdigest()


def legacy_event_id_v1(binding: LocalAgentBinding, client_request_id: str) -> str:
    """Historical transport ID; read-only lookup for existing V1 events."""
    return _event_id(1, (binding.adapter_id, binding.principal_id, client_request_id))


def stable_event_id(binding: LocalAgentBinding, client_request_id: str) -> str:
    """V2 source-scoped transport ID for NEW locally simulated requests."""
    return _event_id(2, (binding.adapter_id, binding.principal_id,
                         binding.source_id, client_request_id))


class ToolGateway:
    def __init__(self, *, store: SQLiteSecurityStore, tools: MockToolRegistry | None = None):
        if not isinstance(store, SQLiteSecurityStore):
            raise TypeError("SQLite store required")
        self._store = store
        self._tools = tools if tools is not None else default_mock_tools()
        if not isinstance(self._tools, MockToolRegistry):
            raise TypeError("invalid tool registry")
        self._bindings = LocalBindingProvider()
        self._events = create_default_registry()
        self._operations: dict[object, TrustedOperationContext] = {}
        self._issuer = object()

    def enroll_local_agent(self, *, adapter_id: str, principal_id: str, source_id: str) -> LocalAgentAdapter:
        """Trusted host setup ONLY. Never expose enrollment as an Agent API."""
        handle = self._bindings.enroll(adapter_id=adapter_id, principal_id=principal_id,
                                       source_id=source_id)
        return LocalAgentAdapter(self, handle)

    def register_local_operation(self, adapter: LocalAgentAdapter, *, operation_id: str,
                                 tool_name: str, resource: str) -> object:
        """Trusted HOST setup; never publish as untrusted Agent API."""
        if type(adapter) is not LocalAgentAdapter or adapter._gateway is not self:
            raise ValueError("adapter belongs to another gateway")
        binding = self._bindings.resolve(adapter._handle)
        if binding is None or not valid_id(operation_id):
            raise ValueError("invalid trusted operation registration")
        definition = self._tools.get(tool_name)
        if definition is None or (definition.requires_resource and not resource):
            raise ValueError("unregistered tool or missing resource")
        digest = fingerprint(tool_name, resource)
        context = TrustedOperationContext(
            stable_scope(binding.adapter_id, binding.principal_id, binding.source_id),
            operation_id, tool_name, digest, binding.principal_id,
            binding.adapter_id, binding.source_id, self._issuer, definition.executor)
        handle = object()
        self._operations[handle] = _register_issued(context)
        return handle

    @staticmethod
    def _reject(reason: str, *, event_id=None, request_id=None) -> GatewayResult:
        return GatewayResult(request_id, event_id, "deny", "rejected", False, False, reason, "not_executed")

    @staticmethod
    def _redacted_replay(event_id: str, request_id: str) -> GatewayResult:
        """P2 public contract: deny without revealing a prior request's state.

        Callers pass the CURRENT source-scoped V2 IDs, including when a V1 row
        matched. The historical V1 identifiers and outcomes remain in SQLite,
        not in the untrusted Agent response.
        """
        return GatewayResult(request_id, event_id, "deny", "duplicate_request", False, False,
                             "PRIOR_REQUEST_REDACTED", "unknown", None,
                             "withheld_requires_authorization")

    def _existing_event(self, historical_request_id: str,
                        public_event_id: str, public_request_id: str) -> GatewayResult:
        """Inspect historical integrity, but always return identical public fields.

        A missing/mismatched/invalid historical row is never permission to
        execute. Detailed historical diagnosis belongs only to a separately
        authenticated administrative audit surface, not ToolGateway.
        """
        try:
            request = self._store.get_request(historical_request_id)
            if request is not None:
                self._store.get_request_operation(historical_request_id)
                if request.get("state") == 'SUCCEEDED':
                    # Preserve R2 integrity checking without exposing its outcome.
                    self._store.get_result_receipt(historical_request_id)
        except Exception:
            # A damaged historical receipt must not turn replay into an
            # observable success/failure-state oracle or a retry opportunity.
            pass
        return self._redacted_replay(public_event_id, public_request_id)

    def dispatch(self, intent: AgentIntent, handle: object, *, operation: object = None) -> GatewayResult:
        binding = self._bindings.resolve(handle)
        if binding is None:
            return self._reject("UNTRUSTED_LOCAL_BINDING")
        if type(intent) is not AgentIntent:
            return self._reject("INVALID_AGENT_INTENT")
        try:
            intent.validate()
        except (ValueError, TypeError):
            return self._reject("INVALID_AGENT_INTENT")
        definition = self._tools.get(intent.tool_name)
        if definition is None:
            return self._reject("UNKNOWN_TOOL")
        if definition.requires_resource and not intent.resource:
            return self._reject("MISSING_RESOURCE")
        try:
            op = self._operations.get(operation)
        except TypeError:
            op = None
        if (not is_issued(op) or op.issuer is not self._issuer
            or op.adapter_id != binding.adapter_id or op.principal_id != binding.principal_id
            or op.source_id != binding.source_id):
            return self._reject("UNTRUSTED_BUSINESS_OPERATION")
        if op.operation_kind != intent.tool_name or op.parameter_sha256 != fingerprint(intent.tool_name, intent.resource):
            return self._reject("OPERATION_INTENT_CONFLICT")
        if op.executor is not definition.executor:
            # The operation must run with exactly the executor this gateway's
            # immutable registry binds to the tool (mock = None).
            return self._reject("OPERATION_INTENT_CONFLICT")
        event_id = stable_event_id(binding, intent.client_request_id)
        request_id = "evt:" + hashlib.sha256(event_id.encode("utf-8")).hexdigest()
        legacy_id = legacy_event_id_v1(binding, intent.client_request_id)
        legacy_request_id = "evt:" + hashlib.sha256(legacy_id.encode("utf-8")).hexdigest()
        expected = {"event_type": "tool.call.requested",
                    "source": {"kind": "local_simulator", "id": binding.source_id},
                    "actor": {"kind": "agent", "id": binding.principal_id},
                    "correlation_id": intent.correlation_id,
                    "payload": {"tool_name": intent.tool_name, "resource": intent.resource}}
        try:
            # An execution request must never silently create the authority DB.
            if not self._store.path.is_file():
                return self._reject("SQLITE_AUTHORITY_UNAVAILABLE", event_id=event_id, request_id=request_id)
            self._store.get_request("__schema_healthcheck__")
            # Compatibility read: OLD V1 events must continue to reject replays
            # by the SAME origin after upgrading the transport ID algorithm.
            # A V1 event belonging to ANOTHER source is not this origin's replay;
            # V2 IDs are source-scoped. This assumes an OFFLINE cutover: old V1
            # and new V2 writers MUST NOT be live concurrently.
            old_rows = self._store.query_events(event_id=legacy_id, limit=2)
            if old_rows:
                if len(old_rows) != 1:
                    return self._redacted_replay(event_id, request_id)
                old = old_rows[0]
                # V1 IDs omitted source_id, but they DID bind adapter/principal.
                # Only a valid matching event domain and principal may be
                # interpreted as a benign other-source V1 collision. Anything
                # else is ambiguous history: fail closed instead of minting a
                # new V2 execution slot from a malformed old record.
                if (old.get("event_type") != expected["event_type"]
                    or old.get("actor") != expected["actor"]
                    or not isinstance(old.get("source"), dict)
                    or old["source"].get("kind") != expected["source"]["kind"]):
                    return self._redacted_replay(event_id, request_id)
                if old.get("source") == expected["source"]:
                    if any(old.get(k) != v for k, v in expected.items()):
                        return self._redacted_replay(event_id, request_id)
                    # No replay execution. Validate existing request/operation
                    # and preserve the R3 bounded historical-receipt contract.
                    return self._existing_event(legacy_request_id, event_id, request_id)
            else:
                # An old request row without its event must not silently be
                # treated as a fresh request. The row's historical execution
                # state may be unknown or incomplete; fail closed.
                if self._store.get_request(legacy_request_id) is not None:
                    return self._redacted_replay(event_id, request_id)

            # Check V2 events before processing, including incomplete prior
            # attempts. Never re-enter the executor for an existing event ID.
            previous = self._store.query_events(event_id=event_id, limit=2)
            if previous:
                stored = previous[0]
                if len(previous) != 1 or any(stored.get(k) != v for k, v in expected.items()):
                    return self._redacted_replay(event_id, request_id)
                return self._existing_event(request_id, event_id, request_id)
            # A damaged V2 authority DB can retain a request after losing its
            # event. Never let that row mint a new execution slot.
            if self._store.get_request(request_id) is not None:
                return self._redacted_replay(event_id, request_id)
            new_event = create_event("tool.call.requested", expected["payload"], self._events,
                                     source=expected["source"], actor=expected["actor"],
                                     correlation_id=intent.correlation_id).to_dict()
            new_event["event_id"] = event_id
            validated = validate_event(new_event, self._events)
            context = ProcessingContext("local_simulator", binding.source_id, "agent", binding.principal_id,
                                        operation_context=op)
            outcome = process_secure_event(validated.to_dict(), context, registry=self._events, store=self._store, operation_context=op)
            if not isinstance(outcome, dict):
                raise ValueError("invalid processing result")
            if outcome.get("reason_code") == "DUPLICATE_EVENT_ID":
                # A competing process may have won. Fail closed; no execution.
                return self._redacted_replay(event_id, request_id)
            decision = outcome.get("decision")
            executed = outcome.get("executed")
            audit_saved = outcome.get("audit_saved")
            if decision not in ("allow", "deny", "review", "restrict"):
                return GatewayResult(request_id, event_id, "deny", "processing_error", False, False,
                                     str(outcome.get("reason_code", "EVENT_NOT_EXECUTABLE")), "unknown")
            if type(executed) is not bool or type(audit_saved) is not bool:
                return GatewayResult(request_id, event_id, "deny", "processing_error", False, False,
                                     "INVALID_EXECUTION_RESULT", "unknown")
            execution_outcome = outcome.get("execution_outcome")
            if execution_outcome not in {"not_executed", "succeeded", "unknown"}:
                return GatewayResult(request_id, event_id, "deny", "processing_error", False, False,
                                     "INVALID_EXECUTION_OUTCOME", "unknown")
            if outcome.get("processing_status") == "execution_state_unknown" and execution_outcome != "unknown":
                return GatewayResult(request_id, event_id, "deny", "processing_error", False, False,
                                     "INCONSISTENT_EXECUTION_OUTCOME", "unknown")
            if execution_outcome == "succeeded" and (not executed or decision != "allow"):
                return GatewayResult(request_id, event_id, "deny", "processing_error", False, False,
                                     "INCONSISTENT_EXECUTION_OUTCOME", "unknown")
            receipt = outcome.get('result_receipt')
            if receipt is not None:
                from result_receipt import canonical_receipt
                if execution_outcome != 'succeeded':
                    raise ValueError('receipt without confirmed success')
                canonical_receipt(receipt, request_id=request_id)
            if execution_outcome == 'succeeded' and receipt is None:
                raise ValueError('confirmed success missing receipt')
            tool_output = outcome.get('tool_output')
            if tool_output is not None:
                from tool_executor import MAX_TOOL_OUTPUT_CHARS
                # Only a confirmed success of THIS operation's real executor may
                # carry text, and only within the bounded output contract.
                if (definition.executor is None or execution_outcome != 'succeeded'
                        or receipt is None or receipt.get('result_kind') != definition.executor.receipt_kind
                        or type(tool_output) is not str or len(tool_output) > MAX_TOOL_OUTPUT_CHARS):
                    raise ValueError('unexpected tool output')
            # A different transport ID can still collide with a previously
            # claimed business operation. Hide that historical state as well.
            if outcome.get('processing_status') in {
                'duplicate_operation', 'operation_conflict', 'duplicate_request'
            }:
                if decision != 'deny' or executed or receipt is not None or tool_output is not None:
                    raise ValueError('contradictory duplicate operation result')
                return self._redacted_replay(event_id, request_id)
            return GatewayResult(request_id, event_id, decision,
                                 str(outcome.get("processing_status", "processing_error")),
                                 executed, audit_saved, str(outcome.get("reason_code", "EXECUTION_RESULT")),
                                 execution_outcome, receipt,
                                 'available' if receipt is not None else 'unavailable',
                                 tool_output)
        except Exception:
            # Exception can happen after the worker has been called. Do not
            # claim non-execution without reliable evidence.
            return GatewayResult(request_id, event_id, "deny", "processing_error", False, False,
                                 "GATEWAY_PROCESSING_FAILURE", "unknown")
