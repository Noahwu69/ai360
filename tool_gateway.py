"""Core 0.4-B local gateway backed by Core 0.3's SQLite execution authority.

Trusted host code must enroll adapters during startup. An in-process Python
object handle is NOT remote authentication or a boundary against hostile code
running in the same interpreter. The mock executor never opens real resources.
"""
from __future__ import annotations

import hashlib
import math
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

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


# In-memory operation handle lifecycle. These bounds only limit how long and
# how many trusted-host handles this process keeps; they are NOT the replay
# authority. At-most-once execution of a business operation is enforced by the
# SQLite business_operations/security_events uniqueness constraints, so an
# expired, evicted or released handle can be re-registered without ever
# granting a second execution.
DEFAULT_OPERATION_TTL_SECONDS = 600.0
DEFAULT_MAX_LIVE_OPERATIONS = 4096


@dataclass(frozen=True)
class _OperationLease:
    context: TrustedOperationContext
    expires_at: float
    single_use: bool


class ToolGateway:
    def __init__(self, *, store: SQLiteSecurityStore, tools: MockToolRegistry | None = None,
                 operation_ttl_seconds: float = DEFAULT_OPERATION_TTL_SECONDS,
                 max_live_operations: int = DEFAULT_MAX_LIVE_OPERATIONS,
                 clock=time.monotonic):
        if (type(operation_ttl_seconds) not in (int, float)
                or not math.isfinite(operation_ttl_seconds) or operation_ttl_seconds <= 0):
            raise ValueError("operation_ttl_seconds must be a finite positive number")
        if type(max_live_operations) is not int or max_live_operations < 1:
            raise ValueError("max_live_operations must be a positive int")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if not isinstance(store, SQLiteSecurityStore):
            raise TypeError("SQLite store required")
        self._store = store
        self._tools = tools if tools is not None else default_mock_tools()
        if not isinstance(self._tools, MockToolRegistry):
            raise TypeError("invalid tool registry")
        self._bindings = LocalBindingProvider()
        self._events = create_default_registry()
        # Insertion order == issue order, so the oldest lease is always first.
        # Every access goes through _operations_lock: hosts may register and
        # dispatch from several threads (e.g. a threaded MCP/HTTP front end).
        self._operations: OrderedDict[object, _OperationLease] = OrderedDict()
        self._operations_lock = threading.Lock()
        self._operation_ttl = float(operation_ttl_seconds)
        self._max_operations = max_live_operations
        self._clock = clock
        self._issuer = object()

    def _now(self) -> float | None:
        """Monotonic time, or None when the clock cannot be trusted (fail closed)."""
        try:
            now = self._clock()
        except Exception:
            return None
        if type(now) not in (int, float) or not math.isfinite(now):
            return None
        return float(now)

    def _purge_expired_locked(self, now: float | None) -> None:
        if now is None:
            # Untrusted clock: no lease can be proven live, drop all of them.
            self._operations.clear()
            return
        while self._operations:
            handle, lease = next(iter(self._operations.items()))
            if now < lease.expires_at:
                break
            del self._operations[handle]

    def release_local_operation(self, operation: object) -> bool:
        """Trusted HOST API: forget an operation handle once its call is terminal.

        Returns True when a live handle was removed. Afterwards the handle is
        rejected as UNTRUSTED_BUSINESS_OPERATION and can never execute. This
        only frees process memory; the SQLite record of the operation (and
        therefore replay protection for its operation_id) is unaffected.
        """
        with self._operations_lock:
            try:
                return self._operations.pop(operation, None) is not None
            except TypeError:
                return False

    def live_operation_count(self) -> int:
        """Number of operation handles currently held (after purging expired ones)."""
        with self._operations_lock:
            self._purge_expired_locked(self._now())
            return len(self._operations)

    def _lookup_lease(self, operation: object) -> _OperationLease | None:
        """Return the live lease for a handle without consuming it."""
        with self._operations_lock:
            try:
                lease = self._operations.get(operation)
            except TypeError:
                return None
            if lease is None:
                return None
            now = self._now()
            if now is None or not now < lease.expires_at:
                # Expired leases are dropped eagerly and never honoured.
                self._purge_expired_locked(now)
                self._operations.pop(operation, None)
                return None
            return lease

    def _claim_lease(self, operation: object, lease: _OperationLease) -> bool:
        """Atomically re-check a validated lease right before the SQLite path.

        Closes the window between validation and execution: a handle that was
        released, evicted or expired meanwhile is refused, and a single-use
        handle can be claimed by exactly one concurrent dispatch.
        """
        with self._operations_lock:
            try:
                current = self._operations.get(operation)
            except TypeError:
                return False
            if current is not lease:
                return False
            now = self._now()
            if now is None or not now < lease.expires_at:
                self._operations.pop(operation, None)
                return False
            if lease.single_use:
                del self._operations[operation]
            return True

    def enroll_local_agent(self, *, adapter_id: str, principal_id: str, source_id: str) -> LocalAgentAdapter:
        """Trusted host setup ONLY. Never expose enrollment as an Agent API."""
        handle = self._bindings.enroll(adapter_id=adapter_id, principal_id=principal_id,
                                       source_id=source_id)
        return LocalAgentAdapter(self, handle)

    def register_local_operation(self, adapter: LocalAgentAdapter, *, operation_id: str,
                                 tool_name: str, resource: str,
                                 single_use: bool = False) -> object:
        """Trusted HOST setup; never publish as untrusted Agent API.

        The returned handle is a bounded lease: it expires after the gateway's
        operation TTL, the oldest lease is evicted once max_live_operations is
        reached, and release_local_operation() drops it explicitly. With
        ``single_use=True`` the handle is consumed by the first dispatch that
        passes validation and replay pre-checks and is handed to event
        processing (the only path that can execute), whatever its outcome.
        Expired, evicted, released or consumed handles fail closed with
        UNTRUSTED_BUSINESS_OPERATION; re-registering the same operation_id
        yields a new handle but never a second execution (SQLite enforces it).
        """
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
            binding.adapter_id, binding.source_id, self._issuer)
        handle = object()
        if type(single_use) is not bool:
            raise ValueError("single_use must be a bool")
        with self._operations_lock:
            now = self._now()
            if now is None:
                raise ValueError("gateway clock unavailable")
            self._purge_expired_locked(now)
            while len(self._operations) >= self._max_operations:
                # Bounded memory: evict the oldest lease. It then fails closed.
                self._operations.popitem(last=False)
            self._operations[handle] = _OperationLease(
                _register_issued(context), now + self._operation_ttl, single_use)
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
        lease = self._lookup_lease(operation)
        op = lease.context if lease is not None else None
        if (not is_issued(op) or op.issuer is not self._issuer
            or op.adapter_id != binding.adapter_id or op.principal_id != binding.principal_id
            or op.source_id != binding.source_id):
            return self._reject("UNTRUSTED_BUSINESS_OPERATION")
        if op.operation_kind != intent.tool_name or op.parameter_sha256 != fingerprint(intent.tool_name, intent.resource):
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
            try:
                self._store.get_request("__schema_healthcheck__")
            except Exception:
                # Nothing has been written or executed yet (e.g. another process
                # is still initializing the schema): a definite non-execution,
                # not the "unknown" outcome reserved for post-claim failures.
                return self._reject("SQLITE_AUTHORITY_UNAVAILABLE", event_id=event_id, request_id=request_id)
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
            if not self._claim_lease(operation, lease):
                # Released, evicted, expired or (single-use) claimed by a
                # concurrent dispatch since validation. Nothing persisted yet.
                return self._reject("UNTRUSTED_BUSINESS_OPERATION")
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
            # A different transport ID can still collide with a previously
            # claimed business operation. Hide that historical state as well.
            if outcome.get('processing_status') in {
                'duplicate_operation', 'operation_conflict', 'duplicate_request'
            }:
                if decision != 'deny' or executed or receipt is not None:
                    raise ValueError('contradictory duplicate operation result')
                return self._redacted_replay(event_id, request_id)
            return GatewayResult(request_id, event_id, decision,
                                 str(outcome.get("processing_status", "processing_error")),
                                 executed, audit_saved, str(outcome.get("reason_code", "EXECUTION_RESULT")),
                                 execution_outcome, receipt,
                                 'available' if receipt is not None else 'unavailable')
        except Exception:
            # Exception can happen after the worker has been called. Do not
            # claim non-execution without reliable evidence.
            return GatewayResult(request_id, event_id, "deny", "processing_error", False, False,
                                 "GATEWAY_PROCESSING_FAILURE", "unknown")
