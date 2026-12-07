"""Run the synthetic M1 coverage verification and write a Chinese Markdown report."""
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from collections import Counter
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

import controlled_executor
from agent_request import AgentIntent
from behavior_event import create_event
from event_processor import ProcessingContext, process_event
from event_registry import create_default_registry
from m1_browser_lab import BrowserLab, PRINCIPAL, RESTRICTED_MARKER, SOURCE
from m1_coverage_report import Evidence, build_report
from m1_text_classification import ClassificationOutcome
from operation_identity import stable_scope
from sqlite_store import SQLiteSecurityStore, SecurityStoreError
from tool_gateway import ToolGateway


ROOT = Path(__file__).resolve().parent
VERSION_FILES = (
    "agent_adapter.py", "agent_identity.py", "agent_policies.py", "agent_request.py",
    "behavior_event.py", "controlled_executor.py", "decision_resolver.py",
    "event_adapter.py", "event_processor.py", "event_registry.py", "execution_runtime.py",
    "m1_browser_lab.py", "m1_coverage_lab.py", "m1_coverage_report.py",
    "m1_text_classification.py", "operation_identity.py", "policy_loader.py",
    "policy_snapshot.py", "policy_validator.py", "resource_authorization.py",
    "result_receipt.py", "risk_engine.py", "secure_runtime.py", "security_decision.py",
    "security_decision_service.py", "security_engine.py", "sqlite_store.py",
    "test_m1_coverage_report.py", "tool_gateway.py", "tool_registry.py",
)
AGENT_ADAPTER = "coverage-adapter"
AGENT_PRINCIPAL = "Assistant-001"
AGENT_SOURCE = "coverage-simulator"
TOOL = "read_file"
ALLOWED_RESOURCE = "demo_files/guide.txt"
OTHER_ALLOWED_RESOURCE = "knowledge/general"
DENIED_RESOURCE = "demo_files/synthetic-unlisted.txt"


def _source_version():
    baseline = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=5, check=True,
    ).stdout.decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", baseline):
        raise ValueError("invalid Git revision")
    fingerprint = hashlib.sha256()
    for name in VERSION_FILES:
        path = ROOT / name
        fingerprint.update(name.encode("ascii") + b"\0")
        # Optional files (e.g. unpublished test modules) are fingerprinted as absent
        # instead of aborting the whole verification run.
        fingerprint.update(hashlib.sha256(path.read_bytes()).digest() if path.is_file() else b"absent")
    return baseline, fingerprint.hexdigest()


def _store(path):
    repository = SQLiteSecurityStore(path)
    repository.initialize()
    return repository


def _execution_evidence(store, key, *, observed_key, event_id=None, public_receipt=None,
                        check_public_receipt=False, outcome, calls, operation_disposition,
                        **labels):
    row = store.get_request(key)
    audit = store.audit_for_request(key)
    receipt = store.get_result_receipt(key)
    operation = store.get_request_operation(key)
    disposition = operation["disposition"] if operation else None
    decision = row["decision"] if row else None
    state = row["state"] if row else None
    actions = tuple(item["action"] for item in audit)
    # Bind the audit, execution claim and receipt to the request before passing
    # their reduced facts to the renderer.
    if (row is None or row["request_id"] != key or row["event_id"] != event_id
            or not audit or audit[0]["action"] != "DECIDED"
            or audit[0]["details"].get("decision") != decision
            or disposition != operation_disposition
            or (check_public_receipt and public_receipt != receipt)):
        observed_key = None
    return Evidence(
        request_key=key, observed_key=observed_key, decision=decision, state=state,
        audit_actions=actions, calls=calls, outcome=outcome, receipt=receipt is not None, **labels,
    )


@contextmanager
def _browser_server(store, receiver):
    with BrowserLab(store, receiver) as server:
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def _http(server, method, path, body=None, headers=None):
    connection = HTTPConnection(server.host, timeout=5)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8")
    finally:
        connection.close()


def _form(server, text):
    status, page = _http(server, "GET", "/?" + urlsplit(server.url).query)
    fields = dict(re.findall(r'name="(session|operation|ticket)" value="([^"]+)"', page))
    if status != 200 or set(fields) != {"operation", "session", "ticket"}:
        raise ValueError("incomplete synthetic form")
    return {**fields, "text": text}


def _post(server, form, expected_status):
    status, page = _http(server, "POST", "/submit", urlencode(form), {
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": server.origin,
    })
    result = re.search(r'<p id="outcome">(succeeded|not_executed|unknown)</p>', page)
    return result[1] if result and status == expected_status else None


def _browser_cases(store, run):
    counts = Counter()
    lost_confirmation = set()
    cases = []
    scope = stable_scope("m1-browser", PRINCIPAL, SOURCE)

    def receive(operation, _text):
        counts[operation] += 1
        if operation in lost_confirmation:
            raise TimeoutError("synthetic acknowledgement loss")
        return True

    with _browser_server(store, receive) as server:
        for scenario, text, status in (
            ("allow", "Synthetic ordinary sample", 200),
            ("deny", "Synthetic restricted sample " + RESTRICTED_MARKER, 403),
            ("unknown", "Synthetic lost acknowledgement sample", 503),
        ):
            form = _form(server, text)
            operation = form["operation"]
            key = "m1:" + operation
            if scenario == "unknown":
                lost_confirmation.add(operation)
            before = counts.copy()
            outcome = _post(server, form, status)
            delta = counts - before
            bound = not (delta.keys() - {operation})
            if scenario == "deny":
                bound = bound and store.get_operation(scope, operation) is None
            else:
                claim = store.get_request_operation(key)
                bound = (bound and claim is not None and claim["scope_id"] == scope
                         and claim["operation_id"] == operation)
            cases.append(_execution_evidence(
                store, key, observed_key=key if bound else None, control="browser",
                scenario=scenario, calls=delta[operation], outcome=outcome,
                operation_disposition=None if scenario == "deny" else "LEADER", **run,
            ))
            if scenario == "unknown":
                before = counts.copy()
                outcome = _post(server, form, 409)
                delta = counts - before
                cases.append(Evidence(
                    **run, control="browser", scenario="replay", request_key=key,
                    observed_key=key if not (delta.keys() - {operation}) else None,
                    calls=delta[operation], outcome=outcome,
                ))
        form = _form(server, "Synthetic timeout sample " + RESTRICTED_MARKER)
        operation = form["operation"]
        key = "m1:" + operation
        before = counts.copy()
        previous_diagnostics = store.query_rejection_diagnostics()
        with patch.object(server.submission.classifier, "classify",
                          return_value=ClassificationOutcome.TIMEOUT):
            outcome = _post(server, form, 503)
        delta = counts - before
        reason = "CLASSIFICATION_TIMEOUT"
        verified = (not previous_diagnostics
                    and store.query_rejection_diagnostics() == [{"reason_code": reason}]
                    and store.get_request(key) is None and store.get_operation(scope, operation) is None
                    and store.get_result_receipt(key) is None and not store.audit_for_request(key)
                    and not (delta.keys() - {operation}))
        cases.append(Evidence(
            **run, control="browser", scenario="fault", request_key=key,
            observed_key=key if verified else None, calls=delta[operation], outcome=outcome,
            diagnostic=reason if verified else None,
        ))
    return cases


def _agent_cases(store, run):
    gateway = ToolGateway(store=store)
    agent = gateway.enroll_local_agent(
        adapter_id=AGENT_ADAPTER, principal_id=AGENT_PRINCIPAL, source_id=AGENT_SOURCE)
    scope = stable_scope(AGENT_ADAPTER, AGENT_PRINCIPAL, AGENT_SOURCE)
    cases = []
    positive_operation = None

    for scenario in ("allow", "deny", "duplicate", "conflict", "unknown", "attempt"):
        resource = {"deny": DENIED_RESOURCE, "conflict": OTHER_ALLOWED_RESOURCE}.get(
            scenario, ALLOWED_RESOURCE)
        intent = AgentIntent("coverage-" + scenario, TOOL, resource, "trace-" + scenario)
        operation_id = "operation-allow" if scenario in {"duplicate", "conflict"} else "operation-" + scenario
        if scenario == "duplicate":
            operation = positive_operation
        elif scenario == "attempt":
            operation = None
        else:
            operation = gateway.register_local_operation(
                agent, operation_id=operation_id, tool_name=TOOL, resource=resource)
        if scenario == "allow":
            positive_operation = operation

        finalizer = (patch.object(store, "finalize_execution",
                                  side_effect=SecurityStoreError("synthetic finalization fault"))
                     if scenario == "unknown" else nullcontext())
        with finalizer, patch.object(controlled_executor, "simulate_operation",
                                     return_value="Synthetic mock result") as observer:
            result = agent.submit(intent, operation=operation)
            observed_calls = observer.call_count
            expected_call = all(
                call.args == (TOOL, resource) and not call.kwargs for call in observer.call_args_list)
            if scenario == "attempt":
                key = intent.client_request_id
                rejected = (result.reason_code == "UNTRUSTED_BUSINESS_OPERATION"
                            and result.request_id is None and result.event_id is None
                            and result.result_receipt is None and not result.executed)
                cases.append(Evidence(
                    **run, control="agent", scenario=scenario, request_key=key,
                    observed_key=key if rejected and expected_call else None,
                    outcome=result.execution_outcome, calls=observed_calls,
                ))
                continue

            key = result.request_id
            event = store.query_events(event_id=result.event_id, limit=2) if result.event_id else []
            bound = (expected_call and key and len(event) == 1
                     and event[0]["event_type"] == "tool.call.requested"
                     and event[0]["event_id"] == result.event_id
                     and event[0]["correlation_id"] == intent.correlation_id
                     and event[0]["source"] == {"kind": "local_simulator", "id": AGENT_SOURCE}
                     and event[0]["actor"] == {"kind": "agent", "id": AGENT_PRINCIPAL}
                     and event[0]["payload"] == {"tool_name": TOOL, "resource": resource})
            if scenario == "deny":
                bound = bound and store.get_operation(scope, operation_id) is None
            else:
                operation_row = store.get_request_operation(key) if key else None
                bound = (bound and operation_row
                         and operation_row["scope_id"] == scope
                         and operation_row["operation_id"] == operation_id)
            # If the gateway lost its request identifier there is no SQL row to
            # claim. Keep the scenario visible as incomplete evidence.
            if key is None:
                cases.append(Evidence(**run, control="agent", scenario=scenario,
                                      request_key=intent.client_request_id, observed_key=None))
                continue
            cases.append(_execution_evidence(
                store, key, observed_key=key if bound else None, event_id=result.event_id,
                public_receipt=result.result_receipt, check_public_receipt=True, control="agent",
                scenario=scenario, calls=observed_calls, outcome=result.execution_outcome,
                operation_disposition={
                    "deny": None, "duplicate": "DUPLICATE", "conflict": "CONFLICT",
                }.get(scenario, "LEADER"),
                **run,
            ))
            if scenario == "unknown":
                replay = agent.submit(intent, operation=operation)
                redacted = (replay.request_id == key and replay.event_id == result.event_id
                            and replay.status == "duplicate_request" and not replay.executed
                            and replay.reason_code == "PRIOR_REQUEST_REDACTED"
                            and replay.result_receipt is None
                            and replay.receipt_status == "withheld_requires_authorization")
                cases.append(Evidence(
                    **run, control="agent", scenario="replay", request_key=key,
                    observed_key=key if redacted else None, outcome=replay.execution_outcome,
                    calls=observer.call_count - observed_calls,
                ))
    return cases


def _observation_cases(store, run):
    registry = create_default_registry()
    source = {"kind": "local_simulator", "id": "coverage-observer"}
    context = ProcessingContext(source_kind=source["kind"], source_id=source["id"])
    cases = []
    for scenario, event_type, payload in (
        ("observed", "file.operation.observed", {"operation": "read", "path": "synthetic.txt"}),
        ("signal", "security.policy.denied", {"reason_code": "SYNTHETIC", "request_id": "synthetic"}),
    ):
        event = create_event(event_type, payload, registry, source=source)
        with patch.object(controlled_executor, "simulate_operation") as observer:
            result = process_event(event.to_dict(), context, registry, store=store)
        rows = store.query_events(event_id=event.event_id, event_type=event_type, limit=2)
        saved = (result["event_saved"] is True and result["event_id"] == event.event_id
                 and result["processing_status"] == "validated_only"
                 and result["reason_code"] == "NON_EXECUTABLE_EVENT"
                 and result["request_id"] is None and result["result_receipt"] is None
                 and rows == [event.to_dict()])
        cases.append(Evidence(
            **run, control="observation", scenario=scenario, request_key=event.event_id,
            observed_key=event.event_id if saved else None, calls=observer.call_count,
            outcome=result["execution_outcome"], event_saved=saved,
        ))
    return cases


def main():
    """The command has no input flags, database paths, or evidence imports."""
    if len(sys.argv) != 1:
        print("Usage: python -S -B -m m1_coverage_lab", file=sys.stderr)
        return 2
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        baseline, version = _source_version()
        run = {"run_id": "m1-" + uuid4().hex, "version": version}
        cases = []
        incomplete = False
        with TemporaryDirectory(prefix="ai360-m1-coverage-") as scratch:
            for label, collect in (("browser", _browser_cases), ("agent", _agent_cases),
                                   ("observation", _observation_cases)):
                try:
                    cases.extend(collect(_store(Path(scratch) / (label + ".db")), run))
                except Exception:
                    # Render other scopes normally. No traceback, file path or
                    # test data should appear on this report surface.
                    incomplete = True
        if (baseline, version) != _source_version():
            raise ValueError("source changed during coverage verification")
        report = build_report(cases, checked_at=datetime.now(timezone.utc), **run)
    except Exception:
        print("验证未完成，无法生成可追溯的覆盖报告。")
        return 1
    print(report.markdown.rstrip() + f"\n\nGit 基线 `{baseline}`。")
    if incomplete or not report.verified:
        print("\n部分场景证据不足，请核对报告中对应的条目。")
    return int(incomplete or not report.verified)


if __name__ == "__main__":
    raise SystemExit(main())
