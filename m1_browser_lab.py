"""Loopback-only M1 browser experiment for synthetic text and a test receiver."""
from __future__ import annotations

import hashlib
import base64
import hmac
import html
import json
import secrets
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from agent_request import valid_id
from m1_text_classification import ClassificationOutcome, RESTRICTED_MARKER, TextClassifier
from m2_application_admission import ApplicationCatalog
from m2_text_attachment import TextAttachment, parse_attachment
from m2_csv_attachment import CsvAttachment, parse_csv_attachment
from m2_tsv_attachment import TsvAttachment, parse_tsv_attachment
from m2_submission_feedback import FeedbackOutcome

_RESTRICTED_CATEGORIES = {
    ClassificationOutcome.PKCS8_PRIVATE_KEY: "pkcs8_private_key",
    ClassificationOutcome.RSA_PRIVATE_KEY: "rsa_private_key",
    ClassificationOutcome.EC_PRIVATE_KEY: "ec_private_key",
    ClassificationOutcome.OPENSSH_PRIVATE_KEY: "openssh_private_key",
    ClassificationOutcome.GITHUB_PAT: "github_pat",
    ClassificationOutcome.GITHUB_FINE_GRAINED_PAT: "github_fine_grained_pat",
    ClassificationOutcome.GITHUB_OAUTH_TOKEN: "github_oauth_token",
    ClassificationOutcome.GITHUB_APP_USER_TOKEN: "github_app_user_token",
    ClassificationOutcome.GITHUB_REFRESH_TOKEN: "github_refresh_token",
    ClassificationOutcome.GITHUB_APP_INSTALLATION_TOKEN: "github_app_installation_token",
    ClassificationOutcome.JWT: "jwt",
    ClassificationOutcome.BANK_CARD_NUMBER: "bank_card_number",
    ClassificationOutcome.CONTACT_PHONE: "contact_phone",
    ClassificationOutcome.CONTACT_EMAIL: "contact_email",
    ClassificationOutcome.RESIDENT_ID_FIELD: "resident_id_field",
    ClassificationOutcome.PYTHON_FUNCTION_SOURCE: "python_function_source",
}
from operation_identity import TrustedOperationContext, _register_issued, fingerprint, stable_scope
from result_receipt import safe_receipt
from security_decision_service import evaluate_security_request
from security_engine import make_decision
from sqlite_store import DuplicateRecordError, SecurityStoreError, SQLiteSecurityStore


PRINCIPAL = "m1-test-employee"
SOURCE = "m1-loopback"
TOOL = "submit_text"
DESTINATION = "synthetic-receiver"
_ATTACHMENT_PARSERS = {
    TextAttachment: parse_attachment,
    CsvAttachment: parse_csv_attachment,
    TsvAttachment: parse_tsv_attachment,
}
_ATTACHMENT_FINGERPRINTS = {
    TextAttachment: "attachment-v1",
    CsvAttachment: "attachment-csv-v1",
    TsvAttachment: "attachment-tsv-v1",
}
_ATTACHMENT_AUDIT_KINDS = {
    TextAttachment: "text_attachment",
    CsvAttachment: "csv_attachment",
    TsvAttachment: "tsv_attachment",
}


class _ClassificationFailure(str):
    """Keep the public outcome while identifying its fixed user-facing message."""


@dataclass(frozen=True)
class Session:
    token: str
    expires_at: float

    @classmethod
    def issue(cls, lifetime: float = 900) -> Session:
        return cls(secrets.token_urlsafe(32), time.monotonic() + lifetime)

    def accepts(self, token: str) -> bool:
        return time.monotonic() < self.expires_at and hmac.compare_digest(
            self.token.encode(), token.encode()
        )

    def sign(self, operation: str) -> str:
        return hmac.digest(self.token.encode(), operation.encode(), "sha256").hex()


def is_restricted_classification(outcome):
    return outcome is ClassificationOutcome.RESTRICTED or outcome in _RESTRICTED_CATEGORIES


def evaluate_submission_policy(evaluate, principal, tool, destination, app_action, *, restricted):
    """Evaluate application and data rules without claiming or executing a submission."""
    policy = {principal: {
        "enabled": True,
        "allowed_resources": [destination],
        "default_action": "deny",
        "tools": {tool: {"risk_level": "low", "action": app_action,
                         "risk_action": "deny" if restricted else "allow"}},
    }}
    return evaluate(principal, tool, destination, permission_checker=make_decision, policies=policy)


class SubmissionService:
    def __init__(self, store, receiver, *, evaluate=evaluate_security_request, classifier=None,
                 principal=PRINCIPAL, source=SOURCE, adapter="m1-browser", catalog=None,
                 csv_enabled=False, tsv_enabled=False):
        if catalog is not None and type(catalog) is not ApplicationCatalog:
            raise ValueError("invalid catalog")
        if type(csv_enabled) is not bool or (csv_enabled and catalog is None):
            raise ValueError("invalid CSV mode")
        if type(tsv_enabled) is not bool or (tsv_enabled and catalog is None):
            raise ValueError("invalid TSV mode")
        self.csv_enabled = csv_enabled
        self.tsv_enabled = tsv_enabled
        self.catalog = catalog
        self.store = store
        self.receiver = receiver
        self.evaluate = evaluate
        self.issuer = object()
        self.principal = principal
        self.source = source
        self.adapter = adapter
        self.classifier = classifier if classifier is not None else TextClassifier()
        self._lock = threading.Lock()
        self._in_flight = set()
        self._closed = False

    def submit(self, operation: str, text: str, *, request=None, claim_gate=None, app_id=None, attachment=None) -> tuple[int, str]:
        if attachment is not None:
            try:
                attachment_type = type(attachment)
                parser = _ATTACHMENT_PARSERS.get(attachment_type)
                if (self.catalog is None or parser is None
                        or (attachment_type is CsvAttachment and not self.csv_enabled)
                        or (attachment_type is TsvAttachment and not self.tsv_enabled)
                        or type(attachment.raw) is not bytes):
                    return 400, "not_executed"
                canonical = parser(attachment.filename, base64.b64encode(attachment.raw).decode("ascii"))
                if canonical != attachment or text != canonical.text:
                    return 400, "not_executed"
                attachment, text = canonical, canonical.text
            except (ValueError, TypeError, UnicodeError):
                return 400, "not_executed"
        with self._lock:
            if operation in self._in_flight:
                return 409, "unknown"
            self._in_flight.add(operation)
        try:
            if request is None and claim_gate is None and self.catalog is None:
                return self._submit(operation, text)
            return self._submit(operation, text, request=request, claim_gate=claim_gate, app_id=app_id, attachment=attachment)
        finally:
            with self._lock:
                self._in_flight.discard(operation)

    def close(self):
        with self._lock:
            self._closed = True
        self.classifier.close()

    def _submit(self, operation: str, text: str, *, request=None, claim_gate=None, app_id=None, attachment=None) -> tuple[int, str]:
        app = self.catalog.resolve(app_id) if self.catalog is not None else None
        if self.catalog is not None and app is None:
            return 400, "not_executed"
        destination = app.target_id if app else DESTINATION
        request = f"m1:{operation}" if request is None else request
        try:
            if not self.store.path.is_file():
                return 503, "not_executed"
            if self.store.get_request(request) is not None:
                return 409, "unknown"
        except Exception:
            return 503, "not_executed"
        with self._lock:
            if self._closed:
                return 503, "not_executed"
        try:
            if type(attachment) is CsvAttachment:
                outcome = self.classifier.classify_csv(attachment.filename, attachment.raw)
            elif type(attachment) is TsvAttachment:
                outcome = self.classifier.classify_tsv(attachment.filename, attachment.raw)
            else:
                outcome = self.classifier.classify(text)
        except Exception:
            outcome = ClassificationOutcome.ERROR
        reasons = {
            ClassificationOutcome.TIMEOUT: "CLASSIFICATION_TIMEOUT",
            ClassificationOutcome.UNAVAILABLE: "CLASSIFICATION_UNAVAILABLE",
            ClassificationOutcome.ERROR: "CLASSIFICATION_ERROR",
            ClassificationOutcome.INDETERMINATE: "CLASSIFICATION_INDETERMINATE",
        }
        if not isinstance(outcome, ClassificationOutcome):
            outcome = ClassificationOutcome.ERROR
        restricted = is_restricted_classification(outcome)
        if outcome is not ClassificationOutcome.CLEAR and not restricted:
            try:
                self.store.record_rejection_diagnostic(reasons.get(outcome, "CLASSIFICATION_ERROR"))
            except Exception:
                pass
            return 503, _ClassificationFailure("not_executed")
        tool = "submit_attachment" if attachment else TOOL
        try:
            decision = evaluate_submission_policy(
                self.evaluate, self.principal, tool, destination, app.action if app else "allow",
                restricted=restricted,
            )
            digest = hashlib.sha256(text.encode()).hexdigest()
            if attachment:
                parameters = json.dumps([_ATTACHMENT_FINGERPRINTS[type(attachment)], app.app_id, destination,
                                         attachment.sha256, len(attachment.raw), attachment.filename],
                                        separators=(",", ":"), ensure_ascii=True)
                attachment_digest = hashlib.sha256(parameters.encode("ascii")).hexdigest()
            if app is not None and decision.decision == "allow" and not (
                    (app.target.verify_attachment_capability() and
                     (type(attachment) is not CsvAttachment or app.target.verify_csv_capability()) and
                     (type(attachment) is not TsvAttachment or app.target.verify_tsv_capability()))
                    if attachment else app.target.verify_identity()):
                return 503, "not_executed"
            with self._lock:
                if self._closed:
                    return 503, "not_executed"
                binding = _register_issued(TrustedOperationContext(
                    stable_scope(self.adapter, self.principal, self.source), operation,
                    tool,
                    fingerprint(tool, attachment_digest if attachment else f"{destination}:{digest}" if app is None else
                                json.dumps([app.app_id, destination, digest], separators=(",", ":"), ensure_ascii=True)),
                    self.principal, self.adapter, self.source, self.issuer,
                ))
                if claim_gate is None:
                    state = self._claim(request, decision, binding, outcome, app=app, attachment=attachment)
                else:
                    with claim_gate() as authorization_check:
                        if authorization_check is None:
                            return 403, (FeedbackOutcome("not_executed", "invalid_ticket")
                                         if self.catalog is not None else "not_executed")
                        state = self._claim(request, decision, binding, outcome, app=app, attachment=attachment,
                                            authorization_check=authorization_check)
        except DuplicateRecordError:
            return 409, "unknown"
        except Exception:
            # No receiver invocation can occur on a policy or claim failure.
            return 503, "not_executed"
        if state == "AUTHORIZATION_EXPIRED":
            return 403, (FeedbackOutcome("not_executed", "invalid_ticket")
                         if self.catalog is not None else "not_executed")
        if state == "BLOCKED":
            if self.catalog is None:
                return 403, "not_executed"
            code = "policy_blocked"
            if app is not None and app.action != "allow":
                code = "application_blocked"
            elif (app is not None and outcome in _RESTRICTED_CATEGORIES and
                  decision.decision == "deny" and getattr(decision, "reason_code", None) == "RISK_POLICY_DENY" and
                  "PERMISSION_ALLOW" in getattr(decision, "matched_rule_ids", ())):
                code = "sensitive_blocked"
            return 403, FeedbackOutcome("not_executed", code)
        if state in {"REQUEST_EXISTS", "OPERATION_DUPLICATE", "OPERATION_CONFLICT"}:
            return 409, "unknown"
        if state != "CLAIMED":
            return 503, "not_executed"

        # Once claimed, an absent acknowledgement cannot rule out delivery.
        try:
            received = (app.target.send_attachment(operation, attachment) if attachment else
                        (app.target if app else self.receiver)(operation, text)) is True
        except Exception:
            received = False
        try:
            self.store.finalize_execution(
                request, "SUCCEEDED" if received else "UNKNOWN",
                {"status": "success" if received else "execution_state_unknown", "executed": received},
                receipt=safe_receipt(request) if received else None,
            )
        except (SecurityStoreError, sqlite3.Error, ValueError, OSError):
            return 503, "unknown"
        return (200, "succeeded") if received else (503, "unknown")

    def _claim(self, request, decision, binding, outcome, app=None, attachment=None, **options):
        details = decision.to_audit_dict()
        if outcome in _RESTRICTED_CATEGORIES:
            details["classification"] = {"category": _RESTRICTED_CATEGORIES[outcome], "level": "strictly_restricted"}
        if app is not None:
            if outcome is ClassificationOutcome.CLEAR:
                details["classification"] = {"category": "unmatched", "level": "unclassified"}
            elif outcome is ClassificationOutcome.RESTRICTED:
                details["classification"] = {"category": "synthetic_restricted", "level": "strictly_restricted"}
            details["application"] = {"app_id": app.app_id, "target_id": app.target_id,
                                      "version": self.catalog.version, "digest": self.catalog.digest}
        if attachment is not None:
            details["attachment"] = {"kind": _ATTACHMENT_AUDIT_KINDS[type(attachment)],
                                     "length": len(attachment.raw), "sha256": attachment.sha256}
        return self.store.register_and_claim_operation(
            request, {"destination": app.target_id if app else DESTINATION}, decision.decision, binding,
            decision_details=details, **options,
        )


class BrowserLab(ThreadingHTTPServer):
    def __init__(self, store, receiver, *, session=None, evaluate=evaluate_security_request, classifier=None):
        if not store.path.is_file():
            raise ValueError("initialize the isolated experiment store first")
        store.get_request("__schema_healthcheck__")
        self.session = session if session is not None else Session.issue()
        self.submission = SubmissionService(store, receiver, evaluate=evaluate, classifier=classifier)
        super().__init__(("127.0.0.1", 0), _FormHandler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"

    @property
    def url(self):
        return f"{self.origin}/?session={self.session.token}"

    def server_close(self):
        try:
            self.submission.close()
        finally:
            super().server_close()


class _FormHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        # URLs and request bodies carry ephemeral session material.
        return

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            # Browsers can close a speculative connection or abandon a response.
            pass

    def _page(self, status: int, content: str):
        body = ('<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
                '<title>AI 360 本地提交实验</title>' + content + '</html>').encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # Chromium applies this policy to Origin on a navigational form POST.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        request = urlsplit(self.path)
        if self.headers.get("Host") != self.server.host or request.path != "/":
            self._page(404, "<p>页面不可用</p>")
            return
        try:
            query = parse_qs(request.query, max_num_fields=1)
        except ValueError:
            query = {}
        if set(query) != {"session"} or not self.server.session.accepts(query["session"][0]):
            self._page(403, "<p>测试会话无效</p>")
            return
        operation = secrets.token_hex(16)
        ticket = self.server.session.sign(operation)
        session = html.escape(self.server.session.token, quote=True)
        self._page(200, f"""
<h1>AI 360 本地提交实验</h1>
<form method="post" action="/submit">
<input type="hidden" name="session" value="{session}">
<input type="hidden" name="operation" value="{operation}">
<input type="hidden" name="ticket" value="{ticket}">
<label for="text">虚构测试文本</label>
<textarea id="text" name="text" maxlength="2048" required></textarea>
<button type="submit">提交</button>
</form>""")

    def do_POST(self):
        if (self.path != "/submit" or self.headers.get("Host") != self.server.host
                or self.headers.get("Origin") != self.server.origin):
            self._page(403, "<p>提交入口无效</p>")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if (not 0 < length <= 32768 or self.headers.get("Transfer-Encoding")
                    or len(self.headers.get_all("Content-Length", [])) != 1
                    or self.headers.get_content_type() != "application/x-www-form-urlencoded"):
                raise ValueError("invalid form")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("incomplete form")
            fields = parse_qs(body.decode("ascii"), max_num_fields=4, errors="strict")
            if set(fields) != {"session", "operation", "ticket", "text"}:
                raise ValueError("invalid fields")
            token, operation, ticket, text = (fields[name][0] for name in
                                               ("session", "operation", "ticket", "text"))
            if not valid_id(operation) or not text.strip() or len(text) > 2048:
                raise ValueError("invalid submission")
        except (ValueError, OSError):
            self._page(400, "<p>提交格式无效</p>")
            return
        if not (self.server.session.accepts(token) and
                hmac.compare_digest(self.server.session.sign(operation).encode(), ticket.encode())):
            self._page(403, "<p>测试会话或操作凭据无效</p>")
            return
        status, outcome = self.server.submission.submit(operation, text)
        message = "<p>本次提交已停止，暂时无法完成内容检查</p>" if isinstance(outcome, _ClassificationFailure) else ""
        self._page(status, f'<p id="outcome">{outcome}</p>{message}')


def main():
    def receive(operation, _text):
        print(f"Test receiver accepted operation {operation}", flush=True)
        return True

    with tempfile.TemporaryDirectory(prefix="ai360-m1-") as scratch:
        store = SQLiteSecurityStore(Path(scratch) / "experiment.sqlite3")
        store.initialize()
        with BrowserLab(store, receive) as server:
            print(f"Open in an isolated test browser: {server.url}", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
