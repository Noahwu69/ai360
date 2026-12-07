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


# Presentation only, served as a same-origin stylesheet because the page CSP allows no
# inline style. The tokens match the managed-browser pages so the product looks the same.
# The pages carry no script; nothing here affects form fields, tickets or outcomes.
_UI_STYLE = """/* AI 360 本地提交实验：纯展示样式。 */
:root {
  color-scheme: light dark;
  --bg: #f3f5f8; --surface: #ffffff; --subtle: #f6f8fb; --text: #18212d; --muted: #4f5b6b;
  --border: #d9dfe7; --border-strong: #838e9e; --field: #ffffff;
  --primary: #1d4ed8; --primary-hover: #1e40af; --on-primary: #ffffff; --focus: #2563eb;
  --info-fg: #1e3a8a; --info-bg: #eff4ff; --info-line: #3b6fe0;
  --sent-fg: #05603a; --sent-bg: #ecfdf3; --sent-line: #12915b;
  --blocked-fg: #9b1c14; --blocked-bg: #fef3f2; --blocked-line: #d92d20;
  --unknown-fg: #7a2e0b; --unknown-bg: #fffaeb; --unknown-line: #dc6803;
  --shadow: 0 1px 2px rgb(16 24 40 / .06), 0 1px 3px rgb(16 24 40 / .08);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e131a; --surface: #161d27; --subtle: #1b2430; --text: #e7ecf2; --muted: #a7b1be;
    --border: #2a3441; --border-strong: #6b7787; --field: #10161e;
    --primary: #7aa7ff; --primary-hover: #a1c0ff; --on-primary: #0b1424; --focus: #8ab4ff;
    --info-fg: #c7d7fe; --info-bg: #172338; --info-line: #6c95f0;
    --sent-fg: #a6f4c5; --sent-bg: #0f2a1d; --sent-line: #32d583;
    --blocked-fg: #fecdca; --blocked-bg: #33171a; --blocked-line: #f97066;
    --unknown-fg: #fedf89; --unknown-bg: #2e2111; --unknown-line: #fdb022;
    --shadow: 0 1px 2px rgb(0 0 0 / .4);
  }
}
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.65 system-ui, -apple-system, "Segoe UI", "PingFang SC", "Hiragino Sans GB",
        "Microsoft YaHei", "Noto Sans SC", "Noto Sans CJK SC", sans-serif;
  padding: clamp(1rem, 4vw, 2.5rem) clamp(.75rem, 4vw, 2rem) 3rem;
}
body > * { max-width: 48rem; margin-inline: auto; }
.app-header { margin-bottom: 1.25rem; }
.app-brand { margin: 0; font-size: .8125rem; font-weight: 700; letter-spacing: .08em; color: var(--primary); }
.app-header h1 { margin: .1rem 0 .35rem; font-size: clamp(1.5rem, 4vw, 1.875rem); line-height: 1.25; }
.app-header p:last-child { margin: 0; color: var(--muted); }
body > section {
  margin-block: 0 1rem; padding: clamp(1rem, 3.5vw, 1.5rem);
  background: var(--surface); border: 1px solid var(--border); border-radius: 14px; box-shadow: var(--shadow);
}
h2 { margin: 0 0 .5rem; font-size: 1.125rem; line-height: 1.35; }
p { margin: .5rem 0; }
.note { color: var(--muted); font-size: .875rem; }
label { display: block; margin: 1rem 0 .35rem; font-weight: 600; }
section > form > label:first-of-type { margin-top: .25rem; }
textarea {
  display: block; width: 100%; min-height: 8.5rem; resize: vertical; font: inherit; color: inherit;
  background: var(--field); border: 1px solid var(--border-strong); border-radius: 10px; padding: .55rem .75rem;
}
.actions { display: flex; flex-wrap: wrap; gap: .5rem; margin-top: 1rem; }
button {
  min-height: 2.5rem; padding: .45rem 1rem; font: inherit; font-weight: 600; line-height: 1.4; cursor: pointer;
  color: var(--on-primary); background: var(--primary); border: 1px solid var(--primary); border-radius: 10px;
}
button:hover { background: var(--primary-hover); border-color: var(--primary-hover); }
:focus:not(:focus-visible) { outline: none; }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
textarea:focus-visible { outline-offset: 0; border-color: var(--focus); }
.result {
  --state-fg: var(--info-fg); --state-bg: var(--info-bg); --state-line: var(--info-line);
  color: var(--state-fg); background: var(--state-bg); border-left: 4px solid var(--state-line);
}
.result[data-state="sent"] { --state-fg: var(--sent-fg); --state-bg: var(--sent-bg); --state-line: var(--sent-line); }
.result[data-state="blocked"], .result[data-state="error"] {
  --state-fg: var(--blocked-fg); --state-bg: var(--blocked-bg); --state-line: var(--blocked-line);
}
.result[data-state="unknown"] { --state-fg: var(--unknown-fg); --state-bg: var(--unknown-bg); --state-line: var(--unknown-line); }
.result h2 { display: flex; flex-wrap: wrap; align-items: center; gap: .25rem .6rem; }
.badge {
  display: inline-block; padding: 0 .5rem; border-radius: 999px;
  font-size: .75rem; font-weight: 700; line-height: 1.5rem; color: var(--state-bg); background: var(--state-fg);
}
.result p, .result .note { color: inherit; }
.result-code {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: .25rem .5rem; margin-top: .75rem;
  font-size: .875rem;
}
.result-code > span { font-weight: 600; }
#outcome {
  display: inline; margin: 0; padding: 0 .4rem; border-radius: 6px; overflow-wrap: anywhere;
  font: .8125rem/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, "Noto Sans Mono CJK SC", monospace;
  background: var(--surface); border: 1px solid var(--state-line);
}
@media (max-width: 30rem) {
  .actions { flex-direction: column; }
  .actions button { width: 100%; }
}
@media (forced-colors: active) {
  .result { border: 1px solid CanvasText; }
  .badge { color: Canvas; background: CanvasText; forced-color-adjust: none; }
}
""".encode("utf-8")

_HEADER = ('<header class="app-header"><p class="app-brand">AI 360</p><h1>本地提交实验</h1>'
           '<p>仅用于虚构测试文本。内容提交前会在本机完成安全检查；检查未通过或无法完成时，'
           '不会发送到测试接收端。</p></header>')
_RETRY_HINT = "如需再次测试，请回到实验页并刷新，以获取新的操作凭据。"


def _notice(state: str, badge: str, title: str, details=(), extra: str = "") -> str:
    """Render one status card from fixed, server-authored copy; no request data is echoed."""
    body = "".join(f'<p class="note">{text}</p>' for text in details)
    return (f'<section class="result" data-state="{state}" aria-labelledby="result-title">'
            f'<h2 id="result-title"><span class="badge" aria-hidden="true">{badge}</span>{title}</h2>'
            f'{body}{extra}</section>')


def _rejection(title: str, *details: str) -> str:
    return _notice("error", "未执行", title, details)


def _result_view(status: int, outcome) -> tuple[str, str, str, tuple[str, ...]]:
    """Map a submission result to fixed copy. Anything unexpected reads as unverified."""
    if isinstance(outcome, _ClassificationFailure):
        return "error", "未完成", "本次提交已停止，暂时无法完成内容检查", (
            "内容未发送到测试接收端。", _RETRY_HINT)
    if outcome == "succeeded" and status == 200:
        return "sent", "已完成", "提交已完成", ("测试接收端已确认收到本次提交。", _RETRY_HINT)
    if outcome == "not_executed" and status == 403:
        return "blocked", "已阻止", "本次提交未获允许", (
            "安全策略不允许发送该内容，未发送到测试接收端。", _RETRY_HINT)
    if outcome == "not_executed":
        return "error", "未执行", "本次提交未执行", ("内容未发送到测试接收端。", _RETRY_HINT)
    if outcome == "unknown" and status == 409:
        return "unknown", "需核实", "该操作已在处理或已提交过", (
            "为避免重复发送，本次请求未再次执行。此前那次提交的结果需要核实。",
            "核实之前，请不要用新的操作重复提交同一内容。")
    return "unknown", "需核实", "无法确认是否已送达", (
        "提交已开始，但没有得到测试接收端的确认，内容可能已经送达。",
        "核实之前，请不要用新的操作重复提交同一内容。")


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

    def _send(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # Chromium applies this policy to Origin on a navigational form POST.
        self.send_header("Referrer-Policy", "same-origin")
        # style-src only admits the same-origin stylesheet; scripts stay blocked.
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self'; form-action 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _page(self, status: int, content: str, title: str = ""):
        heading = f"{title} - AI 360 本地提交实验" if title else "AI 360 本地提交实验"
        body = ('<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<meta name="color-scheme" content="light dark">'
                f'<title>{heading}</title><link rel="stylesheet" href="/ui.css">'
                + _HEADER + content + '</html>').encode("utf-8")
        self._send(status, body, "text/html; charset=utf-8")

    def do_GET(self):
        request = urlsplit(self.path)
        if self.headers.get("Host") == self.server.host and self.path == "/ui.css":
            self._send(200, _UI_STYLE, "text/css; charset=utf-8")
            return
        if self.headers.get("Host") != self.server.host or request.path != "/":
            self._page(404, _rejection("页面不可用", "请使用终端输出的完整地址打开实验页。"), "页面不可用")
            return
        try:
            query = parse_qs(request.query, max_num_fields=1)
        except ValueError:
            query = {}
        if set(query) != {"session"} or not self.server.session.accepts(query["session"][0]):
            self._page(403, _rejection("测试会话无效", "请使用终端输出的完整地址重新打开；会话过期后需重新启动实验。"),
                       "测试会话无效")
            return
        operation = secrets.token_hex(16)
        ticket = self.server.session.sign(operation)
        session = html.escape(self.server.session.token, quote=True)
        self._page(200, f"""
<section aria-labelledby="form-title"><h2 id="form-title">文本提交</h2>
<form method="post" action="/submit">
<input type="hidden" name="session" value="{session}">
<input type="hidden" name="operation" value="{operation}">
<input type="hidden" name="ticket" value="{ticket}">
<label for="text">虚构测试文本</label>
<p id="text-help" class="note">最多 2048 个字符。请勿输入真实数据；每次打开或刷新本页会生成新的操作凭据。</p>
<textarea id="text" name="text" maxlength="2048" aria-describedby="text-help" required></textarea>
<div class="actions"><button type="submit">提交</button></div>
</form></section>""")

    def do_POST(self):
        if (self.path != "/submit" or self.headers.get("Host") != self.server.host
                or self.headers.get("Origin") != self.server.origin):
            self._page(403, _rejection("提交入口无效", "本次请求未执行，内容未发送。", _RETRY_HINT), "提交入口无效")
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
            self._page(400, _rejection("提交格式无效", "本次请求未执行，内容未发送。请确认文本不为空且不超过 2048 个字符。", _RETRY_HINT),
                       "提交格式无效")
            return
        if not (self.server.session.accepts(token) and
                hmac.compare_digest(self.server.session.sign(operation).encode(), ticket.encode())):
            self._page(403, _rejection("测试会话或操作凭据无效", "本次请求未执行，内容未发送。会话可能已过期。", _RETRY_HINT),
                       "测试会话或操作凭据无效")
            return
        status, outcome = self.server.submission.submit(operation, text)
        state, badge, title, details = _result_view(status, outcome)
        # coverage_lab parses <p id="outcome">…</p> verbatim; keep that element unchanged.
        content = _notice(state, badge, title, details,
                          f'<div class="result-code"><span>结果代码</span><p id="outcome">{outcome}</p></div>')
        self._page(status, content, "提交结果")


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
