"""extension_bridge.py: loopback bridge for the browser extension prototype.

Covers Host/Origin gating, one-time pairing, bearer auth, size and rate caps,
fail-closed behaviour, warn mode, and the audit rows written through the
existing V3 path.  The real classifier is used where the verdict matters.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import sqlite3
import stat
import threading
from pathlib import Path

import pytest

import extension_bridge as eb
from m1_text_classification import ClassificationOutcome as O
from operation_identity import stable_scope
from sqlite_store import SQLiteSecurityStore

EXT_ID = eb.manifest_extension_id()
ORIGIN = f"chrome-extension://{EXT_ID}"
GITHUB_PAT = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def classifier_race_unfixed():
    """True on POSIX when TextClassifier lacks the PR #2 reap fix.

    Without it the spawned worker is sometimes reported as ERROR before it is
    reaped, so clean text randomly fails closed and verdict tests are flaky.
    """
    import inspect
    import os as _os
    from m1_text_classification import TextClassifier
    return _os.name == "posix" and "exitcode is None" not in inspect.getsource(TextClassifier._run_worker)


class FakeClassifier:
    def __init__(self, outcome=O.CLEAR, *, raises=False):
        self.outcome, self.raises, self.calls, self.closed = outcome, raises, 0, False

    def _run(self, *_):
        self.calls += 1
        if self.raises:
            raise RuntimeError("boom")
        return self.outcome

    classify = classify_csv = classify_tsv = _run

    def close(self):
        self.closed = True


class FakeRedactor(FakeClassifier):
    def __init__(self, result=O.ERROR):
        super().__init__(result)


@pytest.fixture
def store(tmp_path):
    s = SQLiteSecurityStore(tmp_path / "audit.sqlite3")
    s.initialize()
    return s


class Running:
    def __init__(self, bridge):
        self.bridge = bridge
        self.thread = threading.Thread(target=bridge.serve_forever, daemon=True)
        self.thread.start()
        self.code = bridge.pairing.new_code()

    def request(self, method, path, body=None, *, token=None, origin=ORIGIN, host=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.bridge.server_port, timeout=15)
        h = {"Host": host or self.bridge.host}
        if origin is not None:
            h["Origin"] = origin
        if token:
            h["Authorization"] = f"Bearer {token}"
        data = raw
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            conn.putheader(k, v)
        if data is not None and "Content-Length" not in h and "Transfer-Encoding" not in h:
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        response = conn.getresponse()
        payload = response.read()
        headers_out = dict(response.getheaders())
        conn.close()
        return response.status, (json.loads(payload) if payload else None), headers_out

    def pair(self):
        status, body, _ = self.request("POST", "/v1/pair", {"code": self.code})
        assert status == 200, body
        return body

    def check(self, token, **payload):
        payload.setdefault("site", "chatgpt")
        payload.setdefault("kind", "send")
        return self.request("POST", "/v1/check", payload, token=token)

    def close(self):
        self.bridge.shutdown()
        self.bridge.server_close()


@pytest.fixture
def make(store):
    running = []

    def factory(*, classifier=None, redactor=None, mode="enforce", **options):
        service = eb.ExtensionCheckService(store, mode=mode, classifier=classifier or FakeClassifier(),
                                           redactor=redactor or FakeRedactor())
        r = Running(eb.ExtensionBridge(store, extension_ids=[EXT_ID], service=service, **options))
        running.append(r)
        return r

    yield factory
    for r in running:
        r.close()


@pytest.fixture(scope="module")
def real_service_factory():
    """One real classifier/redactor pair for the module (spawn start-up is slow)."""
    created = []

    def factory(store, mode="enforce"):
        service = eb.ExtensionCheckService(store, mode=mode)
        created.append(service)
        # Warm up the spawned workers; first start can exceed the 1 s budget on CI.
        for _ in range(3):
            if service.classifier.classify("warm up") is O.CLEAR:
                break
        # Without PR #2 the POSIX worker can misreport clean text as ERROR; the
        # bridge then fails closed (tested above with fakes) and verdicts below
        # would be meaningless, so skip with a pointer.
        if classifier_race_unfixed():
            pytest.skip("classifier subprocess misreports ERROR on POSIX until PR #2 is merged")
        return service

    yield factory
    for s in created:
        s.close()


# ---------------------------------------------------------------- identity

def test_manifest_key_gives_stable_extension_id():
    manifest = json.loads((Path(eb.__file__).parent / "extension" / "manifest.json").read_text(encoding="utf-8"))
    assert EXT_ID == eb.extension_id_from_key(manifest["key"])
    assert len(EXT_ID) == 32 and set(EXT_ID) <= set("abcdefghijklmnop")


def test_bridge_requires_valid_extension_id(store):
    for bad in ([], ["not-an-id"], ["A" * 32]):
        with pytest.raises(ValueError):
            eb.ExtensionBridge(store, extension_ids=bad, service=eb.ExtensionCheckService(
                store, classifier=FakeClassifier(), redactor=FakeRedactor()))


def test_binds_loopback_only(make):
    r = make()
    assert r.bridge.server_address[0] == "127.0.0.1"


# ---------------------------------------------------------------- host / origin

@pytest.mark.parametrize("host", ["localhost:{port}", "evil.example:{port}", "127.0.0.1", "127.0.0.1:1"])
def test_rejects_foreign_host_header(make, host):
    r = make()
    status, body, _ = r.request("POST", "/v1/ping", {}, host=host.format(port=r.bridge.server_port))
    assert status == 421


@pytest.mark.parametrize("origin", [None, "null", "https://chatgpt.com", "http://127.0.0.1",
                                    "chrome-extension://" + "a" * 32, ORIGIN + "/"])
def test_rejects_any_other_origin(make, origin):
    r = make()
    for method, path, body in (("GET", "/v1/ping", None), ("POST", "/v1/ping", {}), ("POST", "/v1/pair", {"code": r.code})):
        status, payload, headers = r.request(method, path, body, origin=origin)
        assert status == 403 and payload == {"error": "origin"}
        assert not any(k.lower().startswith("access-control-") for k in headers)
    # The wrong-origin pair attempt did not consume or burn the code.
    assert r.pair()["token"]


def test_never_grants_cors(make):
    r = make()
    status, _, headers = r.request("OPTIONS", "/v1/check", origin=ORIGIN,
                                   headers={"Access-Control-Request-Method": "POST"})
    assert status == 405
    status, _, headers2 = r.request("POST", "/v1/ping", {})
    assert status == 200
    assert r.request("GET", "/v1/ping")[0] == 405
    for h in (headers, headers2):
        assert not any(k.lower().startswith("access-control-") for k in h)


# ---------------------------------------------------------------- pairing

def test_pairing_code_is_single_use_and_normalized(make):
    r = make()
    status, body, _ = r.request("POST", "/v1/pair", {"code": r.code.lower().replace("-", " ")})
    assert status == 200 and body["token"].startswith(body["install_id"] + ".")
    assert body["scope_id"]["chatgpt"] == stable_scope(eb.ADAPTER, f"extension-install:{body['install_id']}", "chatgpt")
    status, body, _ = r.request("POST", "/v1/pair", {"code": r.code})
    assert status == 403 and "配对码" in body["reason"]


def test_pairing_code_burns_after_wrong_attempts(make):
    r = make()
    for _ in range(eb.PAIRING_ATTEMPTS):
        status, _, _ = r.request("POST", "/v1/pair", {"code": "AAAA-AAAA"})
        assert status == 403
    status, _, _ = r.request("POST", "/v1/pair", {"code": r.code})
    assert status == 403


def test_pairing_code_expires(store):
    now = [1000.0]
    service = eb.ExtensionCheckService(store, classifier=FakeClassifier(), redactor=FakeRedactor())
    r = Running(eb.ExtensionBridge(store, extension_ids=[EXT_ID], service=service, clock=lambda: now[0], pairing_ttl=60))
    try:
        now[0] += 61
        status, _, _ = r.request("POST", "/v1/pair", {"code": r.code})
        assert status == 403
    finally:
        r.close()


def test_pairing_rejects_non_string_code(make):
    r = make()
    for code in (None, 12345678, ["x"], "A" * 40):
        status, _, _ = r.request("POST", "/v1/pair", {"code": code})
        assert status == 403


# ---------------------------------------------------------------- bearer auth

def test_check_requires_paired_token(make):
    r = make()
    token = r.pair()["token"]
    for bad in (None, "", "garbage", token[:-1] + ("A" if token[-1] != "A" else "B"),
                "0" * 16 + "." + "A" * 43):
        status, body, _ = r.check(bad, text="你好")
        assert status == 401 and "配对" in body["reason"]
    status, body, _ = r.check(token, text="你好")
    assert status == 200 and body["verdict"] == "allow"


def test_unpair_revokes_token(make):
    r = make()
    token = r.pair()["token"]
    status, _, _ = r.request("POST", "/v1/unpair", {}, token=token)
    assert status == 200
    status, _, _ = r.check(token, text="你好")
    assert status == 401


def test_status_reports_mode_only_when_paired(make):
    r = make(mode="warn")
    status, _, _ = r.request("POST", "/v1/status", {})
    assert status == 401
    token = r.pair()["token"]
    status, body, _ = r.request("POST", "/v1/status", {}, token=token)
    assert status == 200 and body["mode"] == "warn" and body["max_text"] == eb.MAX_TEXT


def test_state_file_keeps_only_token_hashes(store, tmp_path):
    state = tmp_path / "pairing.json"
    service = eb.ExtensionCheckService(store, classifier=FakeClassifier(), redactor=FakeRedactor())
    r = Running(eb.ExtensionBridge(store, extension_ids=[EXT_ID], service=service, state_path=state))
    try:
        token = r.pair()["token"]
    finally:
        r.close()
    raw = state.read_text(encoding="utf-8")
    assert token not in raw and token.split(".")[1] not in raw
    if os.name == "posix":
        assert stat.S_IMODE(state.stat().st_mode) == 0o600
    service = eb.ExtensionCheckService(store, classifier=FakeClassifier(), redactor=FakeRedactor())
    r2 = Running(eb.ExtensionBridge(store, extension_ids=[EXT_ID], service=service, state_path=state))
    try:
        status, body, _ = r2.check(token, text="你好")
        assert status == 200 and body["verdict"] == "allow"
    finally:
        r2.close()


# ---------------------------------------------------------------- caps

def test_body_and_text_caps(make):
    r = make()
    token = r.pair()["token"]
    status, body, _ = r.request("POST", "/v1/check", raw=b"{" + b" " * eb.MAX_BODY + b"}", token=token,
                                headers={"Content-Type": "application/json"})
    assert status == 413
    status, body, _ = r.check(token, text="字" * (eb.MAX_TEXT + 1))
    assert status == 200 and body["verdict"] == "block" and body["category"] == "too_long"
    status, body, _ = r.check(token, kind="file", filename="big.txt", size=eb.MAX_FILE + 1, content_b64="")
    assert status == 200 and body["category"] == "too_large"


def test_rejects_chunked_and_non_json(make):
    r = make()
    token = r.pair()["token"]
    status, _, _ = r.request("POST", "/v1/check", raw=b"5\r\nhello\r\n0\r\n\r\n", token=token,
                             headers={"Content-Type": "application/json", "Transfer-Encoding": "chunked"})
    assert status == 411
    status, _, _ = r.request("POST", "/v1/check", raw=b"text=hi", token=token,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 415
    status, _, _ = r.request("POST", "/v1/check", raw=b"[1,2]", token=token,
                             headers={"Content-Type": "application/json"})
    assert status == 400


@pytest.mark.parametrize("payload", [{"site": "example.com"}, {"kind": "screenshot"}, {"text": ""},
                                     {"text": 123}, {"kind": "file", "filename": "", "content_b64": "AA=="},
                                     {"kind": "file", "filename": "a.txt", "content_b64": "AA==", "size": True}])
def test_invalid_requests_are_blocked(make, payload):
    r = make()
    token = r.pair()["token"]
    payload = {"text": "你好", **payload}
    status, body, _ = r.check(token, **payload)
    assert status == 400 and body["verdict"] == "block"


def test_rate_limit_per_install(make):
    r = make(rate_limit=3)
    token = r.pair()["token"]
    for _ in range(3):
        assert r.check(token, text="你好")[0] == 200
    status, body, _ = r.check(token, text="你好")
    assert status == 429 and body["verdict"] == "block" and body["category"] == "rate_limited"


# ---------------------------------------------------------------- fail closed

@pytest.mark.parametrize("classifier", [FakeClassifier(raises=True), FakeClassifier(O.UNAVAILABLE),
                                        FakeClassifier(O.TIMEOUT), FakeClassifier(O.ERROR),
                                        FakeClassifier("clear")])
def test_classifier_failure_blocks(make, store, classifier):
    r = make(classifier=classifier)
    token = r.pair()["token"]
    status, body, _ = r.check(token, text="你好")
    assert status == 200 and body["verdict"] == "block" and body["category"] == "check_unavailable"
    assert store.query_rejection_diagnostics(limit=1)


def test_transient_error_is_retried_once(make):
    class Flaky(FakeClassifier):
        def _run(self, *_):
            self.calls += 1
            return O.ERROR if self.calls == 1 else O.CLEAR
        classify = _run
    flaky = Flaky()
    r = make(classifier=flaky)
    token = r.pair()["token"]
    status, body, _ = r.check(token, text="你好")
    assert body["verdict"] == "allow" and flaky.calls == 2


def test_store_failure_blocks(make, store):
    r = make()
    token = r.pair()["token"]
    with sqlite3.connect(store.path) as con:
        con.execute("UPDATE schema_meta SET version=99")
    status, body, _ = r.check(token, text="你好")
    assert status == 200 and body["verdict"] == "block" and body["category"] == "check_unavailable"


def test_warn_mode_keeps_verdict_but_marks_mode(make):
    r = make(classifier=FakeClassifier(O.PYTHON_FUNCTION_SOURCE), mode="warn")
    token = r.pair()["token"]
    status, body, _ = r.check(token, text="def f():\n    return 1\n")
    assert body["verdict"] == "block" and body["mode"] == "warn"


def test_invalid_mode_rejected(store):
    with pytest.raises(ValueError):
        eb.ExtensionCheckService(store, mode="off", classifier=FakeClassifier(), redactor=FakeRedactor())


# ---------------------------------------------------------------- real classifier and audit

def _db_bytes(store):
    data = b""
    for suffix in ("", "-wal"):
        p = Path(str(store.path) + suffix)
        if p.exists():
            data += p.read_bytes()
    return data


def test_real_classifier_verdicts_and_audit(store, real_service_factory):
    service = real_service_factory(store)
    r = Running(eb.ExtensionBridge(store, extension_ids=[EXT_ID], service=service))
    try:
        paired = r.pair()
        token, install = paired["token"], paired["install_id"]

        status, body, _ = r.check(token, kind="paste", text="帮我把这段会议纪要改得更正式一些。")
        assert body["verdict"] == "allow", body
        rows = store.audit_for_request(body["request_id"])
        assert [row["action"] for row in rows] == ["DECIDED", "EXECUTION_CLAIMED", "UNKNOWN"]
        assert rows[-1]["details"] == {"status": "handed_to_browser"}
        ctx = rows[0]["details"]["audit_context"]
        assert ctx["adapter_id"] == eb.ADAPTER and ctx["principal_id"] == f"extension-install:{install}"
        assert ctx["scope_id"] == paired["scope_id"]["chatgpt"]
        assert rows[0]["details"]["extension"] == {"site": "chatgpt", "kind": "paste", "length": len(
            "帮我把这段会议纪要改得更正式一些。".encode("utf-8")), "mode": "enforce", "verdict": "allow"}

        status, body, _ = r.check(token, text=f"部署用这个令牌 {GITHUB_PAT} 就行")
        assert body["verdict"] == "redact" and body["category"] == "github_pat", body
        assert GITHUB_PAT not in body["redacted"] and "[GITHUB TOKEN REDACTED]" in body["redacted"]
        assert "GitHub 令牌" in body["reason"]
        assert store.get_request(body["request_id"])["state"] == "BLOCKED"

        status, body, _ = r.check(token, site="deepseek", text="手机号：13800138000")
        assert body["verdict"] == "redact" and body["redacted"] == "手机号：[PHONE REDACTED]"

        status, body, _ = r.check(token, text="def leak():\n    return 'internal'\n")
        assert body["verdict"] == "block" and body["category"] == "python_function_source"

        csv = "name,phone\n张三,13800138000\n".encode("utf-8")
        status, body, _ = r.check(token, kind="file", site="kimi", filename="contacts.csv",
                                  content_b64=base64.b64encode(csv).decode(), size=len(csv))
        assert body["verdict"] == "block" and body["category"] == "contact_phone" and "上传文件" in body["reason"]

        txt = "周报：本周完成登录页改版。\n".encode("utf-8")
        status, body, _ = r.check(token, kind="file", site="doubao", filename="weekly.txt",
                                  content_b64=base64.b64encode(txt).decode(), size=len(txt))
        assert body["verdict"] == "allow"

        status, body, _ = r.check(token, kind="file", filename="report.pdf", content_b64="JVBERi0=", size=5)
        assert body["verdict"] == "block" and body["category"] == "unsupported_file"

        # Raw content never reaches the audit database.
        blob = _db_bytes(store)
        for secret in (GITHUB_PAT.encode(), b"13800138000", "会议纪要".encode("utf-8"), b"internal"):
            assert secret not in blob
    finally:
        r.close()


def test_real_classifier_warn_mode(store, real_service_factory):
    service = real_service_factory(store, mode="warn")
    r = Running(eb.ExtensionBridge(store, extension_ids=[EXT_ID], service=service))
    try:
        token = r.pair()["token"]
        status, body, _ = r.check(token, text="ai360-synthetic-restricted 内部资料")
        assert body["verdict"] == "block" and body["mode"] == "warn" and body["category"] == "synthetic_restricted"
        assert store.get_request(body["request_id"])["state"] == "BLOCKED"
    finally:
        r.close()


# ---------------------------------------------------------------- extension package sanity

def test_extension_package_consistency():
    root = Path(eb.__file__).parent / "extension"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["host_permissions"] == ["http://127.0.0.1/*"]
    assert set(manifest["permissions"]) <= {"storage", "activeTab"}
    assert "script-src 'self'" in manifest["content_security_policy"]["extension_pages"]
    config = (root / "config.js").read_text(encoding="utf-8")
    import re
    ids = set(re.findall(r"id: '([a-z-]+)'", config))
    assert ids == set(eb.SITES)
    hosts = set(re.findall(r"'([a-z0-9.-]+\.(?:com|cn))'", config))
    matches = {m.split("//")[1].rstrip("/*") for m in manifest["content_scripts"][0]["matches"]}
    assert hosts == matches
    for path in root.glob("*.js"):
        source = path.read_text(encoding="utf-8")
        # No remote code: no network origin other than the loopback bridge, no eval.
        assert not re.search(r"https?://(?!127\.0\.0\.1)", source), path.name
        assert not re.search(r"\beval\(|new Function|\.innerHTML\s*=|insertAdjacentHTML|importScripts\(['\"]https?", source), path.name
    for page in ("options.html", "popup.html"):
        html = (root / page).read_text(encoding="utf-8")
        assert "<script>" not in html and "http" not in html
