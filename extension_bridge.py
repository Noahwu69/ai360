"""Loopback-only bridge between the ai360 browser extension prototype and the local DLP.

What this is: a small HTTP service on 127.0.0.1 that the Manifest V3 extension
(``extension/``) asks before a paste, a file attach or a send on an allow-listed
GenAI site.  It reuses the existing bounded classifier (``TextClassifier``), the
redaction scanner (``BoundedRedactor``), the submission policy
(``evaluate_submission_policy``) and the V3 audit path
(``register_and_claim_operation``).  No detection rule lives in this file.

What this is not: endpoint control.  An employee can disable an unmanaged
extension, use another browser or a phone.  See ``docs/browser-extension.md``.

Security properties (each is covered by ``tests/test_extension_bridge.py``):

* binds 127.0.0.1 only and rejects any Host header other than ``127.0.0.1:<port>``
  (DNS rebinding);
* every request must carry ``Origin: chrome-extension://<configured id>``; no
  ``Access-Control-Allow-*`` header is ever sent, so ordinary web pages can
  neither read responses nor pass the Origin check;
* pairing uses a one-time code printed on the local console; it expires, is
  single use and is burned after a few wrong attempts.  Pairing returns a
  per-install bearer token; only its SHA-256 is kept;
* request bodies, text length, file size and per-install request rate are capped;
* any internal failure answers ``block`` (fail closed).  ``--mode warn`` keeps
  the verdict but lets the extension offer "continue anyway" for demos.
* raw text is never written to the audit store or logs; the operation
  fingerprint uses an HMAC with a per-process key instead of a bare hash, so a
  short value such as a phone number cannot be recovered by brute force.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from m1_browser_lab import evaluate_submission_policy, is_restricted_classification
from m1_text_classification import ClassificationOutcome, TextClassifier
from m2_csv_attachment import parse_csv_attachment
from m2_submission_feedback import MESSAGES
from m2_text_attachment import parse_attachment
from m2_text_redaction import BoundedRedactor
from m2_tsv_attachment import parse_tsv_attachment
from operation_identity import TrustedOperationContext, _register_issued, fingerprint, stable_scope
from security_decision_service import evaluate_security_request
from sqlite_store import SQLiteSecurityStore

ADAPTER = "m3-browser-extension"
DEFAULT_PORT = 47360
MODES = frozenset(("enforce", "warn"))
KINDS = {"paste": "extension_paste", "send": "extension_send", "file": "extension_file"}
# Site identifiers shared with extension/config.js.  The bridge refuses others so
# an audit row always names a site the administrator allow-listed.
SITES = frozenset(("chatgpt", "deepseek", "kimi", "tongyi", "doubao", "yiyan"))
MAX_BODY = 16384
MAX_TEXT = 2048          # TextClassifier.classify contract
MAX_FILE = 8192          # attachment parser / classify_csv contract
MAX_INSTALLS = 16
PAIRING_TTL = 600
PAIRING_ATTEMPTS = 5
RATE_WINDOW = 60.0
RATE_LIMIT = 60
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_EXTENSION_ID = re.compile(r"[a-p]{32}\Z")
_TOKEN = re.compile(r"([0-9a-f]{16})\.[A-Za-z0-9_-]{43}\Z")

# Chinese labels for categories the existing classifier already reports.  These
# are UI copy, not rules; unknown future categories fall back to a generic label.
_LABELS = {
    "pkcs8_private_key": "私钥", "rsa_private_key": "RSA 私钥", "ec_private_key": "EC 私钥",
    "openssh_private_key": "OpenSSH 私钥", "github_pat": "GitHub 令牌",
    "github_fine_grained_pat": "GitHub 细粒度令牌", "github_oauth_token": "GitHub OAuth 令牌",
    "github_app_user_token": "GitHub 应用用户令牌", "github_refresh_token": "GitHub 刷新令牌",
    "github_app_installation_token": "GitHub 应用安装令牌", "contact_phone": "手机号",
    "contact_email": "邮箱地址", "resident_id_field": "身份证号",
    "python_function_source": "Python 源代码", "synthetic_restricted": "受限标记内容",
    "cloud_api_key": "云平台或 AI 服务密钥",
}
_ACTIONS = {"paste": "粘贴", "send": "发送", "file": "上传文件"}


def label_for(category):
    label = _LABELS.get(category, "受限内容")
    # 中英混排：西文开头的标签与前面的“检测到”之间留一个空格。
    return " " + label if label[0].isascii() else label


def extension_id_from_key(public_key_b64):
    """Chromium's ID for an extension whose manifest carries this ``key``."""
    der = base64.b64decode(public_key_b64, validate=True)
    return "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(der).hexdigest()[:32])


def manifest_extension_id(manifest_path=None):
    path = Path(manifest_path) if manifest_path else Path(__file__).resolve().parent / "extension" / "manifest.json"
    return extension_id_from_key(json.loads(path.read_text(encoding="utf-8"))["key"])


def _normalize_code(value):
    if type(value) is not str or len(value) > 32:
        return None
    return re.sub(r"[\s-]", "", value).upper()


class _Pairing:
    """One-time pairing code and the SHA-256 of every issued install token."""

    def __init__(self, *, clock=time.monotonic, ttl=PAIRING_TTL, state_path=None):
        self._clock = clock
        self._ttl = ttl
        self._lock = threading.Lock()
        self._state_path = Path(state_path) if state_path else None
        self._installs = {}
        self._code = None
        self._code_expires = 0.0
        self._attempts = 0
        if self._state_path is not None and self._state_path.exists():
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            installs = data.get("installs") if type(data) is dict and data.get("version") == 1 else None
            if type(installs) is not dict or len(installs) > MAX_INSTALLS or any(
                    not re.fullmatch(r"[0-9a-f]{16}", k) or type(v) is not str or not re.fullmatch(r"[0-9a-f]{64}", v)
                    for k, v in installs.items()):
                raise ValueError("invalid pairing state file")
            self._installs = dict(installs)

    def new_code(self):
        raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
        with self._lock:
            self._code, self._code_expires, self._attempts = raw, self._clock() + self._ttl, 0
        return f"{raw[:4]}-{raw[4:]}"

    def redeem(self, code):
        """Return a fresh token or None.  The code dies on success, expiry or too many misses."""
        given = _normalize_code(code)
        with self._lock:
            if self._code is None or self._clock() >= self._code_expires:
                self._code = None
                return None
            if given is None or not hmac.compare_digest(given.encode(), self._code.encode()):
                self._attempts += 1
                if self._attempts >= PAIRING_ATTEMPTS:
                    self._code = None
                return None
            self._code = None
            if len(self._installs) >= MAX_INSTALLS:
                return None
            install = secrets.token_hex(8)
            token = f"{install}.{secrets.token_urlsafe(32)}"
            self._installs[install] = hashlib.sha256(token.encode()).hexdigest()
            self._save()
            return install, token

    def check(self, token):
        match = _TOKEN.fullmatch(token) if type(token) is str else None
        if match is None:
            return None
        with self._lock:
            stored = self._installs.get(match.group(1))
        if stored is None or not hmac.compare_digest(stored, hashlib.sha256(token.encode()).hexdigest()):
            return None
        return match.group(1)

    def revoke(self, install):
        with self._lock:
            removed = self._installs.pop(install, None) is not None
            if removed:
                self._save()
            return removed

    def _save(self):
        if self._state_path is None:
            return
        tmp = self._state_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "installs": self._installs}, handle)
        os.replace(tmp, self._state_path)


class ExtensionCheckService:
    """Classify, decide and audit one extension event, reusing the M1/M2 pieces."""

    def __init__(self, store, *, mode="enforce", classifier=None, redactor=None,
                 evaluate=evaluate_security_request, lock_timeout=3.0):
        if mode not in MODES:
            raise ValueError("invalid mode")
        if not store.path.is_file():
            raise ValueError("initialize the security store first")
        store.get_request("__schema_healthcheck__")
        self.store = store
        self.mode = mode
        self.evaluate = evaluate
        self.classifier = classifier if classifier is not None else TextClassifier()
        self.redactor = redactor if redactor is not None else BoundedRedactor()
        self.issuer = object()
        self._digest_key = secrets.token_bytes(32)
        # The classifier admits one job at a time; serialize instead of failing.
        self._lock = threading.Lock()
        self._lock_timeout = lock_timeout

    def close(self):
        self.classifier.close()
        self.redactor.close()

    def _reply(self, verdict, kind, *, category=None, reason=None, redacted=None, count=0, request=None):
        if reason is None:
            action = _ACTIONS[kind]
            if verdict == "allow":
                reason = f"未发现受限内容，可以{action}。"
            elif verdict == "redact":
                reason = f"检测到{label_for(category)}（{count} 处），已拦下本次{action}。可改用脱敏版本。"
            else:
                reason = f"检测到{label_for(category)}，已阻止本次{action}，内容未离开本机。"
        body = {"verdict": verdict, "mode": self.mode, "category": category, "reason": reason}
        if redacted is not None:
            body["redacted"] = redacted
            body["count"] = count
        if request is not None:
            body["request_id"] = request
        return body

    def _unavailable(self, kind, code="CLASSIFICATION_ERROR"):
        try:
            self.store.record_rejection_diagnostic(code)
        except Exception:
            pass
        return self._reply("block", kind, category="check_unavailable",
                           reason=MESSAGES["check_unavailable"] + "（本机检测服务异常，已按失败即阻止处理）")

    def check(self, install, site, kind, *, text=None, filename=None, content_b64=None, size=None):
        if site not in SITES or kind not in KINDS:
            raise ValueError("invalid site or kind")
        if kind == "file":
            return self._check_file(install, site, filename, content_b64, size)
        if type(text) is not str or not text.strip():
            raise ValueError("invalid text")
        if len(text) > MAX_TEXT:
            return self._reply("block", kind, category="too_long",
                               reason=f"内容超过本机检测上限（{MAX_TEXT} 字符），无法检查，已阻止。请分段或改用受管页面。")
        try:
            text.encode("utf-8")
        except UnicodeError:
            raise ValueError("invalid text") from None
        if not self._lock.acquire(timeout=self._lock_timeout):
            return self._unavailable(kind, "CLASSIFICATION_UNAVAILABLE")
        try:
            outcome = self._classify(lambda: self.classifier.classify(text))
            if outcome is None:
                return self._unavailable(kind)
            category = self._category(outcome)
            candidate = None
            if category is not None:
                for attempt in (1, 2):
                    scanned = self.redactor.classify(text)
                    if type(scanned) is tuple:
                        candidate, count = scanned
                        break
                    if scanned is not ClassificationOutcome.ERROR:
                        break  # not redactable: the verdict stays "block"
        finally:
            self._lock.release()
        return self._decide(install, site, kind, outcome, category, text.encode("utf-8"),
                            candidate=candidate, count=count if candidate is not None else 0)

    def _check_file(self, install, site, filename, content_b64, size=None):
        if (type(filename) is not str or not 1 <= len(filename) <= 128 or type(content_b64) is not str
                or (size is not None and (type(size) is not int or size < 0))):
            raise ValueError("invalid file")
        # The extension reports the real size and omits the content of an oversized file.
        if (size is not None and size > MAX_FILE) or len(content_b64) > (MAX_FILE + 2) // 3 * 4:
            return self._reply("block", "file", category="too_large",
                               reason=f"文件超过本机检测上限（{MAX_FILE} 字节），无法检查，已阻止上传。")
        lower = filename.lower()
        try:
            if lower.endswith(".txt"):
                attachment = parse_attachment(filename, content_b64)
                run = lambda: self.classifier.classify(attachment.text)
            elif lower.endswith(".csv"):
                attachment = parse_csv_attachment(filename, content_b64)
                run = lambda: self.classifier.classify_csv(attachment.filename, attachment.raw)
            elif lower.endswith(".tsv"):
                attachment = parse_tsv_attachment(filename, content_b64)
                run = lambda: self.classifier.classify_tsv(attachment.filename, attachment.raw)
            else:
                return self._reply("block", "file", category="unsupported_file",
                                   reason="原型只能检查 UTF-8 的 .txt / .csv / .tsv 文件；其他类型无法检查，已阻止上传。")
        except (ValueError, TypeError, UnicodeError, binascii.Error):
            return self._reply("block", "file", category="unsupported_file",
                               reason="文件格式不符合检测要求（需 UTF-8、无 BOM、不超过 8192 字节），无法检查，已阻止上传。")
        if not self._lock.acquire(timeout=self._lock_timeout):
            return self._unavailable("file", "CLASSIFICATION_UNAVAILABLE")
        try:
            outcome = self._classify(run)
        finally:
            self._lock.release()
        if outcome is None:
            return self._unavailable("file")
        return self._decide(install, site, "file", outcome, self._category(outcome), attachment.raw)

    @staticmethod
    def _classify(run):
        # One retry for a transient ERROR only (on POSIX the spawned worker can be
        # misreported before it is reaped; see PR #2).  A second failure, a
        # timeout or an unavailable classifier is final: the caller blocks.
        for attempt in (1, 2):
            try:
                outcome = run()
            except Exception:
                return None
            if not isinstance(outcome, ClassificationOutcome):
                return None
            if outcome is ClassificationOutcome.CLEAR or is_restricted_classification(outcome):
                return outcome
            if outcome is not ClassificationOutcome.ERROR:
                return None
        return None

    @staticmethod
    def _category(outcome):
        if outcome is ClassificationOutcome.CLEAR:
            return None
        if outcome is ClassificationOutcome.RESTRICTED:
            return "synthetic_restricted"
        return outcome.value

    def _decide(self, install, site, kind, outcome, category, raw, *, candidate=None, count=0):
        principal = f"extension-install:{install}"
        tool = KINDS[kind]
        operation = secrets.token_hex(16)
        request = f"ext:{operation}"
        restricted = category is not None
        try:
            decision = evaluate_submission_policy(self.evaluate, principal, tool, site, "allow", restricted=restricted)
            keyed = hmac.new(self._digest_key, raw, hashlib.sha256).hexdigest()
            binding = _register_issued(TrustedOperationContext(
                stable_scope(ADAPTER, principal, site), operation, tool,
                fingerprint(tool, json.dumps([site, keyed, len(raw)], separators=(",", ":"))),
                principal, ADAPTER, site, self.issuer))
            verdict = "allow" if decision.decision == "allow" else ("redact" if candidate is not None else "block")
            details = decision.to_audit_dict()
            details["classification"] = ({"category": "unmatched", "level": "unclassified"} if category is None
                                         else {"category": category, "level": "strictly_restricted"})
            details["extension"] = {"site": site, "kind": kind, "length": len(raw), "mode": self.mode,
                                    "verdict": verdict}
            state = self.store.register_and_claim_operation(
                request, {"destination": site}, decision.decision, binding, decision_details=details)
            if state == "CLAIMED":
                # ai360 does not see whether the page really sends; record that honestly.
                self.store.finalize_execution(request, "UNKNOWN", {"status": "handed_to_browser"})
            elif state != "BLOCKED":
                return self._unavailable(kind, "DECISION_ERROR")
        except Exception:
            return self._unavailable(kind, "DECISION_ERROR")
        if verdict == "allow":
            return self._reply("allow", kind, request=request)
        return self._reply(verdict, kind, category=category, redacted=candidate, count=count, request=request)


class ExtensionBridge(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, store, *, extension_ids, port=0, mode="enforce", state_path=None,
                 clock=time.monotonic, service=None, rate_limit=RATE_LIMIT, pairing_ttl=PAIRING_TTL):
        ids = frozenset(extension_ids)
        if not ids or any(type(i) is not str or not _EXTENSION_ID.fullmatch(i) for i in ids):
            raise ValueError("a valid Chromium extension ID is required")
        self.origins = frozenset(f"chrome-extension://{i}" for i in ids)
        self.clock = clock
        self.pairing = _Pairing(clock=clock, ttl=pairing_ttl, state_path=state_path)
        self.service = service if service is not None else ExtensionCheckService(store, mode=mode)
        self.rate_limit = rate_limit
        self._rate = collections.defaultdict(collections.deque)
        self._rate_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(8)
        try:
            super().__init__(("127.0.0.1", port), _BridgeHandler)
        except Exception:
            self.service.close()
            raise
        self.host = f"127.0.0.1:{self.server_port}"

    def server_close(self):
        try:
            super().server_close()
        finally:
            self.service.close()

    def handle_error(self, request, client_address):
        return  # never print request buffers

    def allow_rate(self, install):
        now = self.clock()
        with self._rate_lock:
            window = self._rate[install]
            while window and window[0] <= now - RATE_WINDOW:
                window.popleft()
            if len(window) >= self.rate_limit:
                return False
            window.append(now)
            return True


class _BridgeHandler(BaseHTTPRequestHandler):
    server_version = "ai360-extension-bridge/1"
    sys_version = ""
    timeout = 5

    def log_message(self, *_):
        return

    def _send(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _gate(self):
        """Host and Origin checks for every route; returns False after answering."""
        if self.headers.get("Host") != self.server.host:
            self._send(421, {"error": "host"})
            return False
        if self.headers.get("Origin") not in self.server.origins:
            self._send(403, {"error": "origin"})
            return False
        return True

    def _install(self):
        auth = self.headers.get("Authorization", "")
        install = self.server.pairing.check(auth[7:]) if auth.startswith("Bearer ") else None
        if install is None:
            self._send(401, {"error": "unpaired", "reason": "扩展尚未与本机 ai360 配对，或配对已失效。"})
        return install

    def _body(self):
        if self.headers.get("Transfer-Encoding") is not None:
            self._send(411, {"error": "length"})
            return None
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            self._send(415, {"error": "type"})
            return None
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send(411, {"error": "length"})
            return None
        if not 0 < length <= MAX_BODY:
            self._send(413, {"error": "too_large", "reason": "请求过大，已阻止。"})
            return None
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeError, OSError):
            self._send(400, {"error": "json"})
            return None
        if type(payload) is not dict:
            self._send(400, {"error": "json"})
            return None
        return payload

    def do_OPTIONS(self):
        # No CORS preflight is ever granted: the extension's service worker
        # reaches 127.0.0.1 through host_permissions, web pages cannot.
        self._send(405, {"error": "method"})

    def do_GET(self):
        # Chromium omits Origin on some extension GETs; every route is POST so the
        # Origin check always has a header to verify.
        if not self._gate():
            return
        self._send(405, {"error": "method"})

    def do_POST(self):
        if not self._gate():
            return
        if not self.server._slots.acquire(blocking=False):
            self._send(503, {"error": "busy"})
            return
        try:
            self._post()
        finally:
            self.server._slots.release()

    def _post(self):
        if self.path == "/v1/ping":
            self._send(200, {"service": "ai360-extension-bridge", "version": 1})
        elif self.path == "/v1/status":
            if self._install() is not None:
                self._send(200, {"paired": True, "mode": self.server.service.mode,
                                 "sites": sorted(SITES), "max_text": MAX_TEXT, "max_file": MAX_FILE})
        elif self.path == "/v1/pair":
            payload = self._body()
            if payload is None:
                return
            issued = self.server.pairing.redeem(payload.get("code"))
            if issued is None:
                self._send(403, {"error": "pairing", "reason": "配对码无效、已过期或已使用。请在本机重新启动 ai360 桥接服务获取新配对码。"})
                return
            install, token = issued
            self._send(200, {"install_id": install, "token": token, "mode": self.server.service.mode,
                             "scope_id": {site: stable_scope(ADAPTER, f"extension-install:{install}", site)
                                          for site in sorted(SITES)}})
        elif self.path == "/v1/unpair":
            install = self._install()
            if install is not None:
                self.server.pairing.revoke(install)
                self._send(200, {"unpaired": True})
        elif self.path == "/v1/check":
            install = self._install()
            if install is None:
                return
            if not self.server.allow_rate(install):
                self._send(429, {"verdict": "block", "mode": self.server.service.mode, "category": "rate_limited",
                                 "reason": "检查请求过于频繁，已暂时阻止，请稍后再试。"})
                return
            payload = self._body()
            if payload is None:
                return
            try:
                result = self.server.service.check(
                    install, payload.get("site"), payload.get("kind"), text=payload.get("text"),
                    filename=payload.get("filename"), content_b64=payload.get("content_b64"),
                    size=payload.get("size"))
            except ValueError:
                self._send(400, {"verdict": "block", "mode": self.server.service.mode, "category": "invalid_request",
                                 "reason": MESSAGES["invalid_request"]})
                return
            except Exception:
                self._send(500, self.server.service._unavailable(payload.get("kind") if payload.get("kind") in KINDS else "send"))
                return
            self._send(200, result)
        else:
            self._send(404, {"error": "route"})


def main(argv=None):
    parser = argparse.ArgumentParser(description="ai360 浏览器扩展本机桥接服务（原型，仅监听 127.0.0.1）")
    parser.add_argument("--store", required=True, help="SQLite 审计库路径（不存在则初始化）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--mode", choices=sorted(MODES), default="enforce",
                        help="enforce=命中即阻止（默认）；warn=演示模式，命中后允许用户自行继续")
    parser.add_argument("--extension-id", action="append",
                        help="允许的扩展 ID，可重复；默认取 extension/manifest.json 中 key 对应的 ID")
    parser.add_argument("--state", help="保存配对令牌哈希的文件（权限 0600）；不给则重启后需重新配对")
    args = parser.parse_args(argv)
    store = SQLiteSecurityStore(Path(args.store))
    if not store.path.exists():
        store.initialize()
    ids = args.extension_id or [manifest_extension_id()]
    with ExtensionBridge(store, extension_ids=ids, port=args.port, mode=args.mode, state_path=args.state) as bridge:
        code = bridge.pairing.new_code()
        print(f"ai360 扩展桥接已启动：http://{bridge.host}  模式：{args.mode}", flush=True)
        print(f"允许的扩展 ID：{', '.join(sorted(ids))}", flush=True)
        print(f"一次性配对码（{PAIRING_TTL // 60} 分钟内有效，仅可使用一次）：{code}", flush=True)
        try:
            bridge.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
