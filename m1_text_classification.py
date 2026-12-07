"""Bounded local classification for the synthetic M1 experiment."""
from __future__ import annotations

import ast
import multiprocessing
from multiprocessing.connection import wait
import re
import threading
import time
import unicodedata
import warnings
from dataclasses import dataclass, field
from enum import Enum

RESTRICTED_MARKER = "ai360-synthetic-restricted"
_REAP_TIMEOUT = 0.25
_PKCS8_BOUNDARIES = {
    f"-----BEGIN {label}-----": f"-----END {label}-----"
    for label in ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY")
}
_PEM_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

# Explicit bounded formats only. The surrounding identifier boundary prevents
# a valid-looking substring inside a longer ASCII token from being classified.
_GITHUB_TOKEN_PATTERNS = (
    (7, re.compile(r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (8, re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{82}(?![A-Za-z0-9_])")),
    (9, re.compile(r"(?<![A-Za-z0-9_])gho_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (10, re.compile(r"(?<![A-Za-z0-9_])ghu_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (11, re.compile(r"(?<![A-Za-z0-9_])ghr_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (14, re.compile(r"(?<![A-Za-z0-9_])ghs_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
)
_BASE64URL_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
_STATELESS_INSTALL_APP = re.compile(r"(?<![A-Za-z0-9_])ghs_[A-Za-z0-9]+_(?=[A-Za-z0-9_-])")
_STATELESS_INSTALL_MIN_LENGTH = len("ghs_") + 36


class ClassificationOutcome(Enum):
    CLEAR = "clear"
    RESTRICTED = "restricted"
    PKCS8_PRIVATE_KEY = "pkcs8_private_key"
    RSA_PRIVATE_KEY = "rsa_private_key"
    EC_PRIVATE_KEY = "ec_private_key"
    OPENSSH_PRIVATE_KEY = "openssh_private_key"
    GITHUB_PAT = "github_pat"
    GITHUB_FINE_GRAINED_PAT = "github_fine_grained_pat"
    GITHUB_OAUTH_TOKEN = "github_oauth_token"
    GITHUB_APP_USER_TOKEN = "github_app_user_token"
    GITHUB_REFRESH_TOKEN = "github_refresh_token"
    GITHUB_APP_INSTALLATION_TOKEN = "github_app_installation_token"
    CONTACT_PHONE = "contact_phone"
    CONTACT_EMAIL = "contact_email"
    RESIDENT_ID_FIELD = "resident_id_field"
    CLOUD_API_KEY = "cloud_api_key"
    PYTHON_FUNCTION_SOURCE = "python_function_source"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    ERROR = "error"
    INDETERMINATE = "indeterminate"


_WORKER_OUTCOMES = {
    1: ClassificationOutcome.CLEAR,
    2: ClassificationOutcome.RESTRICTED,
    3: ClassificationOutcome.PKCS8_PRIVATE_KEY,
    4: ClassificationOutcome.RSA_PRIVATE_KEY,
    5: ClassificationOutcome.EC_PRIVATE_KEY,
    6: ClassificationOutcome.OPENSSH_PRIVATE_KEY,
    7: ClassificationOutcome.GITHUB_PAT,
    8: ClassificationOutcome.GITHUB_FINE_GRAINED_PAT,
    9: ClassificationOutcome.GITHUB_OAUTH_TOKEN,
    10: ClassificationOutcome.GITHUB_APP_USER_TOKEN,
    11: ClassificationOutcome.GITHUB_REFRESH_TOKEN,
    12: ClassificationOutcome.CONTACT_PHONE,
    13: ClassificationOutcome.CONTACT_EMAIL,
    14: ClassificationOutcome.GITHUB_APP_INSTALLATION_TOKEN,
    15: ClassificationOutcome.PYTHON_FUNCTION_SOURCE,
    16: ClassificationOutcome.RESIDENT_ID_FIELD,
    17: ClassificationOutcome.CLOUD_API_KEY,
}


_CONTACT_LINE = re.compile(
    r"[ \t]*(手机号|手机|mobile|phone|邮箱|email|身份证号|居民身份证号)[ \t]*[:：][ \t]*(.*?)[ \t]*\Z",
    re.IGNORECASE | re.ASCII,
)
_CONTACT_PHONE = re.compile(r"1[3-9][0-9]{9}\Z", re.ASCII)
_RESIDENT_ID_VALUE = re.compile(r"[0-9]{17}[0-9Xx]")
_EMAIL_LOCAL = re.compile(r"[A-Za-z0-9._%+\-]+\Z", re.ASCII)
_EMAIL_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_EMAIL_TLD = re.compile(r"[A-Za-z]{2,63}\Z", re.ASCII)


# Free-text contact values (not preceded by a field label). Boundaries keep the
# matches from firing inside longer digit runs, order numbers or identifiers.
_FREE_PHONE = re.compile(
    r"(?<![0-9A-Za-z_.])(?:\+?86[ \t-]?)?(1[3-9][0-9](?:[ \t-]?[0-9]{4}){2})(?![0-9A-Za-z_]|\.[0-9])",
    re.ASCII,
)
_FREE_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}(?![A-Za-z0-9])",
    re.ASCII,
)
_FREE_RESIDENT_ID = re.compile(r"(?<![0-9A-Za-z])[1-9][0-9]{16}[0-9Xx](?![0-9A-Za-z])", re.ASCII)
_RESIDENT_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_RESIDENT_ID_CHECK = "10X98765432"

# Widely used cloud / AI platform credential formats.
_CLOUD_KEY_PATTERNS = (
    # OpenAI project / service-account / admin / legacy keys.
    re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{48}(?![A-Za-z0-9_-])"),
    # Anthropic.
    re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    # AWS access key id (long-term and temporary).
    re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Z0-9])"),
    # Google API key.
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    # Slack bot / user / app tokens.
    re.compile(r"(?<![A-Za-z0-9_-])xox[abprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])"),
)


def is_valid_resident_id(value):
    """GB 11643-1999: 18 characters, real birth date, ISO 7064 MOD 11-2 check digit."""
    if not _RESIDENT_ID_VALUE.fullmatch(value):
        return False
    import datetime
    try:
        birth = datetime.date(int(value[6:10]), int(value[10:12]), int(value[12:14]))
    except ValueError:
        return False
    if birth.year < 1900 or birth > datetime.date.today():
        return False
    total = sum(int(digit) * weight for digit, weight in zip(value[:17], _RESIDENT_ID_WEIGHTS))
    return _RESIDENT_ID_CHECK[total % 11] == value[17].upper()


def cloud_key_spans(text):
    """Return original-text spans of supported cloud / AI platform credentials."""
    spans = {(match.start(), match.end())
             for pattern in _CLOUD_KEY_PATTERNS for match in pattern.finditer(text)}
    # sk-ant-/sk-proj- also satisfy no other pattern, but keep the outermost span only.
    ordered = sorted(spans, key=lambda span: (span[0], -span[1]))
    merged = []
    for start, end in ordered:
        if merged and start < merged[-1][1]:
            continue
        merged.append((start, end))
    return tuple((start, end, ClassificationOutcome.CLOUD_API_KEY) for start, end in merged)


def freeform_contact_spans(text, *, include_resident_id=False):
    """Contact values that appear inside running text without a field label."""
    spans = []
    for match in _FREE_PHONE.finditer(text):
        spans.append((match.start(1), match.end(1), ClassificationOutcome.CONTACT_PHONE))
    for match in _FREE_EMAIL.finditer(text):
        if _contact_email(match.group(0)):
            spans.append((match.start(), match.end(), ClassificationOutcome.CONTACT_EMAIL))
    if include_resident_id:
        for match in _FREE_RESIDENT_ID.finditer(text):
            if is_valid_resident_id(match.group(0)):
                spans.append((match.start(), match.end(), ClassificationOutcome.RESIDENT_ID_FIELD))
    return tuple(spans)


def _contact_email(value):
    if len(value) > 254 or value.count('@') != 1:
        return False
    local, domain = value.split('@')
    if (not 1 <= len(local) <= 64 or not _EMAIL_LOCAL.fullmatch(local) or
            local.startswith('.') or local.endswith('.') or '..' in local):
        return False
    labels = domain.split('.')
    return (len(labels) >= 2 and all(_EMAIL_DOMAIN_LABEL.fullmatch(label) for label in labels)
            and _EMAIL_TLD.fullmatch(labels[-1]) is not None)


def contact_spans(text, *, include_resident_id=False, include_freeform=False):
    """Return supported field-value spans measured in the original text.

    Only LF and CRLF terminate lines; a lone CR invalidates its whole LF line.
    Other Unicode line separators remain in the line and cannot match the grammar.
    """
    spans = []
    offset = 0
    lines = text.split('\n')
    for index, line in enumerate(lines):
        has_lf = index < len(lines) - 1
        raw_length = len(line) + (1 if has_lf else 0)
        if has_lf and line.endswith('\r'):
            line = line[:-1]
        if '\r' not in line:
            match = _CONTACT_LINE.fullmatch(line)
            if match:
                name, value = match.group(1), match.group(2)
                # ASCII lower is only applied to the already matched field name.
                phone = name in ('手机', '手机号') or name.lower() in ('mobile', 'phone')
                email = name == '邮箱' or name.lower() == 'email'
                if phone and _CONTACT_PHONE.fullmatch(value):
                    spans.append((offset + match.start(2), offset + match.end(2),
                                  ClassificationOutcome.CONTACT_PHONE))
                elif email and _contact_email(value):
                    spans.append((offset + match.start(2), offset + match.end(2),
                                  ClassificationOutcome.CONTACT_EMAIL))
                elif (include_resident_id and name in ('身份证号', '居民身份证号')
                      and _RESIDENT_ID_VALUE.fullmatch(value)):
                    spans.append((offset + match.start(2), offset + match.end(2),
                                  ClassificationOutcome.RESIDENT_ID_FIELD))
        offset += raw_length
    if include_freeform:
        labeled = [(start, end) for start, end, _ in spans]
        for span in freeform_contact_spans(text, include_resident_id=include_resident_id):
            if not any(start <= span[0] and span[1] <= end for start, end in labeled):
                spans.append(span)
        spans.sort(key=lambda span: (span[0], span[1]))
    return tuple(spans)


def github_token_spans(text):
    """Return original-text spans and categories for the supported token formats."""
    spans = [(match.start(), match.end(), _WORKER_OUTCOMES[value])
             for value, pattern in _GITHUB_TOKEN_PATTERNS
             for match in pattern.finditer(text)]
    if "ghs_" in text:
        # Scan each segment once, including consecutive candidates within a segment.
        # A third dot and everything after it are outside the matched signature.
        segments = list(_BASE64URL_SEGMENT.finditer(text))
        for header, payload, signature in zip(segments, segments[1:], segments[2:]):
            if (payload.start() != header.end() + 1 or text[header.end()] != "."
                    or signature.start() != payload.end() + 1 or text[payload.end()] != "."):
                continue
            spans.extend(
                (app.start(), signature.end(), ClassificationOutcome.GITHUB_APP_INSTALLATION_TOKEN)
                for app in _STATELESS_INSTALL_APP.finditer(text, header.start(), header.end())
                if signature.end() - app.start() >= _STATELESS_INSTALL_MIN_LENGTH
            )
    return tuple(sorted(spans, key=lambda span: (span[0], span[1])))


def _contains_pkcs8_private_key(text):
    """Recognize a complete textual block without parsing its key material."""
    end = None
    body = []
    for raw_line in text.splitlines():
        line = raw_line.strip(" \t")
        if line in _PKCS8_BOUNDARIES:
            end = _PKCS8_BOUNDARIES[line]
            body.clear()
        elif end is not None:
            if line == end:
                encoded = "".join(body)
                if encoded and _PEM_BASE64.fullmatch(encoded):
                    return True
                end = None
            else:
                body.append(line)
    return False


def _contains_labeled_private_key(text, label, *, allow_encrypted_headers=False):
    begin = f"-----BEGIN {label} PRIVATE KEY-----"
    end = f"-----END {label} PRIVATE KEY-----"
    body = None
    for raw_line in text.splitlines():
        line = raw_line.strip(" \t")
        if line == begin:
            body = []
        elif body is not None:
            if line == end:
                lines = body
                if allow_encrypted_headers and lines and lines[0].startswith("Proc-Type:"):
                    if (len(lines) < 4 or
                        not re.fullmatch(r"Proc-Type:[ \t]*4,ENCRYPTED", lines[0]) or
                        not re.fullmatch(r"DEK-Info:[ \t]*[A-Za-z0-9-]+,(?:[0-9A-Fa-f]{2})+", lines[1]) or
                        lines[2] != ""):
                        body = None
                        continue
                    lines = lines[3:]
                encoded = "".join(lines)
                if encoded and _PEM_BASE64.fullmatch(encoded):
                    return True
                body = None
            else:
                body.append(line)
    return False


def _is_python_source_module(text, *, fenced=False):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            module = ast.parse(text, mode="exec")
        except SyntaxError:
            return False
    first_definition = 1 if ast.get_docstring(module, clean=False) is not None else 0
    while (first_definition < len(module.body)
           and isinstance(module.body[first_definition], (ast.Import, ast.ImportFrom))):
        first_definition += 1
    definitions = module.body[first_definition:]
    function_nodes = (ast.FunctionDef, ast.AsyncFunctionDef)
    has_class = False
    for statement in definitions:
        if isinstance(statement, function_nodes):
            continue
        if (isinstance(statement, ast.ClassDef)
                and any(isinstance(member, function_nodes) for member in statement.body)):
            has_class = True
            continue
        return False
    # A bare module of only functions still requires definitions from the start.
    return bool(definitions) and (fenced or has_class or first_definition == 0)


def _markdown_python_blocks(text):
    from ai360_vendor.mistune.block_parser import BlockParser, BlockState

    class LiteralInfoParser(BlockParser):
        def parse_fenced_code(self, match, state):
            end = super().parse_fenced_code(match, state)
            if end is not None:
                # Mistune unescapes and strips the info string in its token.
                state.tokens[-1]["literal_info"] = match.group("fenced_3")
            return end

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    state = BlockState()
    state.process(text if text.endswith("\n") else text + "\n")
    LiteralInfoParser().parse(state)
    for token in state.tokens:
        if token["type"] == "block_code" and token["style"] == "fenced":
            label = token["literal_info"].strip(" \t")
            if label.isascii() and label.lower() == "python":
                yield token["raw"]


def is_python_function_source(text):
    """Recognize supported bare modules and source in root-level Python fences."""
    if _is_python_source_module(text):
        return True
    if "```" not in text and "~~~" not in text:
        return False
    return any(_is_python_source_module(block, fenced=True)
               for block in _markdown_python_blocks(text))


def _classify_worker(result, text, *, table_content=False):
    if type(text) is tuple:
        try:
            import base64
            from m2_csv_attachment import parse_csv_attachment
            from m2_tsv_attachment import parse_tsv_attachment
            filename, raw, *format_tag = text
            if format_tag not in ([], ['tsv']):
                raise ValueError('invalid classification format')
            parser = parse_tsv_attachment if format_tag else parse_csv_attachment
            attachment = parser(filename, base64.b64encode(raw).decode('ascii'))
            outcomes = []
            for item in (attachment.text, *(cell for row in attachment.rows for cell in row)):
                _classify_worker(result, item, table_content=True)
                outcomes.append(result.value)
            for row in attachment.rows[1:]:
                for column, value in zip(attachment.columns, row):
                    if value and column == 'phone':
                        outcomes.append(12)
                    elif value and column == 'email':
                        outcomes.append(13)
            result.value = next((v for v in (0, 3, 4, 5, 6, 2, 7, 8, 9, 10, 11, 14, 12, 13)
                                 if v in outcomes), 1)
        except Exception:
            result.value = 0
        return
    if _contains_pkcs8_private_key(text):
        result.value = 3
        return
    for value, label, headers in ((4, "RSA", True), (5, "EC", True), (6, "OPENSSH", False)):
        if _contains_labeled_private_key(text, label, allow_encrypted_headers=headers):
            result.value = value
            return
    restricted = RESTRICTED_MARKER in unicodedata.normalize("NFKC", text).casefold()
    if restricted:
        result.value = 2
        return
    categories = {outcome for _, _, outcome in github_token_spans(text)}
    for value, _ in _GITHUB_TOKEN_PATTERNS:
        if _WORKER_OUTCOMES[value] in categories:
            result.value = value
            return
    if not table_content and cloud_key_spans(text):
        result.value = 17
        return
    contacts = {outcome for _, _, outcome in contact_spans(
        text, include_resident_id=not table_content, include_freeform=not table_content)}
    for value in (12, 13, 16):
        if _WORKER_OUTCOMES[value] in contacts:
            result.value = value
            return
    try:
        result.value = 15 if not table_content and is_python_function_source(text) else 1
    except Exception:
        # Parser failures must stop submission without logging source or diagnostics.
        result.value = 0


@dataclass
class _ClassificationJob:
    completed: threading.Event = field(default_factory=threading.Event)
    process: object | None = None
    started: bool = False
    outcome: ClassificationOutcome = ClassificationOutcome.UNAVAILABLE


class TextClassifier:
    """One process at a time; a failed reap keeps the admission slot occupied."""

    def __init__(self, *, timeout=1.0):
        if not 0 < timeout <= 1.0:
            raise ValueError("invalid classification timeout")
        self.timeout = timeout
        self._context = multiprocessing.get_context("spawn")
        self._lock = threading.Lock()
        self._active = None
        self._closed = False

    def classify(self, text):
        if not isinstance(text, str) or len(text) > 2048:
            return ClassificationOutcome.ERROR
        return self._classify(text)

    def classify_csv(self, filename, raw):
        if type(filename) is not str or type(raw) is not bytes or not 1 <= len(raw) <= 8192:
            return ClassificationOutcome.ERROR
        return self._classify((filename, raw))

    def classify_tsv(self, filename, raw):
        if type(filename) is not str or type(raw) is not bytes or not 1 <= len(raw) <= 8192:
            return ClassificationOutcome.ERROR
        return self._classify((filename, raw, 'tsv'))

    def _classify(self, text):
        with self._lock:
            if self._closed or self._active is not None:
                return ClassificationOutcome.UNAVAILABLE
            deadline = time.monotonic() + self.timeout
            job = _ClassificationJob()
            self._active = job
        # Windows process startup can block on its bootstrap pipe. Keep that
        # wait off the request thread, without admitting replacement jobs.
        supervisor = threading.Thread(
            target=self._supervise, args=(job, text, deadline), daemon=True)
        try:
            supervisor.start()
        except RuntimeError:
            with self._lock:
                self._active = None
            return ClassificationOutcome.UNAVAILABLE

        remaining = deadline - time.monotonic() + _REAP_TIMEOUT
        if not job.completed.wait(max(0, remaining)):
            return ClassificationOutcome.TIMEOUT
        with self._lock:
            return ClassificationOutcome.UNAVAILABLE if self._closed else job.outcome

    def _supervise(self, job, text, deadline):
        try:
            job.outcome = self._run_worker(job, text, deadline)
        finally:
            reaped = self._reap(job)
            with self._lock:
                if reaped:
                    self._active = None
                elif job.outcome in _WORKER_OUTCOMES.values():
                    job.outcome = ClassificationOutcome.UNAVAILABLE
                job.completed.set()

    def _run_worker(self, job, text, deadline):
        try:
            result = self._context.RawValue("i", 0)
            job.process = self._context.Process(target=_classify_worker, args=(result, text))
            with self._lock:
                if self._closed:
                    return ClassificationOutcome.UNAVAILABLE
            if time.monotonic() >= deadline:
                return ClassificationOutcome.TIMEOUT
            job.process.start()
            job.started = True
        except Exception:
            return ClassificationOutcome.UNAVAILABLE

        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not wait([job.process.sentinel], remaining):
                return ClassificationOutcome.TIMEOUT
            value = result.value if job.process.exitcode == 0 else 0
            outcome = _WORKER_OUTCOMES.get(value, ClassificationOutcome.ERROR)
            if time.monotonic() >= deadline:
                return ClassificationOutcome.TIMEOUT
            return outcome
        except (OSError, ValueError, AssertionError):
            return ClassificationOutcome.ERROR

    @staticmethod
    def _reap(job):
        process = job.process
        if process is None:
            return True
        try:
            if job.started or getattr(process, "pid", None) is not None:
                if process.is_alive():
                    process.terminate()
                process.join(_REAP_TIMEOUT)
                if process.is_alive():
                    return False
            process.close()
            return True
        except (OSError, ValueError, AssertionError):
            return False

    def close(self):
        with self._lock:
            self._closed = True
            job = self._active
        if job is not None and job.completed.wait(self.timeout + _REAP_TIMEOUT):
            # Only retry cleanup after the supervisor has stopped using the handle.
            with self._lock:
                if self._active is job and self._reap(job):
                    self._active = None
