"""Bounded private-key and GitHub-token replacement with review state for D05."""
from contextlib import contextmanager
import hashlib
import secrets
import threading
import time
from multiprocessing.connection import wait

from m1_text_classification import (
    ClassificationOutcome, TextClassifier, _contains_pkcs8_private_key,
    _contains_labeled_private_key, github_token_spans, contact_spans,
    is_python_function_source,
)
from dlp_normalization import detection_view
from m2_csv_attachment import CSV_REDACTED_FILENAME
from m2_tsv_attachment import TSV_REDACTED_FILENAME

REPLACEMENT = '[PRIVATE KEY REDACTED]'
TOKEN_REPLACEMENT = '[GITHUB TOKEN REDACTED]'
PHONE_REPLACEMENT = '[PHONE REDACTED]'
EMAIL_REPLACEMENT = '[EMAIL REDACTED]'
_FIELD_REPLACEMENTS = {
    ClassificationOutcome.CONTACT_PHONE: PHONE_REPLACEMENT,
    ClassificationOutcome.CONTACT_EMAIL: EMAIL_REPLACEMENT,
    ClassificationOutcome.RESIDENT_ID_FIELD: '[RESIDENT ID REDACTED]',
}
RULE_VERSION = 'private-key-github-contact-redaction-v13'
CSV_REDACTION_RULE_VERSION = 'csv-contact-columns-v2'
TSV_REDACTION_RULE_VERSION = 'tsv-contact-columns-v2'
_ATTACHMENT_OUTPUTS = {'attachment': 'redacted.txt', 'csv': CSV_REDACTED_FILENAME,
                       'tsv': TSV_REDACTED_FILENAME}
_TABLE_RULES = {'csv': CSV_REDACTION_RULE_VERSION, 'tsv': TSV_REDACTION_RULE_VERSION}
_LABELS = ('PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'RSA PRIVATE KEY',
           'EC PRIVATE KEY', 'OPENSSH PRIVATE KEY')
_BEGIN = {f'-----BEGIN {label}-----': label for label in _LABELS}
_END = {f'-----END {label}-----': label for label in _LABELS}


def scan_redaction(text):
    """Replace supported original spans; ambiguous private-key boundaries fail closed."""
    if type(text) is not str or not text.strip() or len(text) > 2048:
        raise ValueError('invalid input')
    text.encode('utf-8')
    # Detect on the normalized view; replace the mapped original spans below.
    view = detection_view(text)
    original, text = text, view.text
    spans = []
    start = None
    label = None
    offset = 0
    for raw in text.splitlines(keepends=True):
        parts = raw.splitlines()
        line = parts[0] if parts else ''
        stripped = line.strip(' \t')
        if stripped in _BEGIN:
            if start is not None:
                raise ValueError('ambiguous boundary')
            start, label = offset, _BEGIN[stripped]
        elif stripped in _END:
            if start is None or _END[stripped] != label:
                raise ValueError('ambiguous boundary')
            end = offset + len(line)
            block = text[start:end]
            if label in ('PRIVATE KEY', 'ENCRYPTED PRIVATE KEY'):
                valid = _contains_pkcs8_private_key(block)
            else:
                kind = label.removesuffix(' PRIVATE KEY')
                valid = _contains_labeled_private_key(block, kind,
                    allow_encrypted_headers=kind in ('RSA', 'EC'))
            if not valid:
                raise ValueError('invalid private key block')
            spans.append((start, end))
            start, label = None, None
        offset += len(raw)
    if start is not None:
        raise ValueError('no complete private key block')
    private_spans = spans
    spans = [(start, end, REPLACEMENT) for start, end in private_spans]
    for token_start, token_end, _ in github_token_spans(text):
        spans.append((token_start, token_end, TOKEN_REPLACEMENT))
    for start, end, category in contact_spans(text, include_resident_id=True):
        spans.append((start, end, _FIELD_REPLACEMENTS[category]))
    # Sort outer spans first, including when intervals begin at the same offset.
    # Complete containment replaces the outer value once; partial overlap fails.
    spans.sort(key=lambda span: (span[0], -span[1]))
    merged = []
    for start, end, replacement in spans:
        if merged and start < merged[-1][1]:
            if end <= merged[-1][1]:
                continue
            raise ValueError('overlapping spans')
        merged.append((start, end, replacement))
    spans = merged
    if not spans:
        raise ValueError('no supported sensitive content')
    if is_python_function_source(text):
        raise ValueError('unsupported source redaction')
    spans = view.map_spans(spans)
    text = original
    pieces = []
    cursor = 0
    for start, end, replacement in spans:
        if start < cursor:
            raise ValueError('overlapping spans')
        pieces.extend((text[cursor:start], replacement))
        cursor = end
    pieces.append(text[cursor:])
    candidate = ''.join(pieces)
    if not candidate.strip() or len(candidate) > 2048:
        raise ValueError('invalid replacement')
    if residual_sensitive(candidate):
        raise ValueError('sensitive content remains after redaction')
    return candidate, len(spans)


def residual_sensitive(candidate):
    """Fail closed when the redacted text would still be blocked as sensitive.

    The classifier sees both the original and the normalized view, so content
    found only in one of them (or a format the redactor does not rewrite, such
    as a truncated or DSA/PGP private key) stops the preview instead of leaking.
    The restricted marker is left to the submission policy, as before.
    """
    from m1_text_classification import _classify_worker

    class _Result:
        value = 0
    result = _Result()
    _classify_worker(result, candidate)
    return result.value not in (1, 2)


def _scan_worker(buffer, length, count, text):
    try:
        candidate, found = scan_redaction(text)
        raw = candidate.encode('utf-8')
        if len(raw) > len(buffer):
            return
        buffer[:len(raw)] = raw
        length.value = len(raw)
        count.value = found
    except Exception:
        return


class BoundedRedactor(TextClassifier):
    """One spawned scanner at a time, with the same budget and reap contract as D12."""

    def _supervise(self, job, text, deadline):
        try:
            job.outcome = self._run_worker(job, text, deadline)
        finally:
            reaped = self._reap(job)
            with self._lock:
                if reaped:
                    self._active = None
                else:
                    job.outcome = ClassificationOutcome.UNAVAILABLE
                job.completed.set()

    def _run_worker(self, job, text, deadline):
        try:
            buffer = self._context.RawArray('B', 8192)
            length = self._context.RawValue('i', 0)
            count = self._context.RawValue('i', 0)
            job.process = self._context.Process(target=_scan_worker, args=(buffer, length, count, text))
            with self._lock:
                if self._closed:
                    return ClassificationOutcome.UNAVAILABLE
            if time.monotonic() >= deadline:
                return ClassificationOutcome.TIMEOUT
            job.process.start()
            job.started = True
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not wait([job.process.sentinel], remaining):
                return ClassificationOutcome.TIMEOUT
            if time.monotonic() >= deadline:
                return ClassificationOutcome.TIMEOUT
            if job.process.exitcode != 0 or not 0 < length.value <= len(buffer) or count.value < 1:
                return ClassificationOutcome.ERROR
            candidate = bytes(buffer[:length.value]).decode('utf-8', errors='strict')
            return candidate, count.value
        except Exception:
            return ClassificationOutcome.ERROR


def _digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


class RedactionPreviews:
    """Serialize cancellation with the SQLite claim gate; never persist text."""

    def __init__(self, *, clock=time.monotonic, ttl=300, limit=8):
        if not callable(clock) or ttl != 300 or limit != 8:
            raise ValueError('invalid review limits')
        self._clock = clock
        self._ttl = ttl
        self._limit = limit
        self._lock = threading.RLock()
        self._records = {}
        self._closed = False
        self._stop = threading.Event()
        self._cleaner = threading.Thread(target=self._clean_expired, daemon=True)
        self._cleaner.start()

    def _clean_expired(self):
        while not self._stop.wait(1.0):
            with self._lock:
                self._purge()

    def _purge(self):
        now = self._clock()
        self._records = {key: record for key, record in self._records.items()
                         if now < record['expires'] or record['state'] == 'claiming'}

    def available(self):
        with self._lock:
            self._purge()
            active = sum(record['state'] in ('preview', 'confirming', 'claiming')
                         for record in self._records.values())
            return not self._closed and active < self._limit and len(self._records) < 64

    def create(self, *, session, original, candidate, count, principal, run_id, app_id,
               target_id, catalog_digest, kind='text', original_bytes=None, output_filename=None):
        if kind != 'text' and kind not in _ATTACHMENT_OUTPUTS:
            raise ValueError('invalid redaction kind')
        if kind == 'text':
            if original_bytes is not None or output_filename is not None:
                raise ValueError('invalid text metadata')
        elif (type(original_bytes) is not bytes or original_bytes.decode('utf-8', errors='strict') != original
              or output_filename != _ATTACHMENT_OUTPUTS[kind]):
            raise ValueError('invalid attachment metadata')
        candidate_bytes = candidate.encode('utf-8')
        with self._lock:
            self._purge()
            active = sum(record['state'] in ('preview', 'confirming', 'claiming')
                         for record in self._records.values())
            # Keep bounded tombstones until expiry so repeated tickets cannot be
            # mistaken for a fresh operation, without consuming active slots.
            if self._closed or active >= self._limit or len(self._records) >= 64:
                return None
            ticket = secrets.token_hex(32)
            operation = secrets.token_hex(16)
            self._records[ticket] = {'operation': operation, 'candidate': candidate,
                'count': count, 'session': _digest(session),
                'input_digest': (hashlib.sha256(original_bytes).hexdigest()
                                 if kind != 'text' else _digest(original)),
                'output_digest': _digest(candidate), 'principal': principal, 'run_id': run_id,
                'app_id': app_id, 'target_id': target_id, 'catalog_digest': catalog_digest,
                'kind': kind, 'input_length': len(original_bytes) if kind != 'text' else None,
                'output_length': len(candidate_bytes) if kind != 'text' else None,
                'output_filename': output_filename,
                'rule': _TABLE_RULES.get(kind, RULE_VERSION),
                'expires': self._clock() + self._ttl, 'state': 'preview'}
            return operation, ticket

    def _owned(self, ticket, session, kind='text'):
        if type(ticket) is not str or type(session) is not str:
            return None
        record = self._records.get(ticket)
        if (record is None or record['kind'] != kind
                or not secrets.compare_digest(record['session'], _digest(session))):
            return None
        return record

    def cancel(self, ticket, session, kind='text'):
        with self._lock:
            self._purge()
            record = self._owned(ticket, session, kind)
            if not record or record['state'] not in ('preview', 'confirming'):
                return False
            record['state'] = 'cancelled'
            record['candidate'] = None
            return True

    def begin(self, ticket, session, principal, run_id, catalog, kind='text'):
        with self._lock:
            self._purge()
            record = self._owned(ticket, session, kind)
            if not record or record['state'] != 'preview':
                return None
            app = catalog.resolve(record['app_id'])
            rule = _TABLE_RULES.get(kind, RULE_VERSION)
            if (app is None or record['principal'] != principal or record['run_id'] != run_id
                    or record['target_id'] != app.target_id or record['catalog_digest'] != catalog.digest
                    or record['rule'] != rule or _digest(record['candidate']) != record['output_digest']
                    or (kind in _ATTACHMENT_OUTPUTS and (record['output_filename'] != _ATTACHMENT_OUTPUTS[kind]
                        or len(record['candidate'].encode('utf-8')) != record['output_length']))):
                record['state'] = 'invalid'
                record['candidate'] = None
                return None
            record['state'] = 'confirming'
            return record['operation'], record['candidate'], record['app_id']

    @contextmanager
    def claim_gate(self, ticket, session, sessions, kind='text'):
        with self._lock:
            self._purge()
            record = self._owned(ticket, session, kind)
            if self._closed or not record or record['state'] != 'confirming':
                yield None
                return
            with sessions.claim_gate(session) as check:
                if check is None:
                    record['state'] = 'finished'
                    record['candidate'] = None
                    yield None
                    return
                record['state'] = 'claiming'
                try:
                    yield lambda: self._clock() < record['expires'] and check()
                finally:
                    record['state'] = 'finished'
                    record['candidate'] = None

    def finish(self, ticket, kind='text'):
        with self._lock:
            record = self._records.get(ticket)
            if record and record['kind'] == kind and record['state'] == 'confirming':
                record['state'] = 'finished'
                record['candidate'] = None

    def close(self):
        with self._lock:
            self._closed = True
            self._records.clear()
            self._stop.set()
        self._cleaner.join()
