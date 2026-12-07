"""Explicit, synthetic-only CSV manual demo with independent local receivers."""
from __future__ import annotations

import base64
from contextlib import closing
import ctypes
import ctypes.wintypes
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import threading
import time

from operation_identity import fingerprint, stable_scope
from m1_managed_identity import IdentityAuthority, ManagedSessions
from m2_application_admission import TargetBinding
from m2_demo_audit_snapshot import table_dashboard_digest
from m2_demo_host import (DemoError, EMPLOYEE, MANAGER, SUBMIT, _alive, _check,
                          _closed, _process_creation, _safe_path, _terminate_owned, _write_new,
                          _remove_owned_scratch as _remove_demo_scratch)
from m2_policy_release import ReleaseStore
from m2_policy_runtime import running
from sqlite_store import SQLiteSecurityStore

def _synthetic_token():
    # Deterministic high-entropy synthetic token; a repeated-character body
    # such as ghp_ + 36 * 'A' is a documentation placeholder, not a token.
    alphabet = b'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
    number = int.from_bytes(hashlib.sha256(b'ai360 csv demo synthetic token').digest(), 'big')
    body = bytearray()
    for _ in range(36):
        number, index = divmod(number, len(alphabet))
        body.append(alphabet[index])
    return b'ghp_' + bytes(body)


SYNTHETIC_TOKEN = _synthetic_token()
SAMPLES = {
    'control.csv': b'name,phone,email\nDemo,,\n',
    'phone.csv': b'name,phone,email\nDemo,13800000000,\n',
    'email.csv': b'name,phone,email\nDemo,,demo@example.invalid\n',
    'token.csv': b'name,phone,email\n' + SYNTHETIC_TOKEN + b',,\n',
}
CASES = (('app-a', 'control.csv', 'unmatched'),
         ('app-a', 'phone.csv', 'contact_phone'),
         ('app-a', 'email.csv', 'contact_email'),
         ('app-a', 'token.csv', 'github_pat'),
         ('app-b', 'control.csv', 'unmatched'))
TABLES = ('security_events', 'security_requests', 'business_operations',
          'operation_attempts', 'tool_result_receipts', 'audit_records')
MARKER = '.ai360-csv-demo'
REVIEW_SAMPLE = b'name,phone,email\nDemo,13800000000,demo@example.invalid\n'
REVIEW_OUTPUT = b'name,phone,email\nDemo,,\n'


def sample_files(fmt, *, redact):
    if fmt == 'csv':
        return {'review.csv': REVIEW_SAMPLE} if redact else SAMPLES
    if fmt != 'tsv':
        raise ValueError('unknown contact format')
    if redact:
        return {'review.tsv': b'name\tphone\temail\r\nDemo\t13800000000\tdemo@example.invalid\r\n'}
    return {name.replace('.csv', '.tsv'): raw.replace(b',', b'\t') for name, raw in SAMPLES.items()}


def reviewed_bytes(fmt):
    return REVIEW_OUTPUT if fmt == 'csv' else b'name\tphone\temail\r\nDemo\t\t\r\n'


def table_suite(fmt, *, redact):
    if redact:
        return (('app-a', f'redacted.{fmt}', 'unmatched'),)
    return tuple((app, filename.replace('.csv', '.' + fmt), category)
                 for app, filename, category in CASES)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _remove_owned_scratch(root, run_id, root_identity):
    _remove_demo_scratch(root, run_id, root_identity, marker_name=MARKER,
                         run_pattern='csvdemo-[a-f0-9]{32}')


def _lines(path):
    raw = Path(path).read_bytes()
    _check(len(raw) <= 1024 * 1024 and (not raw or raw.endswith(b'\n')), 'invalid evidence log')
    return raw, [json.loads(line) for line in raw.splitlines()]


def _browser_descendants(root_pid, root_creation):
    """Capture only chronological parent/child chains from the still-owned root."""
    _check(_process_creation(root_pid) == root_creation, 'browser identity changed')
    class Entry(ctypes.Structure):
        _fields_ = [('size', ctypes.wintypes.DWORD), ('usage', ctypes.wintypes.DWORD),
                    ('pid', ctypes.wintypes.DWORD), ('heap', ctypes.c_size_t),
                    ('module', ctypes.wintypes.DWORD), ('threads', ctypes.wintypes.DWORD),
                    ('parent', ctypes.wintypes.DWORD), ('priority', ctypes.c_long),
                    ('flags', ctypes.wintypes.DWORD), ('name', ctypes.c_wchar * 260)]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    _check(snapshot not in (None, ctypes.c_void_p(-1).value), 'process inventory unavailable')
    try:
        entry = Entry(); entry.size = ctypes.sizeof(entry); rows = []
        ok = kernel.Process32FirstW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
        while ok:
            rows.append((entry.pid, entry.parent))
            ok = kernel.Process32NextW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
    finally:
        kernel.CloseHandle(ctypes.c_void_p(snapshot))
    found = {root_pid: root_creation}; pending = [root_pid]
    while pending:
        parent = pending.pop()
        for pid, ppid in rows:
            if ppid != parent or pid in found:
                continue
            try:
                creation = _process_creation(pid)
            except DemoError:
                if ctypes.get_last_error() in (87, 1168):
                    continue
                raise
            if int(creation) >= int(found[parent]):
                found[pid] = creation; pending.append(pid)
    return found


def _receiver(root, run_id, role, key, *, redact=False, fmt='csv'):
    """Receive bytes independently; save metadata, never the submitted body."""
    target = 'target-' + role
    log = root / (target + '.jsonl'); log.touch(exist_ok=False)
    lock = threading.Lock(); observation = {'invalid': False, 'count': 0}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def setup(self):
            super().setup(); self.connection.settimeout(3)
        def reply(self, code, value):
            raw = _encoded(value)
            self.send_response(code); self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def authorized(self):
            return (self.headers.get_all('Host') == [f'127.0.0.1:{self.server.server_port}']
                    and self.headers.get_all('X-AI360-Key') == [key])
        def do_GET(self):
            if not self.authorized() or self.path not in ('/identity', '/capabilities', f'/{fmt}-capabilities'):
                return self.reply(403, {'error': 'rejected'})
            if self.path == '/tsv-capabilities':
                from m2_application_admission import tsv_capability
                return self.reply(200, tsv_capability(run_id, target))
            extra = ({'attachment_version': 1} if self.path == '/capabilities' else
                     {'csv_attachment_version': 1} if self.path == '/csv-capabilities' else {})
            self.reply(200, {'run_id': run_id, 'target_id': target, **extra})
        def do_POST(self):
            try:
                _check(self.authorized() and self.path in ('/receive-attachment', '/receive'), 'receiver endpoint')
                _check(not self.headers.get_all('Transfer-Encoding')
                       and len(self.headers.get_all('Content-Length', [])) == 1, 'framing')
                size = int(self.headers['Content-Length']); _check(0 < size <= 32768, 'payload size')
                body = self.rfile.read(size); _check(len(body) == size, 'short payload')
                def unique(pairs):
                    result = {}
                    for name, value in pairs:
                        _check(name not in result, 'duplicate field'); result[name] = value
                    return result
                obj = json.loads(body, object_pairs_hook=unique)
                attachment = self.path == '/receive-attachment'
                fields = {'run_id', 'target_id', 'operation'} | ({'filename', 'content_b64'} if attachment else {'text'})
                _check(type(obj) is dict and set(obj) == fields and obj['run_id'] == run_id
                       and obj['target_id'] == target and type(obj['operation']) is str
                       and re.fullmatch('[a-f0-9]{32}', obj['operation']), 'receiver binding')
                if attachment:
                    _check(type(obj['content_b64']) is str and type(obj['filename']) is str
                           and 0 < len(obj['filename']) <= 128, 'attachment type')
                    raw = base64.b64decode(obj['content_b64'], validate=True)
                    _check(base64.b64encode(raw).decode('ascii') == obj['content_b64']
                           and 0 < len(raw) <= 8192, 'attachment encoding')
                else:
                    _check(type(obj['text']) is str and 0 < len(obj['text']) <= 2048, 'text type')
                    raw = obj['text'].encode('utf-8')
                expected = ((f'redacted.{fmt}', reviewed_bytes(fmt)) if redact else
                            (f'control.{fmt}', sample_files(fmt, redact=False)[f'control.{fmt}']))
                exact = attachment and (obj['filename'], raw) == expected
                record = {'run_id': run_id, 'target_id': target, 'operation': obj['operation'],
                          'kind': 'attachment' if attachment else 'text', 'length': len(raw),
                          'sha256': _sha(raw), 'disposition': 'ack', 'expected_bytes': exact}
                if attachment:
                    record['filename_sha256'] = _sha(obj['filename'].encode('utf-8'))
                with lock, log.open('ab') as output:
                    output.write(_encoded(record) + b'\n'); output.flush(); os.fsync(output.fileno())
                    observation['count'] += 1
                    observation['invalid'] |= not exact
                self.reply(200, {k: obj[k] for k in ('run_id', 'target_id', 'operation')} |
                           ({'length': len(raw), 'sha256': _sha(raw)} if attachment else {}))
            except Exception:
                with lock:
                    observation['invalid'] = True
                self.close_connection = True
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.daemon_threads = False
        port = server.server_port
        ready_pending = root / (target + '-ready.pending')
        _write_new(ready_pending, _encoded({'run_id': run_id, 'target_id': target,
                   'pid': os.getpid(), 'port': port}))
        ready_pending.replace(root / (target + '-ready.json'))
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}); thread.start()
        deadline = time.monotonic() + 900
        try:
            while not (root / (target + '.stop')).exists() and time.monotonic() < deadline:
                time.sleep(.05)
        finally:
            server.shutdown(); thread.join()
    with lock:
        seal = {'run_id': run_id, 'target_id': target, 'endpoint': f'http://127.0.0.1:{port}/receive',
                'count': observation['count'], 'invalid': observation['invalid'], 'log_sha256': _sha(log.read_bytes())}
    _write_new(root / (target + '-seal.json'), _encoded(seal))


def verify_demo(root, manifest, *, sealed=False, table_rows=None):
    """Fixed manual suite: submission observations, read-only SQLite and receiver bytes."""
    root = Path(root); run = manifest['run_id']
    fmt = manifest.get('contact_format', 'csv')
    _check(fmt in ('csv', 'tsv'), 'invalid contact format')
    redact = manifest.get(f'{fmt}_redaction_enabled', False)
    _check(type(redact) is bool, 'invalid CSV review manifest')
    published = ReleaseStore(root / 'releases').status()['published']
    _check(published is not None and published['template'] == 'a_only', 'published template')
    db_uri = (root / 'experiment.sqlite3').resolve().as_uri() + '?mode=ro'
    return _verify_records(root, manifest, version=published['release_id'], db_uri=db_uri,
                           sealed=sealed, table_rows=table_rows)


def _verify_records(root, manifest, *, version, db_uri, sealed, table_rows=None):
    run = manifest['run_id']
    fmt = manifest.get('contact_format', 'csv')
    redact = manifest.get(f'{fmt}_redaction_enabled', False)
    suite = table_suite(fmt, redact=redact)
    _check(re.fullmatch('csvdemo-[a-f0-9]{32}', run) and manifest['observation_error'] is False, 'run scope')
    apps = [{'app_id': 'app-' + role, 'display_name': '合成应用' + role.upper(),
             'target_id': 'target-' + role, 'action': 'allow' if role == 'a' else 'deny',
             'endpoint': manifest['targets']['target-' + role]['endpoint'], 'run_id': run} for role in ('a', 'b')]
    digest = _sha(_encoded({'format_version': 1, 'version': version, 'apps': apps}))
    _check(manifest['activation'] == {'status': 'activated', 'release_id': version,
           'catalog_version': version, 'catalog_digest': digest, 'input_scope': f'text_and_txt_{fmt}'}, 'activation')
    receivers = {}
    for target in ('target-a', 'target-b'):
        raw, records = _lines(root / (target + '.jsonl'))
        if sealed:
            seal = json.loads((root / (target + '-seal.json')).read_bytes())
            _check(seal == {'run_id': run, 'target_id': target, 'endpoint': manifest['targets'][target]['endpoint'],
                   'count': len(records), 'invalid': False, 'log_sha256': _sha(raw)}, 'receiver seal')
        for record in records:
            _check(record['run_id'] == run and record['target_id'] == target
                   and record['operation'] not in receivers and record.get('expected_bytes') is True, 'actual arrival')
            receivers[record['operation']] = record
    _, observations = _lines(root / 'submission-observations.jsonl')
    principal = 'windows-lab:' + _sha(EMPLOYEE.sid.encode('ascii'))
    scope = stable_scope('m1-managed-browser', principal, run)
    cases = []; used_receivers = set()
    with closing(sqlite3.connect(db_uri, uri=True)) as db:
        db.execute('PRAGMA query_only=ON'); db.execute('BEGIN')
        _check(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
               and not db.execute('PRAGMA foreign_key_check').fetchall(), 'database integrity')
        counts = {table: db.execute('SELECT count(*) FROM ' + table).fetchone()[0] for table in TABLES}
        states = {r[0]: (r[1], r[2]) for r in db.execute('SELECT request_id,decision,state FROM security_requests')}
        audits = db.execute('SELECT request_id,action,details_json FROM audit_records ORDER BY audit_id').fetchall()
        decisions = [r for r in audits if r[1] == 'DECIDED']
        _check(counts['security_events'] == 0 and len(states) == len(decisions)
               and all(r[0] in states for r in audits), 'request inventory')
        if not sealed and (len(observations) < len(decisions)
                           or any(state[1] in ('READY', 'EXECUTING') for state in states.values())):
            return {'status': 'pending', 'run_id': run}
        samples = sample_files(fmt, redact=redact)
        if redact:
            samples[f'redacted.{fmt}'] = reviewed_bytes(fmt)
            if decisions and decisions[0][0].startswith('m2att:'):
                suite = (('app-a', f'review.{fmt}', 'contact_phone'), *suite)
        _check(len(observations) == len(decisions) <= len(suite) + int(redact), 'observation inventory')
        unknown = False
        for index, (row, observed) in enumerate(zip(decisions, observations)):
            request, _, encoded = row; details = json.loads(encoded)
            duplicate = redact and index == len(suite)
            app, filename, category = suite[-1 if duplicate else index]
            prefix = f'm2{fmt}redact' if redact and filename == f'redacted.{fmt}' and not duplicate else 'm2att'
            match = re.fullmatch(prefix + ':([a-f0-9]{32}):[a-f0-9]{32}', request)
            _check(match is not None, 'CSV request route'); operation = match[1]
            raw = samples[filename]
            target = 'target-' + app[-1]
            blocked = category != 'unmatched' or app == 'app-b'
            state = states[request][1]
            expected_observation = {'run_id': run, 'operation': operation, 'kind': 'attachment',
                'app_id': app, 'length': len(raw), 'sha256': _sha(raw), 'filename_sha256': _sha(filename.encode()),
                'status': 409 if duplicate else 403 if blocked else 503 if state == 'UNKNOWN' else 200,
                'outcome': 'not_executed' if blocked else 'unknown' if duplicate or state == 'UNKNOWN' else 'succeeded'}
            _check(observed == expected_observation, 'submitted sample bytes/order')
            _check(details['audit_context'] == {'version': 1, 'scope_id': scope, 'principal_id': principal,
                   'adapter_id': 'm1-managed-browser', 'source_id': run, 'operation_kind': 'submit_attachment'}, 'audit scope')
            _check(details['application'] == {'app_id': app, 'target_id': target, 'version': version, 'digest': digest}
                   and details['classification'] == {'category': category,
                       'level': 'unclassified' if category == 'unmatched' else 'strictly_restricted'}
                   and details['attachment'] == {'kind': f'{fmt}_attachment', 'length': len(raw), 'sha256': _sha(raw)},
                   'decision context')
            _check(states[request][0] == ('deny' if blocked else 'allow'), 'decision')
            actions = [r[1] for r in audits if r[0] == request]
            claims = db.execute('SELECT scope_id,operation_id,operation_kind,parameter_sha256,first_principal_ref '
                                'FROM business_operations WHERE leader_request_id=?', (request,)).fetchall()
            attempts = db.execute('SELECT scope_id,operation_id,principal_ref,disposition FROM operation_attempts '
                                  'WHERE attempt_request_id=?', (request,)).fetchall()
            receipts = db.execute('SELECT receipt_version,receipt_json,receipt_sha256 FROM tool_result_receipts '
                                  'WHERE request_id=?', (request,)).fetchall()
            received = None
            if duplicate:
                _check(unknown and operation in used_receivers and state == 'BLOCKED'
                       and actions == ['DECIDED', 'OPERATION_DUPLICATE'] and not claims and not receipts
                       and attempts == [(scope, operation, principal, 'DUPLICATE')], 'UNKNOWN reconciliation')
            elif blocked:
                _check(state == 'BLOCKED' and actions == ['DECIDED'] and not claims and not attempts
                       and not receipts and operation not in receivers, 'blocked side effect')
            else:
                parameters = json.dumps([f'attachment-{fmt}-v1', app, target, _sha(raw), len(raw), filename],
                                        separators=(',', ':'), ensure_ascii=True)
                _check(state in ('SUCCEEDED', 'UNKNOWN') and actions == ['DECIDED', 'EXECUTION_CLAIMED', state]
                       and claims == [(scope, operation, 'submit_attachment',
                           fingerprint('submit_attachment', _sha(parameters.encode('ascii'))), principal)]
                       and attempts == [(scope, operation, principal, 'LEADER')], 'execution claim')
                received = receivers.get(operation)
                if received is not None:
                    _check(received == {'run_id': run, 'target_id': target, 'operation': operation,
                           'kind': 'attachment', 'length': len(raw), 'sha256': _sha(raw), 'disposition': 'ack',
                           'expected_bytes': True, 'filename_sha256': _sha(filename.encode())}, 'arrival bytes/name')
                    used_receivers.add(operation)
                if state == 'UNKNOWN':
                    _check(not receipts, 'UNKNOWN receipt'); unknown = True
                else:
                    from result_receipt import canonical_receipt, receipt_digest
                    _check(received is not None and len(receipts) == 1, 'success evidence')
                    rv, rj, rh = receipts[0]
                    _check(rv == 1 and canonical_receipt(json.loads(rj), request_id=request) == rj
                           and receipt_digest(rj) == rh, 'receipt integrity')
            cases.append({'index': index + 1, 'state': state, 'app_id': app})
            if table_rows is not None:
                table_rows.append(dict(cases[-1], filename=filename, duplicate=duplicate,
                                       received_bytes=received['length'] if received is not None else 0))
        _check(set(receivers) == used_receivers, 'unaccounted arrival')
        allowed = sum(case['state'] in ('SUCCEEDED', 'UNKNOWN') for case in cases)
        retries = int(redact and len(cases) > len(suite))
        _check(counts['business_operations'] == allowed and counts['operation_attempts'] == allowed + retries
               and counts['tool_result_receipts'] == (allowed - int(unknown)), 'business totals')
    status = ('unknown' if unknown else 'verified_pending_cleanup' if sealed and len(cases) == len(suite)
              else 'ready_to_seal' if len(cases) == len(suite) else 'pending')
    if sealed and len(cases) != len(suite) and not unknown:
        status = 'incomplete'
    return {'status': status, 'run_id': run, 'format_version': 1, 'cases': cases,
            'database_counts': counts, 'actual_arrivals': len(receivers), 'activation': manifest['activation']}


class CsvDemoHost:
    """A new independent directory and fixed explicit CSV capability per run."""
    def __init__(self, root, edge, *, redact=False, fmt='csv'):
        _check(fmt in ('csv', 'tsv'), 'invalid format')
        self.fmt = fmt
        _check(type(redact) is bool, 'invalid CSV review mode')
        self.redact = redact
        self.edge = Path(edge).absolute()
        _check(self.edge.is_file() and self.edge.name.lower() == 'msedge.exe', 'Edge unavailable')
        self.root = _safe_path(root); self.root.mkdir(exist_ok=False)
        scratch_stat = self.root.lstat()
        self._root_identity = (scratch_stat.st_dev, scratch_stat.st_ino)
        self.run_id = 'csvdemo-' + secrets.token_hex(16); self.deadline = time.monotonic() + 900
        self.state = 'prepared'; self.processes = []; self.ports = []; self.browser = None
        self.context = None; self.context_entered = False; self.activation = None; self.targets = {}
        self.keys = {role: secrets.token_hex(32) for role in ('a', 'b')}; self.resume = secrets.token_bytes(32)
        self.observation_lock = threading.Lock(); self.observation_error = False; self.in_flight = 0
        self._browser_seen = {}; self._monitor_stop = threading.Event(); self._monitor = None
        self._monitor_error = False
        _write_new(self.root / MARKER, self.run_id.encode('ascii'))
        (self.root / 'releases').mkdir(); self.releases = ReleaseStore(self.root / 'releases'); self.releases.initialize()
        (self.root / 'profile').mkdir(); (self.root / 'samples').mkdir()
        for name, raw in sample_files(fmt, redact=redact).items():
            _write_new(self.root / 'samples' / name, raw)
        _write_new(self.root / 'submission-observations.jsonl', b'')
        self.store = SQLiteSecurityStore(self.root / 'experiment.sqlite3'); self.store.initialize()
        self.authority = IdentityAuthority(self.run_id, EMPLOYEE.sid, SUBMIT.sid, MANAGER.sid, 'synthetic-csv-identity')
        _check(self.authority.handler(EMPLOYEE, {'action': 'inspect'}).get('ok') is True, 'identity observation')
        _check(self.authority.handler(MANAGER, {'action': 'enroll', 'logon_id': EMPLOYEE.logon_id}).get('ok') is True,
               'identity enrollment')
        self.sessions = ManagedSessions(lambda request: self.authority.handler(SUBMIT, request),
                                        self.run_id, EMPLOYEE.sid, 'synthetic-csv-identity')

    def preview(self):
        _check(self.state == 'prepared' and time.monotonic() < self.deadline, 'preview unavailable')
        self._preview = self.releases.preview(template='a_only')
        return dict(self._preview)

    def publish(self, *, confirm=False):
        _check(self.state == 'prepared' and confirm is True and hasattr(self, '_preview')
               and time.monotonic() < self.deadline, 'explicit confirmation required')
        result = self.releases.confirm(self._preview, confirm=True, expected_digest=self._preview['preview_digest'])
        self.state = 'published'; return result

    def _start_receiver(self, role):
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('PYTHON', 'AI360_'))}
        env['AI360_CSV_DEMO_KEY'] = self.keys[role]
        env['AI360_CONTACT_DEMO_FORMAT'] = self.fmt
        if self.redact:
            env['AI360_CSV_DEMO_REVIEW'] = '1'
        process = subprocess.Popen([sys.executable, '-E', '-S', '-B', str(Path(__file__).resolve()),
            '--receiver', str(self.root), self.run_id, role], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=env, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.processes.append((process, None))
        creation = _process_creation(process.pid); self.processes[-1] = (process, creation)
        ready_path = self.root / ('target-' + role + '-ready.json')
        deadline = time.monotonic() + 12
        while not ready_path.exists() and time.monotonic() < deadline and process.poll() is None:
            time.sleep(.05)
        _check(ready_path.is_file(), 'receiver startup failed')
        ready = json.loads(ready_path.read_bytes())
        _check(set(ready) == {'run_id', 'target_id', 'pid', 'port'} and ready['pid'] == process.pid
               and ready['run_id'] == self.run_id and ready['target_id'] == 'target-' + role, 'receiver identity')
        port = ready['port']; _check(type(port) is int and 0 < port < 65536 and port not in self.ports, 'receiver port')
        self.ports.append(port); endpoint = f'http://127.0.0.1:{port}/receive'
        self.targets['target-' + role] = {'endpoint': endpoint, 'run_id': self.run_id}
        return TargetBinding('target-' + role, endpoint, self.run_id, self.keys[role])

    def start(self):
        _check(self.state == 'published' and time.monotonic() < self.deadline, 'publish first')
        try:
            targets = {'target-' + role: self._start_receiver(role) for role in ('a', 'b')}
            self.context = running(self.root / 'releases', self.store, lambda *_: None, self.sessions, targets,
                input_scope=f'text_and_txt_{self.fmt}', run_id=self.run_id, employee_sid=EMPLOYEE.sid,
                resume_key=self.resume, redaction_enabled=False, attachment_redaction_enabled=False, local_demo_login=True,
                **{f'{self.fmt}_enabled': True, f'{self.fmt}_redaction_enabled': self.redact})
            self.server = self.context.__enter__(); self.context_entered = True
            self.ports.append(self.server.server_port)
            self.activation = dict(self.server.policy_activation, input_scope=f'text_and_txt_{self.fmt}')
            original = self.server.submission.submit
            def observed(operation, text, *args, **kwargs):
                with self.observation_lock:
                    self.in_flight += 1
                try:
                    result = original(operation, text, *args, **kwargs)
                    attachment = kwargs.get('attachment'); raw = attachment.raw if attachment is not None else text.encode('utf-8')
                    record = {'run_id': self.run_id, 'operation': operation,
                        'kind': 'attachment' if attachment is not None else 'text', 'app_id': kwargs.get('app_id'),
                        'length': len(raw), 'sha256': _sha(raw), 'status': result[0], 'outcome': str(result[1])}
                    if attachment is not None:
                        record['filename_sha256'] = _sha(attachment.filename.encode('utf-8'))
                    with self.observation_lock, (self.root / 'submission-observations.jsonl').open('ab') as output:
                        output.write(_encoded(record) + b'\n'); output.flush(); os.fsync(output.fileno())
                    return result
                except BaseException:
                    self.observation_error = True; raise
                finally:
                    with self.observation_lock:
                        self.in_flight -= 1
            self.server.submission.submit = observed
            self.browser = subprocess.Popen([str(self.edge), '--user-data-dir=' + str(self.root / 'profile'),
                '--no-first-run', '--no-default-browser-check', '--new-window',
                'http://127.0.0.1:' + str(self.server.server_port) + '/'])
            self.processes.append((self.browser, None)); creation = _process_creation(self.browser.pid)
            self.processes[-1] = (self.browser, creation); self._browser_seen[self.browser.pid] = creation
            def monitor():
                while not self._monitor_stop.is_set():
                    try:
                        if self.browser.poll() is not None:
                            return
                        self._browser_seen.update(_browser_descendants(self.browser.pid, creation))
                    except Exception:
                        self._monitor_error = True; return
                    self._monitor_stop.wait(.2)
            self._monitor = threading.Thread(target=monitor, daemon=True, name='ai360-csv-browser-observer')
            self._monitor.start(); self.state = 'activated'; return self.activation
        except BaseException:
            self.state = 'failed'; raise

    def issue_bootstrap(self):
        _check(self.state == 'activated' and time.monotonic() < self.deadline
               and self.browser.poll() is None, 'demo unavailable')
        result = self.authority.handler(EMPLOYEE, {'action': 'issue'})
        _check(result.get('ok') is True, 'login code unavailable')
        return result['bootstrap']

    def manifest(self):
        return {'format_version': 1, 'run_id': self.run_id, 'activation': self.activation,
                **({'contact_format': 'tsv'} if self.fmt == 'tsv' else {}),
                **({f'{self.fmt}_redaction_enabled': True} if self.redact else {}),
                'targets': self.targets, 'observation_error': self.observation_error,
                'resource_inventory': {'processes': getattr(self, '_inventory', []), 'ports': list(self.ports)}}

    def live_verify(self):
        _check(self.state == 'activated' and time.monotonic() < self.deadline
               and self.browser.poll() is None, 'demo unavailable')
        with self.observation_lock:
            if self.in_flight:
                return {'status': 'pending', 'run_id': self.run_id}
            return verify_demo(self.root, self.manifest())

    def stop(self, *, verify=False, outcome=None):
        _check(type(verify) is bool and outcome in (None, 'unknown', 'failed')
               and self.state in ('prepared', 'published', 'activated', 'failed'), 'invalid stop')
        previous = self.state; failures = []; checks = []; listeners = []; forced = False
        inventory = {p.pid: c for p, c in self.processes if c is not None}
        stage = 'release_resources'
        try:
            if len(inventory) != len(self.processes):
                failures.append('process identity incomplete')
            self._monitor_stop.set()
            if self._monitor is not None:
                self._monitor.join(timeout=3)
                if self._monitor.is_alive() or self._monitor_error:
                    failures.append('browser observation incomplete')
            inventory.update(self._browser_seen)
            if self.browser is not None and self.browser.poll() is None and self.browser.pid in inventory:
                try:
                    inventory.update(_browser_descendants(self.browser.pid, inventory[self.browser.pid]))
                except Exception:
                    failures.append('browser final inventory incomplete')
            self._inventory = [{'pid': pid, 'creation_time': created} for pid, created in sorted(inventory.items())]
            if self.context_entered:
                try:
                    self.context.__exit__(None, None, None); self.context_entered = False
                except Exception:
                    failures.append('runtime cleanup incomplete')
            receiver_ids = {p.pid for p, _ in self.processes if p is not self.browser}
            for pid, created in reversed(list(inventory.items())):
                if pid in receiver_ids:
                    continue
                try:
                    if _alive(pid, created):
                        forced = True; _terminate_owned(pid, created)
                except Exception:
                    failures.append('browser cleanup incomplete')
            if self.browser is not None:
                try:
                    if self.browser.pid not in inventory and self.browser.poll() is None:
                        self.browser.terminate(); forced = True
                    self.browser.wait(timeout=5)
                except Exception:
                    failures.append('browser wait incomplete')
            for role in ('a', 'b'):
                try:
                    (self.root / ('target-' + role + '.stop')).touch(exist_ok=True)
                except Exception:
                    failures.append('receiver stop signal failed')
            for process, _ in self.processes:
                if process is self.browser:
                    continue
                try:
                    _check(process.wait(timeout=10) == 0, 'receiver shutdown failed')
                except Exception:
                    failures.append('receiver shutdown incomplete')
                    try:
                        if process.poll() is None:
                            process.terminate(); process.wait(timeout=3)
                    except Exception:
                        failures.append('receiver emergency cleanup incomplete')
            exit_deadline = time.monotonic() + 8
            for pid, created in inventory.items():
                try:
                    while _alive(pid, created) and time.monotonic() < exit_deadline:
                        time.sleep(.05)
                    checks.append({'pid': pid, 'creation_time': created, 'exited': not _alive(pid, created)})
                except Exception:
                    failures.append('process exit unverified')
            for port in self.ports:
                try:
                    listeners.append({'port': port, 'closed': _closed(port)})
                except Exception:
                    failures.append('listener close unverified')
            if not all(c['exited'] for c in checks) or not all(c['closed'] for c in listeners):
                failures.append('resource remains')
            _check(not failures, 'cleanup incomplete')
            stage = 'verify_business_evidence'
            manifest = self.manifest()
            table_rows = []
            if verify:
                _check(previous == 'activated', 'verification unavailable')
                report = verify_demo(self.root, manifest, sealed=True, table_rows=table_rows)
            else:
                with closing(sqlite3.connect(self.store.path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
                    db.execute('PRAGMA query_only=ON')
                    unknown = db.execute("SELECT count(*) FROM security_requests WHERE state='UNKNOWN'").fetchone()[0]
                report = {'format_version': 1, 'run_id': self.run_id,
                          'status': 'unknown' if unknown else outcome or ('failed' if previous == 'failed' else 'cancelled')}
            stage = 'seal_evidence'
            artifacts = {'manifest.json': _encoded(manifest), 'precleanup.json': _encoded(report)}
            for name in ('submission-observations.jsonl', 'target-a.jsonl', 'target-b.jsonl',
                         'target-a-seal.json', 'target-b-seal.json'):
                if (self.root / name).is_file():
                    artifacts[name] = (self.root / name).read_bytes()
            # The compatibility artifact stores the main database alone. After closing
            # the runtime, preserve the complete original tree if a WAL still has data.
            stage = 'check_database_wal'
            try:
                wal = self.store.path.with_name(self.store.path.name + '-wal').lstat()
            except FileNotFoundError:
                pass
            else:
                _check(stat.S_ISREG(wal.st_mode) and
                       not (getattr(wal, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
                       and wal.st_size == 0, 'database WAL requires separate recovery')
            stage = 'seal_evidence'
            artifacts['compatibility.sqlite3'] = self.store.path.read_bytes()
            private = [b'13800000000', b'demo@example.invalid', SYNTHETIC_TOKEN,
                       self.resume.hex().encode(), *[key.encode() for key in self.keys.values()]]
            _check(not any(value in raw for raw in artifacts.values() for value in private), 'private evidence content')
            evidence = _safe_path(self.root.parent / (self.run_id + '.evidence')); evidence.mkdir(exist_ok=False)
            for name, raw in artifacts.items():
                _write_new(evidence / name, raw)
            hashes = {name: _sha(raw) for name, raw in artifacts.items()}
            _write_new(evidence / 'sha256.json', _encoded(hashes))
            stage = 'remove_owned_scratch'
            _remove_owned_scratch(self.root, self.run_id, self._root_identity)
            stage = 'write_cleanup_result'
            cleanup = {'run_id': self.run_id, 'services_exit_zero': True, 'process_checks': checks,
                       'listener_checks': listeners, 'browser_forced': forced,
                       'profile_removed': not (self.root / 'profile').exists(), 'scratch_removed': not self.root.exists()}
            _write_new(evidence / 'cleanup.json', _encoded(cleanup))
            result = dict(report, cleanup=cleanup)
            if result['status'] == 'verified_pending_cleanup':
                result['status'] = 'passed'
            final_raw = _encoded(result)
            _write_new(evidence / 'final.json', final_raw)
            self.state = result['status']
            if verify and self.state in ('passed', 'unknown'):
                fmt = manifest.get('contact_format', 'csv')
                redact = manifest.get(f'{fmt}_redaction_enabled', False)
                database_sha256 = hashes['compatibility.sqlite3']
                return dict(result, audit_viewer={'evidence': str(evidence), 'run_id': self.run_id,
                                                 'sha256': database_sha256,
                                                 'dashboard_sha256': table_dashboard_digest(
                                                     database_sha256, final_raw, fmt, redact)},
                            table_summary={'format': fmt, 'redact': redact, 'rows': table_rows})
            return result
        except BaseException as exc:
            self.state = 'cleanup_failed'
            try:
                _write_new(self.root.parent / (self.run_id + '.cleanup-failed.json'), _encoded({
                    'run_id': self.run_id, 'status': 'cleanup_failed', 'scratch_retained': self.root.exists(),
                    'stage': stage, 'exception_type': type(exc).__name__, 'winerror': getattr(exc, 'winerror', None),
                    'checks': failures or ['evidence verification incomplete'],
                    'process_checks': checks, 'listener_checks': listeners, 'browser_forced': forced}))
            except Exception:
                pass
            raise


if __name__ == '__main__':
    try:
        _check(len(sys.argv) == 5 and sys.argv[1] == '--receiver' and sys.argv[4] in ('a', 'b'), 'invocation')
        root = _safe_path(sys.argv[2]); run = sys.argv[3]; key = os.environ.pop('AI360_CSV_DEMO_KEY', '')
        _check(re.fullmatch('csvdemo-[a-f0-9]{32}', run) and re.fullmatch('[a-f0-9]{64}', key)
               and (root / MARKER).read_text('ascii') == run, 'receiver scope')
        fmt = os.environ.pop('AI360_CONTACT_DEMO_FORMAT', 'csv')
        _check(fmt in ('csv', 'tsv'), 'invalid receiver format')
        _receiver(root, run, sys.argv[4], key, fmt=fmt, redact=os.environ.pop('AI360_CSV_DEMO_REVIEW', '') == '1')
    except Exception:
        raise SystemExit(1)
