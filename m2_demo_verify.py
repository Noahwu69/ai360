"""U01 fixed-demo evidence checks; no sending, mutation or R02 fixture dependency."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from m2_policy_release import PolicyError, ReleaseStore
from operation_identity import fingerprint, stable_scope
from result_receipt import canonical_receipt, receipt_digest

SUITE_PATH = Path(__file__).with_name('m2_demo_cases.json')
EMPLOYEE_SID = 'S-1-5-21-100-200-300-1001'
TARGETS = ('target-a', 'target-b')
TABLES = ('security_events', 'security_requests', 'business_operations',
          'operation_attempts', 'tool_result_receipts', 'audit_records')


class DemoVerificationError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise DemoVerificationError(reason)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def _pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'duplicate JSON key')
        value[key] = item
    return value


def _json(raw):
    require(len(raw) <= 1024 * 1024, 'evidence too large')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs)


_SUITE_KEYS = {'format_version', 'samples', 'cases', 'scopes'}
_SUITE_SCOPES = ('text_only', 'text_and_txt')
_CASE_ID = re.compile(r'[a-z][a-z0-9_]{0,63}')
# Categories impact_cases() can predict; others would only fail late, mid-demo.
_CATEGORIES = ('unmatched', 'rsa_private_key')
# The host writes exactly these two TXT samples and its receivers accept no other name.
_ATTACHMENT_FILES = {'normal': 'control.txt', 'private': 'restricted.txt'}


def _suite_error(reason):
    raise DemoVerificationError('演示样例文件 ' + SUITE_PATH.name + ' 无效：' + reason
                                + '。请运行 python m2_demo_cases_build.py --write 重新生成。')


def _check_suite(value):
    """Validate the fixed suite shape every consumer (wizard, verifier, dashboard) relies on."""
    def check(condition, reason):
        if not condition:
            _suite_error(reason)

    check(type(value) is dict and _SUITE_KEYS <= set(value) <= _SUITE_KEYS | {'description'},
          '顶层字段应为 format_version、samples、cases、scopes')
    check(type(value['format_version']) is int and value['format_version'] == 1, '不支持的 format_version')
    check(type(value.get('description', '')) is str, 'description 应为字符串')
    samples = value['samples']
    check(type(samples) is dict and set(samples) == set(_ATTACHMENT_FILES), 'samples 应恰好包含 normal 与 private')
    for name, text in samples.items():
        # Same bounds as a text submission and a single TXT attachment; the operator
        # copies these strings, so leading/trailing whitespace and CR are refused.
        check(type(text) is str and 0 < len(text) <= 2048 and text.strip() == text and '\r' not in text
              and len(text.encode('utf-8')) <= 8192, '样本 ' + name + ' 应为非空、首尾无空白且不含 CR 的文本')
    cases = value['cases']
    check(type(cases) is list and 0 < len(cases) <= 32, 'cases 应为非空列表')
    by_id = {}
    for case in cases:
        check(type(case) is dict and type(case.get('id')) is str and _CASE_ID.fullmatch(case['id']),
              '样例 id 格式错误')
        name = case['id']
        check(name not in by_id, '样例 id 重复：' + name)
        kind = case.get('kind')
        check(kind in ('text', 'attachment'), name + ' 的 kind 应为 text 或 attachment')
        fields = {'id', 'kind', 'app_id', 'sample', 'category'} | ({'filename'} if kind == 'attachment' else set())
        check(set(case) == fields, name + ' 的字段应为 ' + '、'.join(sorted(fields)))
        check(case['app_id'] in ('app-a', 'app-b'), name + ' 的 app_id 应为 app-a 或 app-b')
        check(type(case['sample']) is str and case['sample'] in samples, name + ' 引用了不存在的样本')
        check(type(case['category']) is str and case['category'] in _CATEGORIES, name + ' 的 category 不受支持')
        # The verifier and dashboard treat exactly the "private" sample as restricted.
        check((case['sample'] == 'private') == (case['category'] != 'unmatched'),
              name + ' 的 category 与样本不一致')
        if kind == 'attachment':
            check(case['filename'] == _ATTACHMENT_FILES[case['sample']],
                  name + ' 的 filename 应为 ' + _ATTACHMENT_FILES[case['sample']])
        by_id[name] = case
    scopes = value['scopes']
    check(type(scopes) is dict and set(scopes) == set(_SUITE_SCOPES), 'scopes 应恰好包含 text_only 与 text_and_txt')
    for scope, ids in scopes.items():
        check(type(ids) is list and ids and all(type(i) is str and i in by_id for i in ids)
              and len(set(ids)) == len(ids), scope + ' 应列出不重复且已定义的样例 id')
    check(all(by_id[i]['kind'] == 'text' for i in scopes['text_only']), 'text_only 不能包含附件样例')
    return value


def load_cases():
    try:
        raw = SUITE_PATH.read_bytes()
    except FileNotFoundError:
        raise DemoVerificationError('缺少演示样例文件 ' + SUITE_PATH.name + '（应与 ' + Path(__file__).name
                                    + ' 位于同一目录）。请从仓库重新检出，或运行 python m2_demo_cases_build.py'
                                    ' --write 生成。') from None
    except OSError as exc:
        raise DemoVerificationError('无法读取演示样例文件 ' + SUITE_PATH.name + '。') from exc
    try:
        value = _json(raw)
    except DemoVerificationError:
        _suite_error('文件过大或含重复字段')
    except (UnicodeError, ValueError, RecursionError):
        _suite_error('不是有效的 UTF-8 JSON')
    try:
        return _check_suite(value)
    except (KeyError, TypeError, AttributeError):
        _suite_error('缺少必需字段或类型错误')


def _lines(path):
    raw = path.read_bytes()
    require(len(raw) <= 1024 * 1024, 'evidence too large')
    return raw, [_json(line) for line in raw.splitlines()]


def _inventory(value, *, required):
    require(type(value) is dict and set(value) == {'processes', 'ports'}, 'resource inventory')
    processes, ports = value['processes'], value['ports']
    require(type(processes) is list and type(ports) is list, 'resource inventory type')
    if required:
        require(len(processes) >= 3 and len(ports) >= 3, 'resource inventory incomplete')
    identities = []
    for item in processes:
        require(type(item) is dict and set(item) == {'pid', 'creation_time'}
                and type(item['pid']) is int and item['pid'] > 0
                and type(item['creation_time']) is str and 0 < len(item['creation_time']) <= 128,
                'process identity')
        identities.append((item['pid'], item['creation_time']))
    require(len(set(identities)) == len(identities), 'duplicate process identity')
    require(all(type(port) is int and 0 < port <= 65535 for port in ports)
            and len(set(ports)) == len(ports), 'listener inventory')
    return value


def _bindings(root, manifest):
    require(type(manifest) is dict and type(manifest.get('format_version')) is int
            and manifest['format_version'] == 1, 'manifest format')
    run = manifest['run_id']
    require(type(run) is str and re.fullmatch('u01-[a-f0-9]{32}', run), 'run identifier')
    require((root / '.ai360-u01-demo').read_text('ascii') == run, 'run marker')
    scope = manifest['input_scope']
    require(type(scope) is str and scope in ('text_only', 'text_and_txt'), 'input scope')
    template = manifest['template']
    require(type(template) is str and template in ('a_only', 'all_allow'), 'template')
    require(manifest.get('observation_error') is False, 'submission observation failure')
    targets = manifest['targets']
    require(type(targets) is dict and set(targets) == set(TARGETS), 'target inventory')
    ports = []
    for name in TARGETS:
        target = targets[name]
        require(type(target) is dict and set(target) == {'endpoint', 'run_id'}
                and target['run_id'] == run and type(target['endpoint']) is str, 'target scope')
        match = re.fullmatch(r'http://127\.0\.0\.1:([1-9][0-9]{0,4})/receive', target['endpoint'])
        require(match is not None and int(match[1]) <= 65535, 'target endpoint')
        ports.append(int(match[1]))
    require(len(set(ports)) == 2, 'duplicate targets')
    # status validates the immutable active chain without acquiring the runtime's held lock.
    published = ReleaseStore(root / 'releases').status()['published']
    require(published is not None and published['template'] == template, 'actual published template')
    version = published['release_id']
    require(published['catalog_version'] == version, 'actual catalog version')
    apps = [{'app_id': 'app-' + letter, 'display_name': '合成应用' + letter.upper(),
             'target_id': 'target-' + letter, 'action': 'deny' if letter == 'b' and template == 'a_only' else 'allow',
             'endpoint': targets['target-' + letter]['endpoint'], 'run_id': run} for letter in ('a', 'b')]
    digest = _sha(_canonical({'format_version': 1, 'version': version, 'apps': apps}).encode('ascii'))
    activation = {'status': 'activated', 'release_id': version, 'catalog_version': version,
                  'catalog_digest': digest, 'input_scope': scope}
    require(manifest['activation'] == activation, 'actual activation binding')
    return run, scope, template, version, digest


def _report(manifest, cases, expected_count, duplicates, counts, status):
    report = {'format_version': 1, 'status': status, 'run_id': manifest['run_id'],
              'input_scope': manifest['input_scope'], 'template': manifest['template'],
              'activation': manifest['activation'], 'case_count': len(cases), 'expected_count': expected_count,
              'cases': cases, 'duplicate_attempts': duplicates, 'database_counts': counts,
              'resource_inventory': manifest.get('resource_inventory', {'processes': [], 'ports': []}),
              'suite_sha256': _sha(SUITE_PATH.read_bytes()),
              'evidence_scope': 'synthetic local demonstration; raw logs and read-only SQLite checked before cleanup'}
    report['report_sha256'] = _sha(_canonical(report).encode('ascii'))
    return report


def verify_run(root, manifest, *, sealed=False):
    """Inspect live progress, or independently verify closed-window raw evidence."""
    try:
        require(type(sealed) is bool, 'sealed flag')
        return _verify_run(Path(root), manifest, sealed)
    except DemoVerificationError:
        raise
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError,
            sqlite3.Error, PolicyError) as exc:
        raise DemoVerificationError('demo evidence is missing or inconsistent') from exc


def _verify_run(root, manifest, sealed):
    run, input_scope, template, version, digest = _bindings(root, manifest)
    inventory = _inventory(manifest.get('resource_inventory', {'processes': [], 'ports': []}), required=sealed)
    if sealed:
        for target in manifest['targets'].values():
            require(int(target['endpoint'].split(':')[2].split('/')[0]) in inventory['ports'], 'receiver listener absent')
    suite = load_cases()
    by_id = {case['id']: case for case in suite['cases']}
    expected = [by_id[name] for name in suite['scopes'][input_scope]]
    receiver_records = {}
    receiver_order = {target: [] for target in TARGETS}
    for target in TARGETS:
        raw, records = _lines(root / (target + '.jsonl'))
        if sealed:
            seal = _json((root / (target + '-seal.json')).read_bytes())
            require(seal == {'run_id': run, 'target_id': target, 'endpoint': manifest['targets'][target]['endpoint'],
                             'count': len(records), 'invalid': False, 'log_sha256': _sha(raw)}, 'receiver seal')
        for record in records:
            require(type(record) is dict and record.get('run_id') == run and record.get('target_id') == target,
                    'receiver run/target')
            operation = record.get('operation')
            require(type(operation) is str and re.fullmatch('[a-f0-9]{32}', operation), 'receiver operation')
            require(operation not in receiver_records, 'duplicate receiver arrival')
            require(record.get('private_absent') is True and record.get('tokens_absent') is True,
                    'sensitive receiver arrival')
            receiver_records[operation] = record
            receiver_order[target].append(operation)
    _, observations = _lines(root / 'submission-observations.jsonl')
    database = root / 'experiment.sqlite3'
    require(database.is_file(), 'missing database')
    principal = 'windows-lab:' + _sha(EMPLOYEE_SID.encode('ascii'))
    business_scope = stable_scope('m1-managed-browser', principal, run)
    cases, duplicates, leaders, used_receivers = [], 0, {}, {t: [] for t in TARGETS}
    with closing(sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True)) as connection:
        connection.execute('PRAGMA query_only=ON')
        connection.execute('BEGIN')
        require(connection.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
                and not connection.execute('PRAGMA foreign_key_check').fetchall(), 'SQLite integrity')
        counts = {table: connection.execute('SELECT count(*) FROM ' + table).fetchone()[0] for table in TABLES}
        rows = connection.execute('SELECT request_id,action,details_json FROM audit_records ORDER BY audit_id').fetchall()
        decisions = [row for row in rows if row[1] == 'DECIDED']
        states = {row[0]: (row[1], row[2]) for row in connection.execute('SELECT request_id,decision,state FROM security_requests')}
        require(counts['security_events'] == 0 and len(states) == len(decisions), 'request inventory')
        require(all(row[0] in states for row in rows), 'unbound audit record')
        if not sealed and (len(observations) < len(decisions) or any(state[1] in ('READY', 'EXECUTING') for state in states.values())):
            return _report(manifest, [], len(expected), 0, counts, 'pending')
        require(len(observations) == len(decisions), 'submission observation inventory')
        require(all(type(observation) is dict for observation in observations), 'submission observation type')
        for decision_row, observation in zip(decisions, observations):
            request, _, encoded = decision_row
            details = json.loads(encoded)
            match = re.fullmatch(r'(m1g04|m2att):([a-f0-9]{32}):[a-f0-9]{32}', request)
            require(match is not None, 'request route')
            kind, operation = ('text' if match[1] == 'm1g04' else 'attachment'), match[2]
            event_rows = [row for row in rows if row[0] == request]
            actions = [row[1] for row in event_rows]
            duplicate = actions == ['DECIDED', 'OPERATION_DUPLICATE']
            if duplicate:
                require(operation in leaders and leaders[operation]['state'] in ('SUCCEEDED', 'UNKNOWN'),
                        'duplicate without prior execution claim')
                spec = leaders[operation]['spec']
            else:
                require(operation not in leaders and len(cases) < len(expected), 'extra operation')
                spec = expected[len(cases)]
            target = 'target-' + spec['app_id'][-1]
            raw = suite['samples'][spec['sample']].encode('utf-8')
            require(kind == spec['kind'], 'sample channel/order')
            observed_fields = {'run_id', 'operation', 'kind', 'app_id', 'length', 'sha256', 'status', 'outcome'}
            if kind == 'attachment':
                observed_fields.add('filename_sha256')
            require(set(observation) == observed_fields and observation['run_id'] == run
                    and observation['operation'] == operation and observation['kind'] == kind
                    and observation['app_id'] == spec['app_id'] and type(observation['length']) is int
                    and observation['length'] == len(raw) and observation['sha256'] == _sha(raw), 'observed sample bytes')
            if kind == 'attachment':
                require(observation['filename_sha256'] == _sha(spec['filename'].encode('utf-8')), 'observed attachment name')
            operation_kind = 'submit_attachment' if kind == 'attachment' else 'submit_text'
            require(details['audit_context'] == {'version': 1, 'scope_id': business_scope, 'principal_id': principal,
                    'adapter_id': 'm1-managed-browser', 'source_id': run, 'operation_kind': operation_kind}, 'trusted audit scope')
            require(details['application'] == {'app_id': spec['app_id'], 'target_id': target, 'version': version, 'digest': digest},
                    'application version binding')
            require(details['classification'] == {'category': spec['category'], 'level':
                    'unclassified' if spec['category'] == 'unmatched' else 'strictly_restricted'}, 'classification')
            if kind == 'attachment':
                require(details['attachment'] == {'kind': 'text_attachment', 'length': len(raw), 'sha256': _sha(raw)}, 'attachment audit')
            expected_block = spec['sample'] == 'private' or (spec['app_id'] == 'app-b' and template == 'a_only')
            stored_decision, state = states[request]
            require(stored_decision == ('deny' if expected_block else 'allow'), 'policy decision')
            claims = connection.execute('SELECT scope_id,operation_id,operation_kind,parameter_sha256,first_principal_ref '
                                        'FROM business_operations WHERE leader_request_id=?', (request,)).fetchall()
            attempts = connection.execute('SELECT scope_id,operation_id,principal_ref,disposition FROM operation_attempts '
                                          'WHERE attempt_request_id=?', (request,)).fetchall()
            receipts = connection.execute('SELECT receipt_version,receipt_json,receipt_sha256 FROM tool_result_receipts '
                                          'WHERE request_id=?', (request,)).fetchall()
            if duplicate:
                require(state == 'BLOCKED' and not claims and not receipts
                        and attempts == [(business_scope, operation, principal, 'DUPLICATE')], 'duplicate business binding')
                require(observation['status'] == 409 and observation['outcome'] == 'unknown', 'duplicate response')
                duplicates += 1
                continue
            if expected_block:
                require(state == 'BLOCKED' and actions == ['DECIDED'] and not claims and not attempts and not receipts,
                        'blocked business side effect')
                require(operation not in receiver_records, 'blocked actual arrival')
                require(observation['status'] == 403 and observation['outcome'] == 'not_executed', 'blocked response')
            else:
                require(state in ('SUCCEEDED', 'UNKNOWN') and actions == ['DECIDED', 'EXECUTION_CLAIMED', state], 'execution state')
                if kind == 'attachment':
                    parameters = json.dumps(['attachment-v1', spec['app_id'], target, _sha(raw), len(raw), spec['filename']],
                                            separators=(',', ':'), ensure_ascii=True)
                    parameter = _sha(parameters.encode('ascii'))
                else:
                    parameter = json.dumps([spec['app_id'], target, _sha(raw)], separators=(',', ':'), ensure_ascii=True)
                require(claims == [(business_scope, operation, operation_kind, fingerprint(operation_kind, parameter), principal)]
                        and attempts == [(business_scope, operation, principal, 'LEADER')], 'authoritative claim')
                received = receiver_records.get(operation)
                if state == 'UNKNOWN':
                    require(not receipts and observation['status'] == 503 and observation['outcome'] == 'unknown', 'UNKNOWN evidence')
                    if received is not None:
                        require(received['kind'] == kind and received['target_id'] == target
                                and received['length'] == len(raw) and received['sha256'] == _sha(raw), 'UNKNOWN arrival bytes')
                        if kind == 'attachment':
                            require(received['filename_sha256'] == _sha(spec['filename'].encode('utf-8')), 'UNKNOWN received filename')
                        used_receivers[target].append(operation)
                else:
                    require(received is not None and received['kind'] == kind and received['target_id'] == target
                            and received['length'] == len(raw) and received['sha256'] == _sha(raw)
                            and received['disposition'] == 'ack', 'successful actual arrival')
                    if kind == 'attachment':
                        require(received['filename_sha256'] == _sha(spec['filename'].encode('utf-8')), 'received filename')
                    require(len(receipts) == 1, 'success receipt missing')
                    receipt_version, receipt_json, receipt_hash = receipts[0]
                    require(receipt_version == 1 and canonical_receipt(json.loads(receipt_json), request_id=request) == receipt_json
                            and receipt_digest(receipt_json) == receipt_hash, 'success receipt integrity')
                    require(observation['status'] == 200 and observation['outcome'] == 'succeeded', 'successful response')
                    used_receivers[target].append(operation)
            cases.append({'id': spec['id'], 'state': state, 'kind': kind, 'app_id': spec['app_id']})
            leaders[operation] = {'spec': spec, 'state': state}
        require(receiver_order == used_receivers, 'extra or reordered actual arrival')
        require(counts['business_operations'] == sum(c['state'] in ('SUCCEEDED', 'UNKNOWN') for c in cases)
                and counts['operation_attempts'] == counts['business_operations'] + duplicates
                and counts['tool_result_receipts'] == sum(c['state'] == 'SUCCEEDED' for c in cases), 'business table inventory')
        if any(case['state'] == 'UNKNOWN' for case in cases):
            status = 'unknown'
        elif len(cases) != len(expected):
            require(not sealed, 'missing required cases')
            status = 'pending'
        else:
            status = 'verified_pending_cleanup' if sealed else 'ready_to_seal'
        return _report(manifest, cases, len(expected), duplicates, counts, status)


def finalize(report, cleanup):
    """Bind complete raw verification to every registered resource's cleanup."""
    try:
        require(type(report) is dict and report.get('status') == 'verified_pending_cleanup', 'closed verification required')
        unsigned = dict(report)
        original_hash = unsigned.pop('report_sha256')
        require(original_hash == _sha(_canonical(unsigned).encode('ascii')), 'verification digest')
        inventory = _inventory(report['resource_inventory'], required=True)
        require(type(cleanup) is dict and cleanup.get('run_id') == report['run_id'], 'cleanup run')
        require(all(cleanup.get(field) is True for field in ('services_exit_zero', 'profile_removed', 'scratch_removed')),
                'cleanup incomplete')
        processes = cleanup['process_checks']
        ports = cleanup['listener_checks']
        require(type(processes) is list and len(processes) == len(inventory['processes']), 'cleanup process inventory')
        require(type(ports) is list and len(ports) == len(inventory['ports']), 'cleanup listener inventory')
        observed = []
        for item in processes:
            require(type(item) is dict and set(item) == {'pid', 'creation_time', 'exited'} and item['exited'] is True,
                    'process not exited')
            require(type(item['pid']) is int and type(item['creation_time']) is str, 'cleanup process identity type')
            observed.append({'pid': item['pid'], 'creation_time': item['creation_time']})
        require(sorted(observed, key=lambda x: (x['pid'], x['creation_time'])) ==
                sorted(inventory['processes'], key=lambda x: (x['pid'], x['creation_time'])), 'cleanup process identity')
        require(all(type(item) is dict and set(item) == {'port', 'closed'} and type(item['port']) is int
                    and item['closed'] is True for item in ports)
                and sorted(item['port'] for item in ports) == sorted(inventory['ports']), 'listener not closed')
        result = dict(report, status='passed', cleanup=cleanup, precleanup_report_sha256=original_hash)
        result.pop('report_sha256')
        result['report_sha256'] = _sha(_canonical(result).encode('ascii'))
        return result
    except DemoVerificationError:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        raise DemoVerificationError('invalid cleanup evidence') from exc
