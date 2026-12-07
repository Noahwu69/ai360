"""U01 end to end on Linux: wizard predictions, real host/runtime/receivers, sealed verification.

DemoHost is Windows-only because it launches Edge and reads Win32 process identity.
This test replaces exactly those primitives with /proc equivalents and a fake
``msedge.exe`` that just sleeps, then submits the suite through the managed
browser's own ticket API (the calls the page makes), so the real release store,
policy runtime, classifier subprocess, receiver subprocesses, SQLite store,
verify_run/finalize and the wizard dashboard all run unmodified.
"""
import base64
import os
from pathlib import Path
import signal
import sys

import pytest

import m2_demo_host
from m2_demo_host import DemoHost
from m2_demo_verify import load_cases
from m2_setup_wizard import actual_lines, expected_action, impact_cases
from m2_text_attachment import parse_attachment

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith('linux') or not Path('/proc/self/stat').is_file(),
    reason='the harness substitutes Win32 process identity with Linux /proc')


def _stat(pid):
    try:
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    except FileNotFoundError:
        return None
    return fields[0], fields[19]  # state, start time in clock ticks since boot


def _creation(pid):
    found = _stat(pid)
    if found is None:
        raise m2_demo_host.DemoError('process identity unavailable')
    return found[1]


def _alive(pid, creation):
    found = _stat(pid)
    return found is not None and found[0] != 'Z' and found[1] == creation


def _terminate(pid, creation):
    if _alive(pid, creation):
        os.kill(pid, signal.SIGTERM)


@pytest.fixture
def linux_host(monkeypatch, tmp_path):
    monkeypatch.setattr(m2_demo_host, '_require_windows', lambda: None)
    monkeypatch.setattr(m2_demo_host, '_process_creation', _creation)
    monkeypatch.setattr(m2_demo_host, '_alive', _alive)
    monkeypatch.setattr(m2_demo_host, '_terminate_owned', _terminate)
    monkeypatch.setattr(m2_demo_host, '_descendants', lambda parent: [])
    edge = tmp_path / 'edge' / 'msedge.exe'
    edge.parent.mkdir()
    edge.write_text('#!/bin/sh\nexec sleep 120\n')
    edge.chmod(0o755)
    hosts = []

    def make(scope, template):
        host = DemoHost(tmp_path / 'local-demo' / 'active', scope, template, edge)
        hosts.append(host)
        return host

    (tmp_path / 'local-demo').mkdir()
    yield make
    for host in hosts:
        if host.state in ('activated', 'published', 'prepared', 'failed'):
            try:
                host.stop()
            except Exception:
                pass


def _submit(server, cookie, spec, text):
    if spec['kind'] == 'text':
        _, ticket = server.new_operation(text, spec['app_id'])
        return ticket, server.submit(cookie, text, ticket, spec['app_id'])
    attachment = parse_attachment(spec['filename'], base64.b64encode(text.encode('utf-8')).decode('ascii'))
    _, ticket = server.new_attachment_operation(attachment, spec['app_id'])
    return ticket, server.submit_attachment(cookie, attachment, ticket, spec['app_id'])


@pytest.mark.parametrize('scope,template', [
    ('text_only', 'a_only'), ('text_only', 'all_allow'),
    ('text_and_txt', 'a_only'), ('text_and_txt', 'all_allow'),
])
def test_u01_suite_runs_end_to_end_and_seals_as_passed(linux_host, scope, template):
    from m2_tsv_audit import open_dashboard, open_snapshot

    suite = load_cases()
    specs = {case['id']: case for case in suite['cases']}
    host = linux_host(scope, template)
    # The TXT files offered to the operator are the suite's sample bytes.
    assert (host.root / 'samples' / 'control.txt').read_text('utf-8') == suite['samples']['normal']
    assert (host.root / 'samples' / 'restricted.txt').read_text('utf-8') == suite['samples']['private']

    cases = impact_cases(host.preview(), scope)
    published = host.publish(confirm=True)
    activation = dict(host.start())
    assert activation['release_id'] == published['release_id'] and activation['input_scope'] == scope
    cookie = host.server.sessions.exchange(host.issue_bootstrap())
    assert cookie

    for case in cases:
        spec = specs[case.id]
        _, (status, _) = _submit(host.server, cookie, spec, suite['samples'][spec['sample']])
        assert status == (200 if case.action == 'allow' else 403), case.id
    assert host.live_verify()['status'] == 'ready_to_seal'

    result = host.stop(verify=True)
    assert result['status'] == 'passed'
    assert [row['state'] for row in result['cases']] == [
        'SUCCEEDED' if expected_action(specs[case.id], template) == 'allow' else 'BLOCKED' for case in cases]
    assert result['cleanup']['scratch_removed'] and result['cleanup']['profile_removed']
    assert not host.root.exists()
    lines = actual_lines(result, cases, host.run_id, template, activation)
    assert len(lines) == len(cases)

    viewer = result['audit_viewer']
    with open_snapshot(viewer['evidence'], viewer['run_id'], viewer['sha256']) as timeline:
        dashboard = open_dashboard(viewer['evidence'], viewer['run_id'], viewer['sha256'],
                                   viewer['dashboard_sha256'], timeline)
        channels = 1 if scope == 'text_only' else 2
        assert dashboard._summary['coverage'] == {'verified': channels, 'total': channels}
        assert dashboard._summary['unknown'] == 0
        assert dashboard._summary['blocked'] == sum(case.action == 'deny' for case in cases)


def test_u01_duplicate_resubmission_is_counted_not_resent(linux_host):
    suite = load_cases()
    specs = {case['id']: case for case in suite['cases']}
    host = linux_host('text_only', 'all_allow')
    cases = impact_cases(host.preview(), 'text_only')
    host.publish(confirm=True)
    host.start()
    cookie = host.server.sessions.exchange(host.issue_bootstrap())
    first = specs[cases[0].id]
    text = suite['samples'][first['sample']]
    ticket, (status, _) = _submit(host.server, cookie, first, text)
    assert status == 200
    # Replaying the same ticket (a double click / retry) must not reach the receiver again.
    assert host.server.submit(cookie, text, ticket, first['app_id'])[0] == 409
    for case in cases[1:]:
        spec = specs[case.id]
        _submit(host.server, cookie, spec, suite['samples'][spec['sample']])
    result = host.stop(verify=True)
    assert result['status'] == 'passed' and result['duplicate_attempts'] == 1
    assert (Path(result['audit_viewer']['evidence']) / 'target-a.jsonl').read_bytes().count(b'\n') == 1


def test_u01_incomplete_run_is_not_reported_as_passed(linux_host):
    host = linux_host('text_only', 'a_only')
    cases = impact_cases(host.preview(), 'text_only')
    host.publish(confirm=True)
    host.start()
    cookie = host.server.sessions.exchange(host.issue_bootstrap())
    spec = {case['id']: case for case in load_cases()['cases']}[cases[0].id]
    _submit(host.server, cookie, spec, load_cases()['samples'][spec['sample']])
    assert host.live_verify()['status'] == 'pending'
    result = host.stop(verify=True)
    assert result['status'] == 'failed'
    assert result['cleanup']['scratch_removed']
