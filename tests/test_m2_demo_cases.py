"""The fixed U01 demo suite: file, schema, synthetic samples and wizard predictions."""
import base64
import copy
import json
import os
import re

import pytest

import m2_demo_cases_build
import m2_demo_verify
import m2_setup_wizard
from m1_text_classification import ClassificationOutcome, TextClassifier, github_token_spans
from m2_demo_host import NORMAL, RESTRICTED, DemoError, DemoHost
from m2_demo_verify import DemoVerificationError, load_cases


def _write_suite(tmp_path, monkeypatch, value):
    path = tmp_path / 'm2_demo_cases.json'
    path.write_bytes(value if type(value) is bytes else json.dumps(value, ensure_ascii=False).encode('utf-8'))
    monkeypatch.setattr(m2_demo_verify, 'SUITE_PATH', path)
    return path


def test_committed_suite_matches_generator(capsys):
    assert m2_demo_cases_build.main([]) == 0
    assert '校验通过' in capsys.readouterr().out
    assert json.loads(m2_demo_verify.SUITE_PATH.read_bytes()) == m2_demo_cases_build.build_suite()


def test_suite_shape_used_by_wizard_verifier_and_dashboard():
    suite = load_cases()
    by_id = {case['id']: case for case in suite['cases']}
    assert suite['scopes']['text_only'] == ['normal_text', 'private_text', 'policy_text']
    assert suite['scopes']['text_and_txt'] == [
        'normal_text', 'private_text', 'policy_text',
        'normal_attachment', 'private_attachment', 'policy_attachment']
    # m2_wizard_dashboard derives coverage from these id stems per channel.
    for channel in ('text', 'attachment'):
        assert by_id['normal_' + channel]['sample'] == 'normal'
        assert by_id['private_' + channel]['sample'] == 'private'
        assert by_id['policy_' + channel]['app_id'] == 'app-b'
    # The TXT files the host writes into samples/ carry exactly these bytes.
    assert by_id['normal_attachment']['filename'] == 'control.txt'
    assert by_id['private_attachment']['filename'] == 'restricted.txt'
    assert suite['samples'] == {'normal': NORMAL, 'private': RESTRICTED}


def test_categories_match_the_real_classifier():
    classifier = TextClassifier()
    try:
        outcomes = {name: classifier.classify(text) for name, text in load_cases()['samples'].items()}
    finally:
        classifier.close()
    assert outcomes == {'normal': ClassificationOutcome.CLEAR, 'private': ClassificationOutcome.RSA_PRIVATE_KEY}
    for case in load_cases()['cases']:
        assert case['category'] == ('unmatched' if case['sample'] == 'normal' else 'rsa_private_key')


def test_classifier_reaps_worker_before_reading_its_exit_code(monkeypatch):
    # Regression: on POSIX the worker sentinel (a pipe) can fire before the child is
    # reaped, so exitcode still reads None and a clean CLEAR became ERROR (fail-closed
    # 503 for the first submission of a run). Force that ordering deterministically
    # in this (parent) process only.
    from multiprocessing.process import BaseProcess

    real_exitcode, real_join = BaseProcess.exitcode, BaseProcess.join

    def join(self, timeout=None):
        real_join(self, timeout)
        self._test_reaped = True

    monkeypatch.setattr(BaseProcess, 'exitcode', property(
        lambda self: real_exitcode.fget(self) if getattr(self, '_test_reaped', False) else None))
    monkeypatch.setattr(BaseProcess, 'join', join)
    classifier = TextClassifier()
    try:
        assert classifier.classify(NORMAL) is ClassificationOutcome.CLEAR
        assert classifier.classify(RESTRICTED) is ClassificationOutcome.RSA_PRIVATE_KEY
    finally:
        classifier.close()


def test_samples_are_synthetic_and_contain_no_real_credential_formats():
    raw = m2_demo_verify.SUITE_PATH.read_text('utf-8')
    samples = load_cases()['samples']
    for text in samples.values():
        assert github_token_spans(text) == ()
    # Provider formats that secret scanning / push protection recognizes.
    for pattern in (r'gh[pousr]_[A-Za-z0-9]{20,}', r'github_pat_', r'AKIA[0-9A-Z]{16}', r'xox[baprs]-',
                    r'sk-[A-Za-z0-9]{20,}', r'AIza[0-9A-Za-z_-]{35}', r'glpat-'):
        assert re.search(pattern, raw) is None, pattern
    # The PEM-shaped sample is a canary: its body is a short ASCII label, not DER key material.
    body = samples['private'].splitlines()[1]
    assert base64.b64decode(body) == b'AI360-D05-RSA-canary'


def test_missing_suite_has_a_clear_chinese_error(tmp_path, monkeypatch):
    monkeypatch.setattr(m2_demo_verify, 'SUITE_PATH', tmp_path / 'm2_demo_cases.json')
    with pytest.raises(DemoVerificationError, match='缺少演示样例文件 m2_demo_cases.json.*m2_demo_cases_build.py'):
        load_cases()


def _mutations():
    def case(index, **changes):
        def apply(suite):
            suite['cases'][index].update(changes)
            for key, value in changes.items():
                if value is None:
                    del suite['cases'][index][key]
        return apply

    def top(key, value):
        def apply(suite):
            if value is None:
                del suite[key]
            else:
                suite[key] = value
        return apply

    def scope(name, ids):
        def apply(suite):
            suite['scopes'][name] = ids
        return apply

    return {
        'format_version': top('format_version', 2),
        'format_version_bool': top('format_version', True),
        'missing_scopes': top('scopes', None),
        'extra_key': top('extra', 1),
        'samples_missing_private': top('samples', {'normal': NORMAL}),
        'empty_sample': top('samples', {'normal': '', 'private': RESTRICTED}),
        'cases_not_list': top('cases', {}),
        'unknown_kind': case(0, kind='csv'),
        'unknown_app': case(0, app_id='app-c'),
        'unknown_sample': case(0, sample='other'),
        'unknown_category': case(1, category='github_pat'),
        'private_marked_unmatched': case(1, category='unmatched'),
        'attachment_without_filename': case(3, filename=None),
        'text_with_filename': case(0, filename='control.txt'),
        'wrong_attachment_file': case(4, filename='control.txt'),
        'bad_id': case(0, id='Normal Text'),
        'duplicate_id': case(1, id='normal_text'),
        'scope_unknown_id': scope('text_only', ['normal_text', 'nope']),
        'scope_duplicate_id': scope('text_only', ['normal_text', 'normal_text']),
        'scope_empty': scope('text_and_txt', []),
        'text_only_with_attachment': scope('text_only', ['normal_text', 'normal_attachment']),
    }


@pytest.mark.parametrize('name', sorted(_mutations()))
def test_invalid_suites_are_rejected_with_a_regeneration_hint(name, tmp_path, monkeypatch):
    suite = copy.deepcopy(m2_demo_cases_build.build_suite())
    _mutations()[name](suite)
    _write_suite(tmp_path, monkeypatch, suite)
    with pytest.raises(DemoVerificationError, match='无效.*m2_demo_cases_build.py --write'):
        load_cases()


@pytest.mark.parametrize('raw', [b'{', b'\xff\xfe', b'{"format_version":1,"format_version":1}', b'[]'])
def test_malformed_suite_files_are_rejected(raw, tmp_path, monkeypatch):
    _write_suite(tmp_path, monkeypatch, raw)
    with pytest.raises(DemoVerificationError, match='无效'):
        load_cases()


def test_generator_write_is_idempotent(tmp_path, monkeypatch, capsys):
    path = tmp_path / 'm2_demo_cases.json'
    monkeypatch.setattr(m2_demo_cases_build, 'SUITE_PATH', path)
    assert m2_demo_cases_build.main([]) == 1
    assert m2_demo_cases_build.main(['--write']) == 0
    assert path.read_bytes() == m2_demo_cases_build.render()
    assert m2_demo_cases_build.main(['--write']) == 0
    assert '未改动' in capsys.readouterr().out
    # A CRLF checkout is the same suite, not drift.
    path.write_bytes(path.read_bytes().replace(b'\n', b'\r\n'))
    assert m2_demo_cases_build.main([]) == 0
    path.write_bytes(path.read_bytes().replace('普通办公对照'.encode(), '已改动'.encode()))
    assert m2_demo_cases_build.main([]) == 1


def test_wizard_self_check_runs_on_any_platform(capsys):
    assert m2_setup_wizard.main(['--check']) == 0
    out = capsys.readouterr().out
    assert '自检通过' in out
    assert out.count('预测 ') == 2 * (3 + 6)


@pytest.mark.parametrize('template', ['a_only', 'all_allow'])
@pytest.mark.parametrize('scope', ['text_only', 'text_and_txt'])
def test_wizard_predictions_equal_what_the_verifier_requires(scope, template, tmp_path):
    store = m2_setup_wizard.ReleaseStore(tmp_path)
    store.initialize()
    specs = {case['id']: case for case in load_cases()['cases']}
    cases = m2_setup_wizard.impact_cases(store.preview(template=template), scope)
    assert [case.id for case in cases] == load_cases()['scopes'][scope]
    for case in cases:
        assert case.action == m2_setup_wizard.expected_action(specs[case.id], template)


def test_wizard_preflight_rejects_suite_that_drifted_from_host(monkeypatch):
    monkeypatch.setattr(m2_setup_wizard, 'NORMAL', '另一段文本')
    with pytest.raises(DemoVerificationError, match='不一致'):
        m2_setup_wizard.preflight()
    assert m2_setup_wizard.main(['--check']) == 1


def test_wizard_check_reports_missing_suite(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(m2_demo_verify, 'SUITE_PATH', tmp_path / 'm2_demo_cases.json')
    assert m2_setup_wizard.main(['--check']) == 1
    assert '缺少演示样例文件' in capsys.readouterr().err


@pytest.mark.skipif(os.name == 'nt', reason='checks the non-Windows refusal')
def test_wizard_refuses_non_windows_with_a_message_not_a_traceback(capsys):
    assert m2_setup_wizard.main([r'C:\Program Files\Microsoft\Edge\msedge.exe']) == 1
    captured = capsys.readouterr()
    assert '仅支持 Windows' in captured.err and '--check' in captured.err
    assert 'Traceback' not in captured.out + captured.err


@pytest.mark.skipif(os.name == 'nt', reason='checks the non-Windows refusal')
def test_demo_host_refuses_non_windows_before_creating_anything(tmp_path):
    with pytest.raises(DemoError, match='仅支持 Windows'):
        DemoHost(tmp_path / 'active', 'text_only', 'a_only', tmp_path / 'msedge.exe')
    assert not (tmp_path / 'active').exists()
