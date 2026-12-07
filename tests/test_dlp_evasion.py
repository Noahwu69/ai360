"""红队语料回归：规避变形后的合成机密必须被拦截，正常中文文本不得误报。

直接调用识别 worker 与脱敏函数（不起子进程），快且确定。
运行 ``pytest -s tests/test_dlp_evasion.py -k table`` 可打印修复前/后绕过率表。
"""
import pytest

import dlp_evasion_corpus as corpus
import dlp_evasion_harness as harness
from m2_text_redaction import scan_redaction

CASES = corpus.cases()
EVASIONS = [case for case in CASES if case.technique != 'plain']
CLEAR = harness.CLEAR


@pytest.fixture(scope='module')
def before_after():
    with harness.baseline():
        before_rows = harness.run(CASES)
    after_rows = harness.run(CASES)
    return before_rows, after_rows


@pytest.mark.parametrize('case', CASES, ids=[case.case_id for case in CASES])
def test_text_path_blocks(case):
    assert harness.classify_text(case.text) != CLEAR


TABLE_CASES = [(case, fmt) for case in CASES if case.cell is not None for fmt in ('csv', 'tsv')]


@pytest.mark.parametrize('case,fmt', TABLE_CASES,
                         ids=[f'{case.case_id}-{fmt}' for case, fmt in TABLE_CASES])
def test_table_path_blocks(case, fmt):
    if case.family == 'resident_id_labeled':
        pytest.skip('表格单元格按设计不识别身份证字段（由列名处理），对照组同样为 CLEAR')
    assert harness.classify_table(case.cell, fmt) != CLEAR


@pytest.mark.parametrize('case', CASES, ids=[case.case_id for case in CASES])
def test_redaction_never_returns_residual_secret(case):
    outcome = harness.redact(case.text, case.core)
    assert outcome != 'LEAK'
    if outcome == 'redacted':
        candidate, count = scan_redaction(case.text)
        assert count >= 1
        # 脱敏结果本身再过一遍识别：不得还能识别出机密（限制标记除外）。
        assert harness.classify_text(candidate) in (CLEAR, 2)


@pytest.mark.parametrize('technique', ['zwsp_200b', 'fullwidth', 'cyrillic_p_prefix', 'html_decimal_all',
                                       'percent_all', 'base64_std', 'split_2_lines'])
def test_github_token_variants_are_redacted_not_refused(technique):
    case = next(c for c in CASES if c.family == 'github_token' and c.technique == technique)
    candidate, count = scan_redaction(case.text)
    assert count == 1
    assert candidate == '请帮我检查一下这段配置：[GITHUB TOKEN REDACTED]，谢谢。'


def test_redaction_keeps_original_spelling_outside_spans():
    token = corpus.gh_classic()
    text = '（全角括号）：请看——' + token[:5] + '\u200b' + token[5:] + '。ＡＢＣ，１２３'
    candidate, count = scan_redaction(text)
    assert count == 1
    assert candidate == '（全角括号）：请看——[GITHUB TOKEN REDACTED]。ＡＢＣ，１２３'


def test_phone_with_separators_is_redacted_over_full_original_span():
    text = '下面是联系人信息\n手机: 138\u3000０013—8000\n谢谢'
    candidate, _ = scan_redaction(text)
    assert candidate == '下面是联系人信息\n手机: [PHONE REDACTED]\n谢谢'


def test_bidi_override_fails_closed():
    token = corpus.gh_classic()
    assert harness.classify_text('x' + token[:9] + '\u202e' + token[9:]) == 0
    with pytest.raises(ValueError):
        scan_redaction('x' + token[:9] + '\u202e' + token[9:])


def test_unsupported_or_truncated_private_key_is_blocked_and_not_redacted():
    dsa = corpus._pem('DSA PRIVATE' + ' KEY', 'dsa')
    truncated = '\n'.join(corpus.pkcs8().split('\n')[:-1])
    token = corpus.gh_classic()
    for text in (dsa, truncated):
        assert harness.classify_text(text) == 3
        # 即使同时有可脱敏的令牌，也不得产出仍含私钥的「脱敏结果」。
        with pytest.raises(ValueError):
            scan_redaction(text + '\n' + token)


@pytest.mark.parametrize('text', corpus.BENIGN, ids=range(len(corpus.BENIGN)))
def test_benign_chinese_text_stays_clear(text):
    assert harness.classify_text(text) == CLEAR
    with pytest.raises(ValueError, match='no supported sensitive content'):
        scan_redaction(text)


@pytest.mark.parametrize('text', [t for t in corpus.BENIGN if '\n' not in t and len(t) < 400],
                         ids=lambda t: t[:12])
def test_benign_text_in_table_cell_stays_clear(text):
    assert harness.classify_table(text, 'csv') == CLEAR


def test_plain_controls_unchanged_by_baseline_switch(before_after):
    before_rows, after_rows = before_after
    for before, after in zip(before_rows, after_rows):
        if before['technique'] == 'plain':
            assert before['text'] == after['text'], before['case']


def test_bypass_rate_table(before_after, capsys):
    before_rows, after_rows = before_after
    before, after = harness.summarize(before_rows), harness.summarize(after_rows)
    table = harness.rate_table(before, after)
    with capsys.disabled():
        print('\n' + table)
    # 修复前：几乎全部规避手法都能绕过；修复后：零绕过、零残留。
    assert before['text'][0] >= 0.9 * before['text'][1]
    assert before['csv'][0] == before['csv'][1] > 0
    assert before['tsv'][0] == before['tsv'][1] > 0
    assert before['redaction_leak'][0] >= 0.8 * before['redaction_leak'][1]
    for key in ('text', 'csv', 'tsv', 'redaction_leak'):
        assert after[key][0] == 0, (key, after[key][2])
