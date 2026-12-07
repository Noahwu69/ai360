"""检测视图（dlp_normalization）的单元测试：位置映射、边界与 fail-closed 行为。"""
import base64
import time

import pytest

import dlp_evasion_corpus as corpus
from dlp_normalization import (
    MAX_VIEW_LENGTH, NormalizationRefused, armor_outcome, classify_with_views, detection_view,
    most_restrictive,
)


def test_unchanged_text_is_identity():
    for text in ('hello world', 'line1\r\nline2\n', '\t-----BEGIN-----\n'):
        view = detection_view(text)
        assert view.text == text and not view.changed
        assert view.original_span(0, len(text)) == (0, len(text))


@pytest.mark.parametrize('char', ['\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad', '\u180e',
                                  '\ufe0f', '\U000e0061', '\u3164', '\u034f', '\u200e', '\u200f',
                                  '\u202a', '\u202c', '\u2066', '\u2069'])
def test_ignorable_characters_are_removed_and_mapped(char):
    text = 'ab' + char + 'cd'
    view = detection_view(text)
    assert view.text == 'abcd'
    # 视图中的 "bc" 映射回原文时必须覆盖中间被删掉的字符。
    assert view.original_span(1, 3) == (1, 4)


def test_nfkc_homoglyph_digits_and_dashes():
    assert detection_view('ｇｈｐ＿').text == 'ghp_'
    assert detection_view('\U0001d420\U0001d421\U0001d429').text == 'ghp'
    assert detection_view('gh\u0440_ \u0391\u03a1\u0399').text == 'ghp_ API'
    assert detection_view('\u0661\u0663\u0668').text == '138'          # Arabic-Indic digits
    assert detection_view('a\u2014b\u2212c\uff0dd').text == 'a-b-c-d'
    assert detection_view('g\u0301hp').text == 'ghp'                    # combining mark on ASCII
    assert detection_view('中文，标点：').text == '中文,标点:'


def test_chinese_and_other_scripts_are_otherwise_kept():
    text = '中文内容 العربية עברית 한국어 日本語'
    assert detection_view(text).text == text


def test_bidi_override_is_refused_even_when_encoded():
    for text in ('a\u202eb', 'a\u202db', 'a&#8238;b', 'a%E2%80%AEb'):
        with pytest.raises(NormalizationRefused):
            detection_view(text)


def test_html_and_percent_decoding_map_to_encoded_span():
    view = detection_view('x&#103;&#x68;p&lowbar;y')
    assert view.text == 'xghp_y'
    assert view.original_span(1, 2) == (1, 7)          # "g" <- "&#103;"
    view = detection_view('a%E6%89%8Bb')
    assert view.text == 'a手b'
    assert view.original_span(1, 2) == (1, 10)


def test_invalid_percent_and_unknown_entities_are_kept():
    assert detection_view('100%FF%').text == '100%FF%'
    assert detection_view('&notanentity; &amp').text == '&notanentity; &amp'


def test_nested_encoding_is_bounded():
    assert detection_view('%255F').text == '_'               # 两层
    assert detection_view('%25255F').text == '_'             # 三层
    with pytest.raises(NormalizationRefused):
        detection_view('%2525255F')                          # 四层：fail closed


def test_base64_only_printable_text_outside_armor():
    hello = base64.b64encode('手机: 13800138000'.encode()).decode()
    view = detection_view('x ' + hello + ' y')
    assert view.text == 'x 手机: 13800138000 y'
    assert view.original_span(2, 4) == (2, 2 + len(hello))
    binary = base64.b64encode(bytes(range(200, 248))).decode()
    assert detection_view(binary).text == binary
    short = base64.b64encode(b'hi').decode()
    assert detection_view(short).text == short
    # PEM 正文绝不解码：仓库演示用的 RSA 正文恰好是可打印文本的 base64。
    from m2_demo_host import RESTRICTED
    assert detection_view(RESTRICTED).text == RESTRICTED


@pytest.mark.parametrize('text,joined', [
    ('138 0013 8000', '13800138000'),
    ('138-0013-8000', '13800138000'),
    ('138.0013.8000', '13800138000'),
    ('138、0013、8000', '13800138000'),
    ('1 3 8 0 0 1 3 8 0 0 0', '13800138000'),
    ('138 0013 8000 139 0013 9000', '13800138000 13900139000'),
    ('110105 19491231 002X', '11010519491231002X'),
    ('1101 0519 4912 3100 2X', '11010519491231002X'),
])
def test_digit_groups_join_only_for_phone_and_id_shapes(text, joined):
    assert detection_view(text).text == joined


@pytest.mark.parametrize('text', [
    '13,800,138,000', '2024-01-15', '15 18 20 19 17 1', '1.13812345678', '192.168.100.200',
    '12 34 56 78 90 1', '1 2 3 4 5 6 7 8 9 0 1 2', '128 0013 8000',
])
def test_digit_groups_not_joined_otherwise(text):
    assert detection_view(text).text == text


def test_split_token_rejoined_only_at_exact_length():
    token = corpus.gh_classic()
    view = detection_view(token[:18] + '\n    ' + token[18:])
    assert view.text == token
    assert detection_view(token + '\nmore').text == token + '\nmore'
    prose = 'ghp_ followed by thirty six letters and digits'
    assert detection_view(prose).text == prose
    short_pieces = 'ghp_abc def ghi jkl mno pqr stu vwx yz0 123'
    assert detection_view(short_pieces).text == short_pieces


def test_single_line_and_json_pem_are_resplit():
    lines = corpus.pkcs8().split('\n')
    view = detection_view(' '.join(lines))
    assert [line for line in view.text.split('\n') if line] == lines
    escaped = '{"k": "' + '\\n'.join(lines).replace('/', '\\/') + '\\n"}'
    view = detection_view(escaped)
    assert lines[0] in view.text.split('\n') and lines[-1] in view.text.split('\n')


def test_armor_outcome_requires_key_material():
    pem = corpus.rsa()
    assert armor_outcome(pem) == 4
    assert armor_outcome('\n'.join(pem.split('\n')[:2])) == 4             # truncated
    assert armor_outcome(pem.split('\n', 1)[1]) == 4                       # BEGIN cut off
    assert armor_outcome(corpus._pem('PGP PRIVATE' + ' KEY BLOCK', 'pgp')) == 3
    assert armor_outcome('-----BEGIN PRIVATE' + ' KEY----- 请勿粘贴') == 0
    assert armor_outcome('BEGIN PRIVATE KEY') == 0


def test_mapped_spans_merge_containment_and_refuse_partial_overlap():
    token = corpus.gh_classic()
    wrapped = base64.b64encode((token + ' ' + token).encode()).decode()
    view = detection_view(wrapped)
    first = view.text.index(token)
    second = view.text.index(token, first + 1)
    spans = view.map_spans([(first, first + 40, 'a'), (second, second + 40, 'b')])
    assert spans == [(0, len(wrapped), 'a')]
    view = detection_view('ab\u200bcd')
    with pytest.raises(NormalizationRefused):
        view.map_spans([(0, 3, 'x'), (2, 4, 'y')])


def test_view_size_is_bounded():
    with pytest.raises(NormalizationRefused):
        detection_view('\ufdfa' * 2048)          # NFKC 扩展为 18 个字符
    assert len(detection_view('\ufdfa' * 3).text) <= MAX_VIEW_LENGTH


@pytest.mark.parametrize('text', [
    '-' * 2048, 'A' * 2048, '=' * 2048, '%' * 2048, '&#' * 1024, '1-' * 1024, 'ghp_' * 512,
    'a\n' * 1024, '1 ' * 1023 + 'X', '-----BEGIN ' * 186, '中文内容，测试。' * 256,
    ('ghp_ＡＢＣ&#x41;%41\u200b138-0013-8000 ' * 60)[:2048],
])
def test_adversarial_inputs_are_fast(text):
    start = time.perf_counter()
    try:
        detection_view(text)
    except NormalizationRefused:
        pass
    assert time.perf_counter() - start < 0.25


def test_most_restrictive_precedence():
    assert most_restrictive([1, 1]) == 1
    assert most_restrictive([1, 7, 3]) == 3
    assert most_restrictive([12, 0]) == 0
    assert most_restrictive([1, 17]) == 17      # 后续新增的识别码同样不会被 CLEAR 覆盖
    assert most_restrictive([2, 7]) == 2


def test_classify_with_views_raw_and_view_both_count():
    seen = []

    def one(text):
        seen.append(text)
        return 7 if text == 'ghp' else 1
    assert classify_with_views(one, 'gh\u200bp') == 7
    assert seen == ['gh\u200bp', 'ghp']
    seen.clear()
    assert classify_with_views(one, 'plain') == 1
    assert seen == ['plain']                       # 视图未变化时只跑一次
    assert classify_with_views(one, 'x\u202ey') == 0


# --- 第二轮：中文数字、at/dot 拼写、JSON \uXXXX、+86 / 0086 / 括号区号 --------------

def test_json_unicode_escapes_decode_and_map_to_escape():
    view = detection_view('{"t": "\\u0067\\u0068\\u0070\\u005fabc"}')
    assert view.text == '{"t": "ghp_abc"}'
    assert view.original_span(7, 8) == (7, 13)                  # "g" <- "\u0067"
    assert detection_view('\\ud83d\\ude00').text == '\U0001f600'   # 代理对合成一个字符
    for literal in ('\\ud800 x', '\\\\u0067', '\\u12', 'C:\\users\\x'):
        assert detection_view(literal).text == literal           # 孤立代理、转义的反斜杠、不完整转义
    with pytest.raises(NormalizationRefused):
        detection_view('a\\u202eb')                              # 解码出的 RLO 同样拒绝


@pytest.mark.parametrize('text,expected', [
    ('一三五一七四七四二零零', '13517474200'),
    ('壹伍零零零陆零零零叁肆', '15000600034'),
    ('一8六4零6二4八5零', '18640624850'),
    ('幺九九四三三二三八六二', '19943323862'),
    ('一五〇四六〇五四六一八', '15046054618'),
    ('一三八 零零一三 八零零零', '138 0013 8000'.replace(' ', '')),
    ('叁壹零壹壹伍壹玖捌伍零玖壹柒柒陆玖叁', '310115198509177693'),
    ('四四零一零六一九九零零七二四九九零X', '44010619900724990X'),
])
def test_chinese_numerals_spelling_a_phone_or_id_become_digits(text, expected):
    view = detection_view('手机号: ' + text)
    assert view.text == '手机号: ' + expected
    assert view.original_span(5, len(view.text)) == (5, 5 + len(text))


@pytest.mark.parametrize('text', [
    '二〇二六年十二月七日召开年度总结会。', '预算一千三百八十万元，分三期拨付。', '一三八班的同学请到三〇一教室集合。',
    '金额（大写）：壹拾叁万捌仟元整', '一二三四五六七八九零一', '一九九零年', '第一三八号',
])
def test_chinese_numerals_otherwise_kept(text):
    view = detection_view(text).text
    assert not any(c.isdigit() and c.isascii() for c in view)
    assert view == detection_view(text.replace('一', 'a')).text.replace('a', '一')


@pytest.mark.parametrize('text,expected', [
    ('+86 130 2895 9415', '13028959415'),
    ('+86-15029462833', '15029462833'),
    ('008617769103852', '17769103852'),
    ('(+86) 138-0013-8000', '13800138000'),
    ('（＋86）13800138000', '13800138000'),
    ('(150)2328-7628', '15023287628'),
    ('135。2271。9735', '13522719735'),
    ('199～3435～2659', '19934352659'),
])
def test_phone_country_code_parens_and_cjk_separators(text, expected):
    view = detection_view('手机号: ' + text)
    assert view.text == '手机号: ' + expected
    # 国家码、括号与分隔符都并入映射范围，脱敏时整体替换。
    assert view.original_span(5, len(view.text)) == (5, 5 + len(text))


@pytest.mark.parametrize('text', [
    '+1 415 555 0100', '+86 10 6358 8479', '0086-21-1234-5678', '(010)6358-8479', '公司总机：010-63588479',
    '订单 +86138001380001', '(150)abc', '1。13800138000', '客服热线：400-444-9733', 'ISBN 978-7-152-42299-7',
])
def test_phone_prefix_and_parens_not_applied_otherwise(text):
    assert detection_view(text).text == text.replace('：', ':')


@pytest.mark.parametrize('text,expected', [
    ('wuxia48 at corp dot example dot com', 'wuxia48@corp.example.com'),
    ('wangfang89(at)example(dot)org', 'wangfang89@example.org'),
    ('chenjing00 [at] example [dot] net', 'chenjing00@example.net'),
    ('wangfang89（at）example（dot）org', 'wangfang89@example.org'),
    ('a【at】b【dot】cn', 'a@b.cn'),
    ('lina67 艾特 example 点 org', 'lina67@example.org'),
    ('zhangwei75 @ example . org', 'zhangwei75@example.org'),
    ('huangtao35&#64;example dot org', 'huangtao35@example.org'),
    ('yang.lei06\\u0040example.net', 'yang.lei06@example.net'),
])
def test_spelled_out_email_is_rewritten(text, expected):
    view = detection_view('邮箱: ' + text)
    assert view.text == '邮箱: ' + expected
    assert view.original_span(4, len(view.text)) == (4, 4 + len(text))


@pytest.mark.parametrize('text', [
    'take a look at example.com', 'meet at 5 dot 30', 'price: 10 at 5 dot 5', 'user at localhost',
    'a (at) b', '苹果 3 斤 @ 5.5 元', '@王经理 请于周五前回复', "@app.route('/health')",
    'git clone git@github.com:acme/infra.git', 'npm install @types/node@20.11.0', '我在 5 点 到',
    'email me at work', 'wu.xia02#example.cn',
])
def test_spelled_out_email_not_applied_otherwise(text):
    assert detection_view(text).text == text


def test_split_token_shell_continuation_hyphens_and_short_pieces():
    token = corpus.gh_classic()
    assert detection_view(token[:20] + '\\\n' + token[20:]).text == token
    body = token[4:]
    assert detection_view('ghp_' + '-'.join(body[k:k + 10] for k in range(0, 36, 10))).text == token
    assert detection_view('ghp_' + ' '.join(body[k:k + 8] for k in range(0, 36, 8))).text == token
    nine = 'ghp_' + ' '.join(body[k:k + 4] for k in range(0, 36, 4))       # 9 段：超过上限，不拼
    assert detection_view(nine).text == nine


@pytest.mark.parametrize('text', [
    'a at ' * 409, 'a [at] b [dot] ' * 136, '一' * 2048, '一 ' * 1024, '\\u0041' * 341, '(138)' * 409,
    '+86 ' * 512, '艾特点' * 682, '1。' * 1024, 'ghp_aaaa-' * 227,
])
def test_second_round_adversarial_inputs_are_fast(text):
    start = time.perf_counter()
    try:
        detection_view(text[:2048])
    except NormalizationRefused:
        pass
    assert time.perf_counter() - start < 0.25


@pytest.mark.parametrize('text', [
    '手机号: 一三五一七四七四二零零', '手机号: +86 130 2895 9415', '手机号: (150)2328-7628',
    '身份证号: 叁壹零壹壹伍壹玖捌伍零玖壹柒柒陆玖叁', '邮箱: chenjing00 [at] example [dot] net',
    '邮箱: lina67 艾特 example 点 org', '邮箱: yang.lei06\\u0040example.net',
])
def test_second_round_forms_are_redacted_completely(text):
    from m2_text_redaction import scan_redaction
    label = text.split(':')[0]
    candidate, count = scan_redaction(text)
    assert count == 1 and candidate.startswith(label + ': [') and candidate.endswith('REDACTED]')
