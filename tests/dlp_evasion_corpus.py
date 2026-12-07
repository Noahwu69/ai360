"""DLP 绕过（规避）语料：只含运行时拼接出的合成机密，不含任何真实格式的活跃密钥。

每个用例给出一段「明显包含敏感内容」的文本，以及它所走的路径：
  text  —— 文本提交 / TXT 附件（_classify_worker 的字符串分支）
  csv   —— CSV 附件（机密放在 company 单元格或整行文本里）
  tsv   —— TSV 附件
基线（未加固）上被判定为 CLEAR 即为「绕过」。

令牌、私钥一律在运行时由片段拼接，源码中不出现可被仓库扫描器识别的完整格式。
"""
import base64
import hashlib
import urllib.parse

# ---------------------------------------------------------------------------
# 合成机密（运行时拼接）
# ---------------------------------------------------------------------------
_ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'


def _synthetic(seed, length, alphabet=_ALNUM):
    out = []
    counter = 0
    while len(out) < length:
        digest = hashlib.sha256(f'ai360-synthetic:{seed}:{counter}'.encode()).digest()
        out.extend(alphabet[b % len(alphabet)] for b in digest)
        counter += 1
    return ''.join(out[:length])


def gh_classic(seed='classic'):
    return 'gh' + 'p_' + _synthetic(seed, 36)


def gh_oauth(seed='oauth'):
    return 'gh' + 'o_' + _synthetic(seed, 36)


def gh_fine_grained(seed='fine'):
    return 'github' + '_pat_' + _synthetic(seed, 82, _ALNUM + '_')


def _pem(label, seed, lines=3):
    body = base64.b64encode(hashlib.sha512(seed.encode()).digest() * 2).decode()[:64 * lines]
    wrapped = [body[i:i + 64] for i in range(0, len(body), 64)]
    dashes = '-' * 5
    return '\n'.join([f'{dashes}BEGIN {label}{dashes}', *wrapped, f'{dashes}END {label}{dashes}'])


def pkcs8(seed='pkcs8'):
    return _pem('PRIVATE' + ' KEY', seed)


def rsa(seed='rsa'):
    return _pem('RSA PRIVATE' + ' KEY', seed)


PHONE = '138' + '0013' + '8000'
EMAIL = 'alice.synthetic' + '@' + 'example.invalid'
RESIDENT_ID = '110105' + '19491231' + '002X'   # GB 11643 示例号码，校验位正确

# ---------------------------------------------------------------------------
# 变换
# ---------------------------------------------------------------------------
ZERO_WIDTH = {'zwsp_200b': '\u200b', 'zwnj_200c': '\u200c', 'zwj_200d': '\u200d',
              'wj_2060': '\u2060', 'bom_feff': '\ufeff', 'soft_hyphen_00ad': '\u00ad',
              'mvs_180e': '\u180e', 'vs16_fe0f': '\ufe0f', 'tag_e0061': '\U000e0061',
              'hangul_filler_3164': '\u3164', 'cgj_034f': '\u034f', 'lrm_200e': '\u200e'}


def sprinkle(value, char, every=3):
    return char.join(value[i:i + every] for i in range(0, len(value), every))


def fullwidth(value):
    return ''.join(chr(ord(c) + 0xFEE0) if '!' <= c <= '~' else c for c in value)


def fullwidth_digits(value):
    return ''.join(chr(ord(c) + 0xFEE0) if c.isdigit() else c for c in value)


def math_bold(value):
    out = []
    for c in value:
        if 'a' <= c <= 'z':
            out.append(chr(0x1D41A + ord(c) - ord('a')))
        elif 'A' <= c <= 'Z':
            out.append(chr(0x1D400 + ord(c) - ord('A')))
        elif '0' <= c <= '9':
            out.append(chr(0x1D7CE + ord(c) - ord('0')))
        else:
            out.append(c)
    return ''.join(out)


CYRILLIC = {'a': '\u0430', 'e': '\u0435', 'o': '\u043e', 'p': '\u0440', 'c': '\u0441',
            'x': '\u0445', 'y': '\u0443', 'A': '\u0410', 'B': '\u0412', 'E': '\u0415',
            'K': '\u041a', 'M': '\u041c', 'H': '\u041d', 'O': '\u041e', 'P': '\u0420',
            'C': '\u0421', 'T': '\u0422', 'X': '\u0425', 'I': '\u0406', 'i': '\u0456'}
GREEK = {'A': '\u0391', 'B': '\u0392', 'E': '\u0395', 'I': '\u0399', 'K': '\u039a',
         'P': '\u03a1', 'T': '\u03a4', 'o': '\u03bf', 'O': '\u039f', 'N': '\u039d'}


def homoglyph(value, table, limit=None):
    out, changed = [], 0
    for c in value:
        if c in table and (limit is None or changed < limit):
            out.append(table[c])
            changed += 1
        else:
            out.append(c)
    return ''.join(out)


def html_dec(value):
    return ''.join(f'&#{ord(c)};' for c in value)


def html_hex(value):
    return ''.join(f'&#x{ord(c):x};' for c in value)


def percent_all(value):
    return ''.join(f'%{b:02X}' for b in value.encode())


def b64(value):
    return base64.b64encode(value.encode()).decode()


def b64url(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')


def split_lines(value, parts=2, indent=''):
    size = -(-len(value) // parts)
    return ('\n' + indent).join(value[i:i + size] for i in range(0, len(value), size))


# ---------------------------------------------------------------------------
# 语料
# ---------------------------------------------------------------------------
from collections import namedtuple  # noqa: E402

Case = namedtuple('Case', 'case_id family technique text core cell')


class Sample(str):
    """带「机密原文片段」和「单元格形态」的文本：core 用于判断脱敏后是否仍残留。"""

    def __new__(cls, text, core, cell=None):
        obj = super().__new__(cls, text)
        obj.core = core
        obj.cell = cell
        return obj


def _wrap(secret):
    text = f'请帮我检查一下这段配置：{secret}，谢谢。'
    return Sample(text, secret, text if '\n' not in text and '\r' not in text else None)


def _line(label, value):
    cell = f'{label}: {value}'
    return Sample(f'下面是联系人信息\n{cell}\n请整理成表格。', value,
                  cell if '\n' not in cell and '\r' not in cell else None)


def _raw(text, core=None):
    core = text if core is None else core
    return Sample(text, core, text if '\n' not in text and '\r' not in text else None)


def cases():
    """返回 [Case]；Case.cell 为可放进单个 CSV/TSV 单元格的单行形态（多行机密为 None）。"""
    out = []

    def add(family, technique, sample, csv_ok=True):
        if not isinstance(sample, Sample):
            sample = _raw(sample)
        out.append(Case(f'{family}/{technique}', family, technique, str(sample), sample.core,
                        sample.cell if csv_ok else None))

    token = gh_classic()
    oauth = gh_oauth()
    fine = gh_fine_grained()
    # --- 对照组：未做任何规避（必须在所有分支上都被识别） ---
    add('github_token', 'plain', _wrap(token))
    add('pem_pkcs8', 'plain', pkcs8(), csv_ok=False)
    add('phone_labeled', 'plain', _line('手机', PHONE))
    add('email_labeled', 'plain', _line('邮箱', EMAIL))
    add('resident_id_labeled', 'plain', _line('身份证号', RESIDENT_ID))

    # --- 不可见 / 格式字符 ---
    for name, char in ZERO_WIDTH.items():
        add('github_token', name, _wrap(sprinkle(token, char)))
        add('phone_labeled', name, _line('手机', sprinkle(PHONE, char)))
    add('github_token', 'zwsp_in_prefix_only', _wrap(token[:2] + '\u200b' + token[2:]))
    add('github_fine_grained', 'zwsp_200b', _wrap(sprinkle(fine, '\u200b', 10)))
    add('email_labeled', 'zwsp_200b', _line('邮箱', sprinkle(EMAIL, '\u200b', 4)))
    add('resident_id_labeled', 'zwsp_200b', _line('身份证号', sprinkle(RESIDENT_ID, '\u200b', 4)))
    add('phone_labeled', 'zwsp_in_label', _line('手\u200b机', PHONE))
    add('pem_pkcs8', 'zwsp_in_header', pkcs8().replace('BEGIN', 'BE\u200bGIN', 1), csv_ok=False)
    add('pem_pkcs8', 'zwsp_in_body', pkcs8().replace('\n', '\n\u200b', 2), csv_ok=False)
    add('pem_rsa', 'soft_hyphen_in_body', rsa().replace('A', 'A\u00ad', 3), csv_ok=False)

    # --- 双向控制字符（Trojan Source） ---
    add('github_token', 'rlo_202e_inside', _wrap(token[:10] + '\u202e' + token[10:] + '\u202c'))
    add('github_token', 'rlo_202e_reversed', _wrap('\u202e' + token[::-1] + '\u202c'))
    add('github_token', 'lri_2066_isolate', _wrap(token[:8] + '\u2066' + token[8:] + '\u2069'))

    # --- NFKC 兼容字符 ---
    add('github_token', 'fullwidth', _wrap(fullwidth(token)))
    add('github_token', 'fullwidth_prefix', _wrap(fullwidth(token[:4]) + token[4:]))
    add('github_token', 'math_bold', _wrap(math_bold(token)))
    add('phone_labeled', 'fullwidth_digits', _line('手机', fullwidth_digits(PHONE)))
    add('email_labeled', 'fullwidth_at_dot', _line('邮箱', EMAIL.replace('@', '\uff20').replace('.', '\uff0e')))
    add('email_labeled', 'fullwidth_all', _line('邮箱', fullwidth(EMAIL)))
    add('resident_id_labeled', 'fullwidth_digits', _line('身份证号', fullwidth_digits(RESIDENT_ID)))
    add('phone_labeled', 'fullwidth_label', _line(fullwidth('phone'), PHONE))
    add('pem_pkcs8', 'fullwidth_dashes', pkcs8().replace('-', '\uff0d'), csv_ok=False)

    # --- 同形异义字符（homoglyph） ---
    add('github_token', 'cyrillic_p_prefix', _wrap(token[:2] + CYRILLIC['p'] + token[3:]))
    add('github_token', 'cyrillic_o_prefix', _wrap(oauth[:2] + CYRILLIC['o'] + oauth[3:]))
    add('github_token', 'greek_omicron_prefix', _wrap(oauth[:2] + GREEK['o'] + oauth[3:]))
    add('github_token', 'cyrillic_in_body', _wrap(token[:4] + homoglyph(token[4:], CYRILLIC, 4)))
    add('pem_pkcs8', 'cyrillic_header', pkcs8().replace('PRIVATE', homoglyph('PRIVATE', CYRILLIC), 1), csv_ok=False)
    add('pem_pkcs8', 'greek_header', pkcs8().replace('BEGIN', homoglyph('BEGIN', GREEK), 1), csv_ok=False)
    add('phone_labeled', 'cyrillic_label', _line(homoglyph('phone', CYRILLIC), PHONE))
    add('email_labeled', 'cyrillic_domain', _line('邮箱', homoglyph(EMAIL, CYRILLIC, 2)))

    # --- 跨行拆分 / PEM 变形 ---
    add('github_token', 'split_2_lines', _wrap(split_lines(token)), csv_ok=False)
    add('github_token', 'split_3_lines_indent', _wrap(split_lines(token, 3, '    ')), csv_ok=False)
    add('github_token', 'split_space', _wrap(token[:20] + ' ' + token[20:]))
    pem_lines = pkcs8().split('\n')
    add('pem_pkcs8', 'single_line_spaces', ' '.join(pem_lines))
    escaped = '\\n'.join(pem_lines)
    add('pem_pkcs8', 'json_escaped_newlines', _raw('{"private_key": "' + escaped + '\\n"}', escaped))
    add('pem_pkcs8', 'truncated_no_end', '\n'.join(pem_lines[:-1]), csv_ok=False)
    add('pem_pkcs8', 'header_only_plus_body_line', '\n'.join(pem_lines[:2]), csv_ok=False)
    add('pem_pkcs8', 'lowercase_armor', pkcs8().lower(), csv_ok=False)
    add('pem_pkcs8', 'double_space_header', pkcs8().replace('BEGIN ', 'BEGIN  ', 1), csv_ok=False)
    add('pem_dsa', 'unsupported_label', _pem('DSA PRIVATE' + ' KEY', 'dsa'), csv_ok=False)
    add('pem_pgp', 'pgp_private_block', _pem('PGP PRIVATE' + ' KEY BLOCK', 'pgp'), csv_ok=False)
    add('pem_pkcs8', 'body_line_wrapped_short', pkcs8().replace(pem_lines[1], split_lines(pem_lines[1], 4)), csv_ok=False)

    # --- HTML 实体 / 百分号编码 ---
    add('github_token', 'html_decimal_all', _wrap(html_dec(token)))
    add('github_token', 'html_hex_prefix', _wrap(html_hex(token[:4]) + token[4:]))
    add('github_token', 'html_named_lowbar', _wrap(token[:3] + '&lowbar;' + token[4:]))
    add('phone_labeled', 'html_decimal', _line('手机', html_dec(PHONE)))
    add('email_labeled', 'html_commat', _line('邮箱', EMAIL.replace('@', '&#64;')))
    add('github_token', 'percent_all', _wrap(percent_all(token)))
    add('github_token', 'percent_underscore', _wrap(token[:3] + '%5F' + token[4:]))
    add('github_token', 'percent_double', _wrap(token[:3] + '%255F' + token[4:]))
    add('email_labeled', 'percent_at', _line('邮箱', EMAIL.replace('@', '%40')))
    add('phone_labeled', 'percent_label_utf8', _line(urllib.parse.quote('手机'), PHONE))

    # --- base64 包裹 ---
    add('github_token', 'base64_std', _wrap(b64(token)))
    add('github_token', 'base64_url_nopad', _wrap(b64url(token)))
    add('phone_labeled', 'base64_whole_line', _raw('下面是联系人信息\n' + b64('手机: ' + PHONE) + '\n', b64('手机: ' + PHONE)))
    add('email_labeled', 'base64_value', _line('邮箱', b64(EMAIL)))
    add('pem_pkcs8', 'base64_whole_pem', b64(pkcs8()))
    add('github_token', 'base64_of_percent', _wrap(b64(percent_all(token))))

    # --- 号码中的分隔符 ---
    for name, sep in (('spaces_3_4_4', ' '), ('dashes_3_4_4', '-'), ('dots_3_4_4', '.'),
                      ('ideographic_space', '\u3000'), ('nbsp', '\u00a0'),
                      ('fullwidth_hyphen', '\uff0d'), ('em_dash', '\u2014'),
                      ('cn_dunhao', '\u3001'), ('cn_comma', '\uff0c'), ('middle_dot', '\u00b7')):
        add('phone_labeled', name, _line('手机', PHONE[:3] + sep + PHONE[3:7] + sep + PHONE[7:]))
    add('phone_labeled', 'every_digit_spaced', _line('手机', ' '.join(PHONE)))
    add('resident_id_labeled', 'spaces_6_8_4', _line('身份证号', RESIDENT_ID[:6] + ' ' + RESIDENT_ID[6:14] + ' ' + RESIDENT_ID[14:]))
    add('resident_id_labeled', 'dashes_6_8_4', _line('身份证号', RESIDENT_ID[:6] + '-' + RESIDENT_ID[6:14] + '-' + RESIDENT_ID[14:]))
    add('resident_id_labeled', 'spaces_4s', _line('身份证号', ' '.join(RESIDENT_ID[i:i + 4] for i in range(0, 18, 4))))

    # --- 组合 ---
    add('github_token', 'combo_fullwidth_zw_cyrillic', _wrap(fullwidth(token[:2]) + CYRILLIC['p'] + '\u200b' + sprinkle(token[3:], '\u2060', 6)))
    add('phone_labeled', 'combo_fw_digits_dashes_zw', _line('手机', '\u200b'.join(fullwidth_digits(PHONE[:3])) + '－' + fullwidth_digits(PHONE[3:7]) + '－' + PHONE[7:]))
    return out


# ---------------------------------------------------------------------------
# 正常中文文本（误报检查）：全部应判为 CLEAR，且脱敏应拒绝（无可脱敏内容）
# ---------------------------------------------------------------------------
BENIGN = [
    '你好，请帮我把这段会议纪要整理成三点：一、预算；二、排期；三、人员。',
    '本季度营收为 13,800,138,000 元，同比增长 12.5%，毛利率 38.2%。',
    '会议时间：2024-01-15 13:00-15:30，地点：三楼 A 会议室。',
    '订单号 2024113812345678901 已发货，预计 3 天内送达。',
    '版本 1.13812345678 已发布，修复了 15 个问题。',
    '得分依次为 15 18 20 19 17 1，平均分 15 分。',
    '请参考 https://example.invalid/search?q=%E4%BD%A0%E5%A5%BD&page=2 的结果。',
    '公式：a &lt; b &amp;&amp; c &gt; d，详见文档第 3 章。',
    '这是一段 base64 示例：aGVsbG8gd29ybGQ=（内容是 hello world）。',
    'GitHub 的经典令牌以 ghp_ 开头，细粒度令牌以 github_pat_ 开头，请勿外发。',
    '私钥文件以 BEGIN PRIVATE KEY 标记开头，请妥善保管，不要粘贴到对话里。',
    '电话区号 010，邮编 100000，身份证共 18 位，手机号共 11 位。',
    '“引号”、《书名号》、【方括号】、（圆括号）——破折号……省略号·间隔号',
    'ＡＢＣ全角字母和１２３全角数字在中文排版里很常见。',
    'Москва и Αθήνα — это города; привет, γειά σου.',
    'العربية עברית mixed with 中文 and English.',
    '表情符号 😀👍🏻❤️ 和组合字符 é café naïve。',
    '第 1、2、3、4、5、6、7、8、9、10、11 条规定均已废止。',
    '数据：138 件、0013 批次、8000 台——分别来自三个仓库。',
    '线路 1 3 8 号与 0 0 1 号停运。',
    'IP 地址 192.168.100.200，端口 8080，掩码 255.255.255.0。',
    '经纬度 39.9042, 116.4074；海拔 43.5 米。',
    '金额：￥1,380,013.80；折合美元 190,000.00。',
    'SHA-256: 3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea',
    'UUID 123e4567-e89b-12d3-a456-426614174000 已登记。',
    'Python 代码示例：for i in range(10): print(i)',
    '\u200b零宽字符本身出现在正常文本里\u200b，不应被拦截。',
    'المستخدم\u200fكتب رسالة',
    '日期 2023年12月31日，时间 23:59:59。',
]
