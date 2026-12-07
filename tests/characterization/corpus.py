"""合成附件语料与快照函数：用于锁定 TXT/CSV/TSV 附件解析与脱敏的现有输出。

语料全部为合成数据（example.invalid 域名、虚构号码），不含真实个人信息。
快照把成功结果和异常（类型名 + 消息）都转成可 JSON 序列化的结构，
因此任何行为差异（包括报错文案）都会被测试发现。
"""
import base64
import dataclasses
import hashlib
import itertools

# 超过此长度的字符串在快照中以「长度 + SHA-256」表示，保持逐字节可比且快照文件可读。
_INLINE_LIMIT = 160


def b64(raw):
    return base64.b64encode(raw).decode('ascii')


# --- 文件名：合法、扩展名大小写、非法字符、长度边界、控制字符、代理字符 ---
FILENAMES = [
    'a.txt', 'A.TXT', 'notes.Txt', '中文说明.txt', 'x' * 124 + '.txt', 'x' * 125 + '.txt',
    '.txt', '..', '.', 'dir/a.txt', 'dir\\a.txt', 'c:a.txt', 'tab\t.txt', 'nul\x00.txt',
    'sur\ud800.txt', 'a.csv', 'A.CSV', 'contacts.csv', 'a.tsv', 'B.TSV', 'a.txt.csv',
    'a.csv.txt', '', ' .csv', 'emoji😀.tsv', 'del\x7f.csv',
]

# --- 文本内容：覆盖空白、控制字符、换行风格、BOM、长度边界 ---
TEXTS = [
    'hello', ' hello ', '   ', '\n', '\r\n', 'line1\nline2\n', 'line1\r\nline2', 'a\rb',
    'tab\tok', 'bell\x07', 'del\x7f', 'nbsp\u00a0', '中文内容', 'x' * 2048, 'x' * 2049,
    '\u4e2d' * 2048, '\u4e2d' * 2731, 'ok\u0085next', 'ok\u2028next',
]

# --- 原始字节：非法 UTF-8、BOM、空、超长 ---
RAWS = [
    b'', b'\xef\xbb\xbfhello', b'\xff\xfe', b'ok\xc3', b'\xed\xa0\x80', b'a' * 8192,
    b'a' * 8193,
]

# --- base64 编码畸形：缺填充、非规范、含空白、非字符串 ---
ENCODINGS = [
    'aGVsbG8', 'aGVsbG8=', 'aGVsbG9=', 'aGVs bG8=', 'aGVsbG8=\n', '====', '', 'x' * 10925,
    None, b'aGVsbG8=',
]

# GitHub 令牌样本使用高熵合成值（分段拼接）；'A' * 36 这类重复字符会被视为文档占位符。
CSV_TEXTS = [
    'name,phone,email\nAlice,13800000000,a@example.invalid\n',
    'name,phone,email\r\nAlice,13800000000,a@example.invalid\r\n',
    'name,phone,email\nAlice,13800000000,a@example.invalid',
    'Name,Phone,Email\nAlice,13800000000,\n',
    '姓名,手机号,邮箱\n张三,13912345678,zhang@example.invalid\n李四,,li@example.invalid\n',
    '姓名,手机,公司\n王五,15000000000,示例公司\n',
    'name,email\n"Alice","a@example.invalid"\n',
    'name,email\n"A ""quoted"" name",a@example.invalid\n',
    'phone\n13800000000\n',
    'phone\n13800000000\n\n',
    'phone\n\n13800000000\n',
    'name,phone,email,company\nA,13800000000,a@example.invalid,C\n',
    'name,phone,email,company,extra\nA,13800000000,a@example.invalid,C,E\n',
    'name,phone\nA,12345\n',
    'name,email\nA,not-an-email\n',
    'name,company\nA,B\n',
    'name,phone,phone\nA,13800000000,13800000001\n',
    'name,phone\nA,13800000000,extra\n',
    'name,phone\n"A\nB",13800000000\n',
    'name,phone\n"unterminated,13800000000\n',
    'name,phone\nA"B,13800000000\n',
    'name,phone\n"A"B,13800000000\n',
    'name,phone\rA,13800000000\n',
    'name,身份证号,phone\nA,11010519491231002X,13800000000\n',
    '姓名,居民身份证号,邮箱\nA,110105194912310021,a@example.invalid\n',
    'name,身份证号\nA,12345\n',
    'name,phone\n' + 'A,13800000000\n' * 100,
    'name,phone\n' + 'A,13800000000\n' * 101,
    'name,phone\n' + 'x' * 513 + ',13800000000\n',
    'name, phone\nA,13800000000\n',
    'name,phone\n A ,13800000000\n',
    'name,phone\n"",13800000000\n',
    'phone,email\n,\n',
    'phone,email\n13800000000,a@example.invalid\n13900000000,b@example.invalid\n',
    'name,phone\nghp_' + 'A1b2C3d4E5f6G7h8I9j0' + 'K1l2M3n4O5p6Q7r8' + ',13800000000\n',
    'name,email\nai360-synthetic-restricted,a@example.invalid\n',
    'email\n"a@example.invalid"\n',
    'email\n""\n',
    'name,phone\n\t,13800000000\n',
]

TSV_TEXTS = [
    'name\tphone\temail\nAlice\t13800000000\ta@example.invalid\n',
    'name\tphone\temail\r\nAlice\t13800000000\ta@example.invalid\r\n',
    'name\tphone\nAlice\t13800000000',
    '姓名\t手机号\t邮箱\n张三\t13912345678\tzhang@example.invalid\n',
    'phone\n13800000000\n',
    'name\tphone\n"A"\t13800000000\n',
    'name\tphone\nA\r\t13800000000\n',
    'name\tphone\nA\x85\t13800000000\n',
    'name\tphone\nA\t12345\n',
    'name\tphone\tphone\nA\t1\t2\n',
    'name\tphone\nA\t13800000000\textra\n',
    'name\tphone\n\nA\t13800000000\n',
    'name\t身份证号\tphone\nA\t11010519491231002X\t13800000000\n',
    'name\t身份证号\nA\t11010519491231002X\n',
    '身份证号\tphone\n11010519491231002X\t13800000000\n',
    'name\tcompany\nA\tB\n',
    'name\tphone\n' + 'A\t13800000000\n' * 100,
    'name\tphone\n' + 'A\t13800000000\n' * 101,
    'name\tphone\n' + 'x' * 513 + '\t13800000000\n',
    'name\tphone\nA\t\n',
    'name\temail\n A \ta@example.invalid\n',
    'phone\temail\n13800000000\ta@example.invalid\n13900000000\t\n',
    'name\tphone\nghp_' + 'Z9y8X7w6V5u4T3s2R1q0' + 'P9o8N7m6L5k4J3i2' + '\t13800000000\n',
]


def text_attachment_cases():
    """(filename, content_b64) 组合，覆盖文件名 × 内容两个维度。"""
    cases = []
    for filename in FILENAMES:
        cases.append((filename, b64(b'synthetic note')))
    for text in TEXTS:
        try:
            raw = text.encode('utf-8')
        except UnicodeEncodeError:
            continue
        cases.append(('note.txt', b64(raw)))
    for raw in RAWS:
        cases.append(('note.txt', b64(raw)))
    for encoded in ENCODINGS:
        cases.append(('note.txt', encoded))
    cases.append((None, b64(b'ok')))
    cases.append((123, b64(b'ok')))
    return cases


def table_cases(texts, extension):
    cases = []
    for text in texts:
        cases.append(('contacts' + extension, b64(text.encode('utf-8'))))
    # 表格文件同样经过附件信封校验：文件名与编码畸形也要锁定。
    sample = b64(texts[0].encode('utf-8'))
    for filename in FILENAMES:
        cases.append((filename, sample))
    for raw in RAWS:
        cases.append(('contacts' + extension, b64(raw)))
    for encoded in ENCODINGS[:8]:
        cases.append(('contacts' + extension, encoded))
    for text in TEXTS[:12]:
        cases.append(('contacts' + extension, b64(text.encode('utf-8'))))
    return cases


def _compact(text):
    if len(text) <= _INLINE_LIMIT:
        return text
    digest = hashlib.sha256(text.encode('utf-8', errors='surrogatepass')).hexdigest()
    return {'__len__': len(text), '__sha256__': digest}


def snapshot_value(value):
    if isinstance(value, str):
        return _compact(value)
    if dataclasses.is_dataclass(value):
        out = {'__type__': type(value).__name__}
        for field in dataclasses.fields(value):
            out[field.name] = snapshot_value(getattr(value, field.name))
        return out
    if isinstance(value, bytes):
        return {'__bytes__': _compact(b64(value))}
    if isinstance(value, (tuple, list)):
        return [snapshot_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): snapshot_value(item) for key, item in value.items()}
    return value


def snapshot_call(function, *args):
    try:
        return {'ok': snapshot_value(function(*args))}
    except Exception as exc:  # noqa: BLE001 - 异常类型与消息本身就是被锁定的行为
        return {'error': [type(exc).__name__, str(exc)]}


class _Result:
    value = 0


def classify_table(raw_tuple):
    """直接调用识别 worker（不起子进程），锁定附件在识别路径上的结果码。"""
    from m1_text_classification import _classify_worker
    result = _Result()
    _classify_worker(result, raw_tuple)
    return result.value


def build_snapshot():
    import m2_csv_attachment as csv_mod
    import m2_text_attachment as txt_mod
    import m2_tsv_attachment as tsv_mod

    def redact_csv(filename, encoded):
        return csv_mod.redact_csv_contacts(csv_mod.parse_csv_redaction_source(filename, encoded))

    def redact_tsv(filename, encoded):
        return tsv_mod.redact_tsv_contacts(tsv_mod.parse_tsv_redaction_source(filename, encoded))

    def decode_raw(encoded):
        try:
            return base64.b64decode(encoded, validate=True)
        except Exception:  # noqa: BLE001
            return None

    entries = []
    for filename, encoded in text_attachment_cases():
        entries.append({'case': snapshot_value([filename, encoded]), 'call': 'parse_attachment',
                        'result': snapshot_call(txt_mod.parse_attachment, filename, encoded)})
    for extension, texts, parsers, redactor, tag in (
            ('.csv', CSV_TEXTS, (csv_mod.parse_csv_attachment, csv_mod.parse_csv_redaction_source),
             redact_csv, []),
            ('.tsv', TSV_TEXTS, (tsv_mod.parse_tsv_attachment, tsv_mod.parse_tsv_redaction_source),
             redact_tsv, ['tsv'])):
        for filename, encoded in table_cases(texts, extension):
            for parser in parsers:
                entries.append({'case': snapshot_value([filename, encoded]), 'call': parser.__name__,
                                'result': snapshot_call(parser, filename, encoded)})
            entries.append({'case': snapshot_value([filename, encoded]), 'call': redactor.__name__,
                            'result': snapshot_call(redactor, filename, encoded)})
            raw = decode_raw(encoded) if isinstance(encoded, str) else None
            if isinstance(filename, str) and raw:
                entries.append({'case': snapshot_value([filename, encoded]), 'call': 'classify' + extension,
                                'result': snapshot_call(classify_table, (filename, raw, *tag))})
    # 直接调用共享的信封函数（保留在 m2_csv_attachment 中的私有名）。
    for filename, encoded in itertools.product(FILENAMES[:6] + ['a.csv', 'a.tsv'],
                                               [b64(b'ok'), b64(b'\xef\xbb\xbfok'), 'bad']):
        for extension in ('.txt', '.csv', '.tsv'):
            entries.append({'case': snapshot_value([filename, encoded, extension]), 'call': '_decode_contact_attachment',
                            'result': snapshot_call(csv_mod._decode_contact_attachment,
                                                    filename, encoded, extension)})
    return entries
