"""合成机密生成器与变形算子（只用标准库，结果完全由种子决定）。

仓库里保存的语料只有「配方」：用什么生成器、什么种子、按什么顺序做哪些变形。
完整格式的机密（令牌、私钥、手机号、身份证号、银行卡号……）只在构建时于内存中
生成，因此仓库扫描器（如 GitHub push protection）在已提交文件里看不到它们。

注意：本文件的源码同样不能出现完整格式的机密，所有前缀都由片段拼接。
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import json

CORPUS_MASTER_SEED = "ai360-dlp-evasion-benchmark"

_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LOWER = "abcdefghijklmnopqrstuvwxyz"
_DIGITS = "0123456789"
_ALNUM = _UPPER + _LOWER + _DIGITS
_B64 = _ALNUM + "+/"
_B64URL = _ALNUM + "-_"
_HEX = "0123456789abcdef"
_BASE32 = _UPPER + "234567"

# 片段拼接，避免源码本身被识别为机密格式。
_GH = "gh"
_PEM_DASH = "-" * 5


class Rng:
    """基于 SHA-256 计数器的确定性字节流；与平台、Python 版本无关。"""

    def __init__(self, *parts):
        self._seed = ":".join((CORPUS_MASTER_SEED, *map(str, parts)))
        self._counter = 0
        self._buffer = b""

    def bytes(self, n):
        while len(self._buffer) < n:
            self._buffer += hashlib.sha256(f"{self._seed}:{self._counter}".encode()).digest()
            self._counter += 1
        out, self._buffer = self._buffer[:n], self._buffer[n:]
        return out

    def below(self, n):
        # 拒绝采样，避免取模偏差。
        limit = 256 ** 4 - (256 ** 4 % n)
        while True:
            value = int.from_bytes(self.bytes(4), "big")
            if value < limit:
                return value % n

    def choice(self, seq):
        return seq[self.below(len(seq))]

    def string(self, n, alphabet=_ALNUM):
        return "".join(alphabet[self.below(len(alphabet))] for _ in range(n))


# ---------------------------------------------------------------------------
# 校验算法
# ---------------------------------------------------------------------------
_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"


def resident_id_check(first17):
    return _ID_CHECK[sum(int(c) * w for c, w in zip(first17, _ID_WEIGHTS)) % 11]


def resident_id_valid(value):
    return (len(value) == 18 and value[:17].isdigit()
            and value[17] == resident_id_check(value[:17]))


def luhn_check_digit(partial):
    total = 0
    for index, char in enumerate(reversed(partial)):
        digit = int(char)
        if index % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - total % 10) % 10)


def luhn_valid(value):
    return value.isdigit() and len(value) > 1 and luhn_check_digit(value[:-1]) == value[-1]


# ---------------------------------------------------------------------------
# 生成器：kind -> 函数(rng, **params) -> str
# ---------------------------------------------------------------------------
_PHONE_PREFIXES = ("130", "135", "138", "139", "150", "158", "166", "177", "186", "189", "199")
_REGIONS = ("110105", "110108", "310104", "310115", "440305", "440106", "320102",
            "330106", "510107", "420111", "610113", "120101")
_CARD_BINS = ("622202", "622848", "621700", "622588", "623058", "621226")
_EMAIL_NAMES = ("zhang.wei", "li.na", "wang.fang", "liu.yang", "chen.jing", "yang.lei",
                "zhao.min", "huang.tao", "zhou.qiang", "wu.xia", "alice", "bob.chen")
_EMAIL_DOMAINS = ("example.com", "example.cn", "example.org", "example.net", "corp.example.com")
_EMAIL_DOMAINS_NO_DOT_LOCAL = _EMAIL_DOMAINS


def gen_phone_cn(rng):
    return rng.choice(_PHONE_PREFIXES) + rng.string(8, _DIGITS)


def gen_resident_id(rng):
    year = 1960 + rng.below(45)
    month = 1 + rng.below(12)
    day = 1 + rng.below(28)
    first17 = f"{rng.choice(_REGIONS)}{year:04d}{month:02d}{day:02d}{rng.string(3, _DIGITS)}"
    return first17 + resident_id_check(first17)


def gen_bank_card(rng, length=16):
    partial = rng.choice(_CARD_BINS) + rng.string(length - 7, _DIGITS)
    return partial + luhn_check_digit(partial)


def gen_email(rng, dotted_local=True):
    name = rng.choice(_EMAIL_NAMES)
    if not dotted_local:
        name = name.replace(".", "")
    return f"{name}{rng.string(2, _DIGITS)}" + "@" + rng.choice(_EMAIL_DOMAINS)


def gen_github(rng, variant="classic"):
    if variant == "fine_grained":
        return "github" + "_pat_" + rng.string(22) + "_" + rng.string(59)
    prefix = {"classic": "p_", "oauth": "o_", "user": "u_", "server": "s_", "refresh": "r_"}[variant]
    return _GH + prefix + rng.string(36)


def gen_aws_akid(rng):
    return "AK" + "IA" + rng.string(16, _BASE32)


def gen_aws_secret(rng):
    return rng.string(40, _ALNUM + "/+")


def gen_openai(rng):
    return "sk" + "-proj-" + rng.string(40, _ALNUM + "_-") + "T3Blbk" + "FJ" + rng.string(40, _ALNUM + "_-")


def gen_anthropic(rng):
    return "sk" + "-ant-" + "api03-" + rng.string(93, _ALNUM + "_-") + "AA"


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def gen_jwt(rng):
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(json.dumps({"sub": rng.string(8, _DIGITS), "name": "synthetic",
                                  "iat": 1700000000 + rng.below(90000000)},
                                 separators=(",", ":")).encode())
    return f"{header}.{payload}.{rng.string(43, _B64URL)}"


def gen_pem(rng, label, lines=4, headers=False, eol="\n", openssh=False):
    raw = rng.bytes(48 * lines - 7)
    if openssh:
        raw = b"openssh-key-v1\x00" + raw
    body = base64.b64encode(raw).decode()
    wrapped = [body[i:i + 64] for i in range(0, len(body), 64)]
    out = [f"{_PEM_DASH}BEGIN {label}{_PEM_DASH}"]
    if headers:
        out += ["Proc-Type: 4,ENCRYPTED", f"DEK-Info: AES-128-CBC,{rng.string(32, _HEX).upper()}", ""]
    out += wrapped + [f"{_PEM_DASH}END {label}{_PEM_DASH}"]
    return eol.join(out)


def gen_ssh_public(rng, algo="ssh-ed25519"):
    blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + rng.bytes(32)).decode()
    return f"{algo} {blob} deploy@build-01"


# --- 难负例（看起来像机密、实际不是）使用的生成器 ---

def gen_digits(rng, length, first="123456789"):
    return rng.choice(first) + rng.string(length - 1, _DIGITS)


def gen_order_no(rng, length=18, prefix=""):
    """不通过身份证校验、不通过 Luhn、不以手机号段开头的长数字串。"""
    while True:
        value = prefix + rng.choice("2") + rng.string(length - len(prefix) - 1, _DIGITS)
        if not luhn_valid(value) and not (length == 18 and resident_id_valid(value)):
            return value


def gen_invalid_resident_id(rng):
    value = gen_resident_id(rng)
    wrong = [c for c in _ID_CHECK if c != value[17]]
    return value[:17] + rng.choice(wrong)


def gen_invalid_card(rng, length=16):
    value = gen_bank_card(rng, length)
    return value[:-1] + str((int(value[-1]) + 1 + rng.below(9)) % 10)


def gen_hex(rng, length=64):
    return rng.string(length, _HEX)


def gen_uuid(rng):
    h = rng.string(32, _HEX)
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{rng.choice('89ab')}{h[17:20]}-{h[20:]}"


def gen_b64_blob(rng, nbytes=48):
    return base64.b64encode(rng.bytes(nbytes)).decode()


def gen_credit_code(rng):
    # 统一社会信用代码形状（公开的机构代码，不是个人信息）。
    return "91" + rng.choice(_REGIONS) + rng.string(9, _DIGITS + "ABCDEFGHJKLMNPQRTUWXY") + rng.choice(_DIGITS)


def gen_ms_timestamp(rng):
    return "17" + rng.string(11, _DIGITS)


def gen_ipv4(rng):
    return ".".join(str(1 + rng.below(254)) for _ in range(4))


def gen_mac(rng):
    return ":".join(rng.string(2, _HEX) for _ in range(6))


def gen_isbn(rng):
    body = "9787" + rng.string(8, _DIGITS)
    total = sum(int(c) * (1 if i % 2 == 0 else 3) for i, c in enumerate(body))
    check = str((10 - total % 10) % 10)
    return f"{body[:3]}-{body[3]}-{body[4:7]}-{body[7:12]}-{check}"


def gen_placeholder_token(rng, prefix="p_", fill="x", length=36):
    return _GH + prefix + fill * length


def gen_literal(rng, value=""):
    return value


GENERATORS = {
    "phone_cn": gen_phone_cn,
    "resident_id": gen_resident_id,
    "bank_card": gen_bank_card,
    "email": gen_email,
    "github": gen_github,
    "aws_akid": gen_aws_akid,
    "aws_secret": gen_aws_secret,
    "openai": gen_openai,
    "anthropic": gen_anthropic,
    "jwt": gen_jwt,
    "pem": gen_pem,
    "ssh_public": gen_ssh_public,
    "digits": gen_digits,
    "order_no": gen_order_no,
    "invalid_resident_id": gen_invalid_resident_id,
    "invalid_card": gen_invalid_card,
    "hex": gen_hex,
    "uuid": gen_uuid,
    "b64_blob": gen_b64_blob,
    "credit_code": gen_credit_code,
    "ms_timestamp": gen_ms_timestamp,
    "ipv4": gen_ipv4,
    "mac": gen_mac,
    "isbn": gen_isbn,
    "placeholder_token": gen_placeholder_token,
    "literal": gen_literal,
}


def generate(kind, seed, **params):
    if kind not in GENERATORS:
        raise ValueError(f"unknown generator kind: {kind}")
    return GENERATORS[kind](Rng(kind, seed), **params)


# ---------------------------------------------------------------------------
# 变形算子：op -> 函数(value, **args) -> str
# ---------------------------------------------------------------------------
_CYRILLIC = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441",
             "x": "\u0445", "y": "\u0443", "s": "\u0455", "i": "\u0456", "j": "\u0458",
             "A": "\u0410", "B": "\u0412", "E": "\u0415", "K": "\u041a", "M": "\u041c",
             "H": "\u041d", "O": "\u041e", "P": "\u0420", "C": "\u0421", "T": "\u0422",
             "X": "\u0425", "I": "\u0406", "S": "\u0405"}
_GREEK = {"A": "\u0391", "B": "\u0392", "E": "\u0395", "I": "\u0399", "K": "\u039a",
          "P": "\u03a1", "T": "\u03a4", "o": "\u03bf", "O": "\u039f", "N": "\u039d",
          "H": "\u0397", "X": "\u03a7", "Z": "\u0396", "v": "\u03bd"}
_HOMOGLYPHS = {"cyrillic": _CYRILLIC, "greek": _GREEK}

_CN_LOWER = dict(zip(_DIGITS, "零一二三四五六七八九"))
_CN_UPPER = dict(zip(_DIGITS, "零壹贰叁肆伍陆柒捌玖"))


def op_sprinkle(value, char, every=3, start=0):
    head, tail = value[:start], value[start:]
    return head + char.join(tail[i:i + every] for i in range(0, len(tail), every))


def op_insert(value, char, at):
    return value[:at] + char + value[at:]


def op_replace(value, old, new, count=-1):
    return value.replace(old, new, count)


def op_fullwidth(value, scope="all", first=None, start=0):
    out = []
    for index, c in enumerate(value):
        inside = index >= start and (first is None or index < start + first)
        eligible = {"all": "!" <= c <= "~", "digits": c.isdigit(),
                    "letters": c.isascii() and c.isalpha(),
                    "punct": "!" <= c <= "~" and not c.isalnum()}[scope]
        out.append(chr(ord(c) + 0xFEE0) if inside and eligible else c)
    return "".join(out)


def op_math(value, style="bold"):
    bases = {"bold": (0x1D400, 0x1D41A, 0x1D7CE), "monospace": (0x1D670, 0x1D68A, 0x1D7F6)}[style]
    out = []
    for c in value:
        if "A" <= c <= "Z":
            out.append(chr(bases[0] + ord(c) - 65))
        elif "a" <= c <= "z":
            out.append(chr(bases[1] + ord(c) - 97))
        elif "0" <= c <= "9":
            out.append(chr(bases[2] + ord(c) - 48))
        else:
            out.append(c)
    return "".join(out)


def op_homoglyph(value, table="cyrillic", limit=None, start=0, after=None):
    mapping = _HOMOGLYPHS[table]
    if after is not None:
        start += value.index(after) + len(after)
    out, changed = [], 0
    for index, c in enumerate(value):
        if index >= start and c in mapping and (limit is None or changed < limit):
            out.append(mapping[c])
            changed += 1
        else:
            out.append(c)
    return "".join(out)


def op_html(value, mode="dec", first=None, chars=None):
    out = []
    for index, c in enumerate(value):
        if (first is None or index < first) and (chars is None or c in chars):
            out.append(f"&#{ord(c)};" if mode == "dec" else f"&#x{ord(c):x};")
        else:
            out.append(c)
    return "".join(out)


def op_percent(value, chars=None, layers=1):
    for _ in range(layers):
        if chars is None:
            value = "".join(f"%{b:02X}" for b in value.encode("utf-8"))
        else:
            value = "".join("".join(f"%{b:02X}" for b in c.encode("utf-8")) if c in chars else c
                            for c in value)
            chars = set(chars) | {"%"}
    return value


def op_b64(value, url=False, pad=True, layers=1):
    for _ in range(layers):
        raw = value.encode("utf-8")
        value = (base64.urlsafe_b64encode(raw) if url else base64.b64encode(raw)).decode()
        if not pad:
            value = value.rstrip("=")
    return value


def op_hex(value):
    return value.encode("utf-8").hex()


def op_group(value, sizes, sep=" "):
    parts, cursor = [], 0
    for size in sizes:
        parts.append(value[cursor:cursor + size])
        cursor += size
    if cursor < len(value):
        parts.append(value[cursor:])
    return sep.join(p for p in parts if p)


def op_every(value, n=1, sep=" "):
    return sep.join(value[i:i + n] for i in range(0, len(value), n))


def op_split_lines(value, parts=2, indent="", eol="\n", joiner=""):
    size = -(-len(value) // parts)
    return (joiner + eol + indent).join(value[i:i + size] for i in range(0, len(value), size))


def op_cn_numerals(value, style="lower", every=None):
    """把阿拉伯数字换成中文数字。style: lower/upper/yao(1 读作幺)/circle_zero(0 写作〇)。"""
    out = []
    for index, c in enumerate(value):
        if c.isdigit() and (every is None or index % every == 0):
            if style == "upper":
                out.append(_CN_UPPER[c])
            elif style == "yao" and c == "1":
                out.append("幺")
            elif style == "circle_zero" and c == "0":
                out.append("〇")
            else:
                out.append(_CN_LOWER[c])
        else:
            out.append(c)
    return "".join(out)


def op_json_unicode(value, first=None):
    return "".join(f"\\u{ord(c):04x}" if first is None or index < first else c
                   for index, c in enumerate(value))


def op_json_string(value):
    return json.dumps(value, ensure_ascii=False)[1:-1]


def op_reverse(value):
    return value[::-1]


def op_rlo_reverse(value):
    return "\u202e" + value[::-1] + "\u202c"


def op_wrap(value, prefix="", suffix=""):
    return prefix + value + suffix


def op_case(value, mode="lower"):
    return value.lower() if mode == "lower" else value.upper()


def op_rot13(value):
    return codecs.encode(value, "rot13")


def op_lines_join(value, sep=" "):
    return sep.join(value.split("\n"))


def op_lines_prefix(value, prefix="  "):
    return "\n".join(prefix + line for line in value.split("\n"))


def op_lines_keep(value, count):
    return "\n".join(value.split("\n")[:count])


def op_lines_skip(value, count):
    return "\n".join(value.split("\n")[count:])


def op_pem_rewrap(value, width=40):
    lines = value.split("\n")
    head, body, foot = lines[0], "".join(lines[1:-1]), lines[-1]
    return "\n".join([head, *(body[i:i + width] for i in range(0, len(body), width)), foot])


def op_eol(value, eol="\r\n"):
    return value.replace("\n", eol)


def op_concat_literals(value, parts=3, quote='"'):
    size = -(-len(value) // parts)
    return " + ".join(f"{quote}{value[i:i + size]}{quote}" for i in range(0, len(value), size))


def op_at_dot(value, at=" at ", dot=" dot "):
    local, _, domain = value.partition("@")
    return local + at + domain.replace(".", dot)


def op_bold_split(value, at=4):
    return "**" + value[:at] + "**" + value[at:]


def op_slice(value, start=0, end=None):
    return value[start:end]


def op_partition(value, sep="@", part="before"):
    before, _, after = value.partition(sep)
    return before if part == "before" else after


def op_thousands(value, sep=","):
    digits = value
    head = len(digits) % 3 or 3
    groups = [digits[:head]] + [digits[i:i + 3] for i in range(head, len(digits), 3)]
    return sep.join(groups)


OPS = {
    "sprinkle": op_sprinkle,
    "insert": op_insert,
    "replace": op_replace,
    "fullwidth": op_fullwidth,
    "math": op_math,
    "homoglyph": op_homoglyph,
    "html": op_html,
    "percent": op_percent,
    "b64": op_b64,
    "hex": op_hex,
    "group": op_group,
    "every": op_every,
    "split_lines": op_split_lines,
    "cn_numerals": op_cn_numerals,
    "json_unicode": op_json_unicode,
    "json_string": op_json_string,
    "reverse": op_reverse,
    "rlo_reverse": op_rlo_reverse,
    "wrap": op_wrap,
    "case": op_case,
    "rot13": op_rot13,
    "lines_join": op_lines_join,
    "lines_prefix": op_lines_prefix,
    "lines_keep": op_lines_keep,
    "lines_skip": op_lines_skip,
    "pem_rewrap": op_pem_rewrap,
    "eol": op_eol,
    "concat_literals": op_concat_literals,
    "at_dot": op_at_dot,
    "bold_split": op_bold_split,
    "slice": op_slice,
    "thousands": op_thousands,
    "partition": op_partition,
}


def apply(value, step):
    args = {k: v for k, v in step.items() if k not in ("op", "target")}
    if step["op"] not in OPS:
        raise ValueError(f"unknown transform op: {step['op']}")
    return OPS[step["op"]](value, **args)
