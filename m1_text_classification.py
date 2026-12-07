"""Bounded local classification for the synthetic M1 experiment."""
from __future__ import annotations

import ast
import multiprocessing
from multiprocessing.connection import wait
import re
import threading
import time
import unicodedata
import warnings
from dataclasses import dataclass, field
from enum import Enum

RESTRICTED_MARKER = "ai360-synthetic-restricted"
_REAP_TIMEOUT = 0.25
_PKCS8_BOUNDARIES = {
    f"-----BEGIN {label}-----": f"-----END {label}-----"
    for label in ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY")
}
_PEM_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

# Explicit bounded formats only. The surrounding identifier boundary prevents
# a valid-looking substring inside a longer ASCII token from being classified.
_GITHUB_TOKEN_PATTERNS = (
    (7, re.compile(r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (8, re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{82}(?![A-Za-z0-9_])")),
    (9, re.compile(r"(?<![A-Za-z0-9_])gho_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (10, re.compile(r"(?<![A-Za-z0-9_])ghu_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (11, re.compile(r"(?<![A-Za-z0-9_])ghr_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    (14, re.compile(r"(?<![A-Za-z0-9_])ghs_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
)
_BASE64URL_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
_STATELESS_INSTALL_APP = re.compile(r"(?<![A-Za-z0-9_])ghs_[A-Za-z0-9]+_(?=[A-Za-z0-9_-])")
_STATELESS_INSTALL_MIN_LENGTH = len("ghs_") + 36


class ClassificationOutcome(Enum):
    CLEAR = "clear"
    RESTRICTED = "restricted"
    PKCS8_PRIVATE_KEY = "pkcs8_private_key"
    RSA_PRIVATE_KEY = "rsa_private_key"
    EC_PRIVATE_KEY = "ec_private_key"
    OPENSSH_PRIVATE_KEY = "openssh_private_key"
    GITHUB_PAT = "github_pat"
    GITHUB_FINE_GRAINED_PAT = "github_fine_grained_pat"
    GITHUB_OAUTH_TOKEN = "github_oauth_token"
    GITHUB_APP_USER_TOKEN = "github_app_user_token"
    GITHUB_REFRESH_TOKEN = "github_refresh_token"
    GITHUB_APP_INSTALLATION_TOKEN = "github_app_installation_token"
    JWT = "jwt"
    BANK_CARD_NUMBER = "bank_card_number"
    CONTACT_PHONE = "contact_phone"
    CONTACT_EMAIL = "contact_email"
    RESIDENT_ID_FIELD = "resident_id_field"
    PYTHON_FUNCTION_SOURCE = "python_function_source"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    ERROR = "error"
    INDETERMINATE = "indeterminate"


_WORKER_OUTCOMES = {
    1: ClassificationOutcome.CLEAR,
    2: ClassificationOutcome.RESTRICTED,
    3: ClassificationOutcome.PKCS8_PRIVATE_KEY,
    4: ClassificationOutcome.RSA_PRIVATE_KEY,
    5: ClassificationOutcome.EC_PRIVATE_KEY,
    6: ClassificationOutcome.OPENSSH_PRIVATE_KEY,
    7: ClassificationOutcome.GITHUB_PAT,
    8: ClassificationOutcome.GITHUB_FINE_GRAINED_PAT,
    9: ClassificationOutcome.GITHUB_OAUTH_TOKEN,
    10: ClassificationOutcome.GITHUB_APP_USER_TOKEN,
    11: ClassificationOutcome.GITHUB_REFRESH_TOKEN,
    12: ClassificationOutcome.CONTACT_PHONE,
    13: ClassificationOutcome.CONTACT_EMAIL,
    14: ClassificationOutcome.GITHUB_APP_INSTALLATION_TOKEN,
    18: ClassificationOutcome.JWT,
    19: ClassificationOutcome.BANK_CARD_NUMBER,
    15: ClassificationOutcome.PYTHON_FUNCTION_SOURCE,
    16: ClassificationOutcome.RESIDENT_ID_FIELD,
}


_CONTACT_LINE = re.compile(
    r"[ \t]*(手机号|手机|mobile|phone|邮箱|email|身份证号|居民身份证号)[ \t]*[:：][ \t]*(.*?)[ \t]*\Z",
    re.IGNORECASE | re.ASCII,
)
_CONTACT_PHONE = re.compile(r"1[3-9][0-9]{9}\Z", re.ASCII)
_RESIDENT_ID_VALUE = re.compile(r"[0-9]{17}[0-9Xx]")
_EMAIL_LOCAL = re.compile(r"[A-Za-z0-9._%+\-]+\Z", re.ASCII)
_EMAIL_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_EMAIL_TLD = re.compile(r"[A-Za-z]{2,63}\Z", re.ASCII)


def _contact_email(value):
    if len(value) > 254 or value.count('@') != 1:
        return False
    local, domain = value.split('@')
    if (not 1 <= len(local) <= 64 or not _EMAIL_LOCAL.fullmatch(local) or
            local.startswith('.') or local.endswith('.') or '..' in local):
        return False
    labels = domain.split('.')
    return (len(labels) >= 2 and all(_EMAIL_DOMAIN_LABEL.fullmatch(label) for label in labels)
            and _EMAIL_TLD.fullmatch(labels[-1]) is not None)


def contact_spans(text, *, include_resident_id=False):
    """Return supported field-value spans measured in the original text.

    Only LF and CRLF terminate lines; a lone CR invalidates its whole LF line.
    Other Unicode line separators remain in the line and cannot match the grammar.
    """
    spans = []
    offset = 0
    lines = text.split('\n')
    for index, line in enumerate(lines):
        has_lf = index < len(lines) - 1
        raw_length = len(line) + (1 if has_lf else 0)
        if has_lf and line.endswith('\r'):
            line = line[:-1]
        if '\r' not in line:
            match = _CONTACT_LINE.fullmatch(line)
            if match:
                name, value = match.group(1), match.group(2)
                # ASCII lower is only applied to the already matched field name.
                phone = name in ('手机', '手机号') or name.lower() in ('mobile', 'phone')
                email = name == '邮箱' or name.lower() == 'email'
                if phone and _CONTACT_PHONE.fullmatch(value):
                    spans.append((offset + match.start(2), offset + match.end(2),
                                  ClassificationOutcome.CONTACT_PHONE))
                elif email and _contact_email(value):
                    spans.append((offset + match.start(2), offset + match.end(2),
                                  ClassificationOutcome.CONTACT_EMAIL))
                elif (include_resident_id and name in ('身份证号', '居民身份证号')
                      and _RESIDENT_ID_VALUE.fullmatch(value)):
                    spans.append((offset + match.start(2), offset + match.end(2),
                                  ClassificationOutcome.RESIDENT_ID_FIELD))
        offset += raw_length
    return tuple(spans)


def github_token_spans(text):
    """Return original-text spans and categories for the supported token formats."""
    spans = [(match.start(), match.end(), _WORKER_OUTCOMES[value])
             for value, pattern in _GITHUB_TOKEN_PATTERNS
             for match in pattern.finditer(text)
             if not is_placeholder_secret(_token_body(match.group(0)))]
    if "ghs_" in text:
        # Scan each segment once, including consecutive candidates within a segment.
        # A third dot and everything after it are outside the matched signature.
        segments = list(_BASE64URL_SEGMENT.finditer(text))
        for header, payload, signature in zip(segments, segments[1:], segments[2:]):
            if (payload.start() != header.end() + 1 or text[header.end()] != "."
                    or signature.start() != payload.end() + 1 or text[payload.end()] != "."):
                continue
            spans.extend(
                (app.start(), signature.end(), ClassificationOutcome.GITHUB_APP_INSTALLATION_TOKEN)
                for app in _STATELESS_INSTALL_APP.finditer(text, header.start(), header.end())
                if signature.end() - app.start() >= _STATELESS_INSTALL_MIN_LENGTH
            )
    return tuple(sorted(spans, key=lambda span: (span[0], span[1])))


# --- Documentation placeholders --------------------------------------------
# A real token body is random base62: 36 characters show ~26 distinct symbols
# and essentially never a run of six equal or eight consecutive characters.
_PLACEHOLDER_WORDS = re.compile(
    r"example|placeholder|redacted|replace_?me|your_?(?:token|key|secret|pat)|token_?here|"
    r"dummy|sample|fake_?token|changeme",
    re.IGNORECASE | re.ASCII,
)


def _token_body(token):
    """The random part of a GitHub token, after ``ghp_`` ... or ``github_pat_``."""
    return token[len("github_pat_"):] if token.startswith("github_pat_") else token[4:]


def is_placeholder_secret(body):
    """True for documentation stand-ins such as ``ghp_`` + 36 ``x``.

    Only the random part after the fixed prefix is judged. The thresholds are
    far outside what a random base62 body of 20+ characters produces, so a real
    credential is not dropped; see the PR for the probability estimate.
    """
    if len(body) < 20:
        return False
    if len(set(body)) < 8 or _PLACEHOLDER_WORDS.search(body):
        return True
    run = ascending = 1
    for previous, current in zip(body, body[1:]):
        run = run + 1 if current == previous else 1
        ascending = ascending + 1 if ord(current) == ord(previous) + 1 else 1
        if run >= 6 or ascending >= 8:
            return True
    return False


# --- JWT (JWS compact serialization) ---------------------------------------
# A segment is base64url, or an already-decoded JSON object: a normalization
# layer that decodes standalone base64url runs turns ``eyJ...`` into ``{...}``.
# Segments may be followed by one line break (tokens wrapped at the dots).
_JWT_OBJECT = r"\{[^{}\r\n]{1,1024}\}"
_JWT_DOT = r"\.(?:\r?\n)?[ \t]{0,8}"
_JWT_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9_\-])(eyJ[A-Za-z0-9_\-]{8,}|" + _JWT_OBJECT + r")" + _JWT_DOT +
    r"([A-Za-z0-9_\-]{4,}|" + _JWT_OBJECT + r")" + _JWT_DOT +
    r"([A-Za-z0-9_\-]*)(?![A-Za-z0-9_\-])",
    re.ASCII,
)


def _base64url_json(segment):
    import base64
    import binascii
    import json
    try:
        if segment.startswith("{"):
            value = json.loads(segment)
        else:
            if len(segment) % 4 == 1:
                return None
            raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
            value = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def jwt_spans(text):
    """Three base64url segments whose header decodes to a JSON object with ``alg``.

    The payload must decode to a JSON object as well. The signature may be empty
    only for ``alg: none``. Documentation such as ``header.payload.signature``
    or ``eyJ...`` alone never decodes and is not matched.
    """
    if "eyJ" not in text and "alg" not in text:
        return ()
    spans = []
    for match in _JWT_CANDIDATE.finditer(text):
        header = _base64url_json(match.group(1))
        if header is None or not isinstance(header.get("alg"), str) or not header["alg"]:
            continue
        if _base64url_json(match.group(2)) is None:
            continue
        signature = match.group(3)
        if header["alg"].lower() == "none" or len(signature) >= 16:
            spans.append((match.start(), match.end(), ClassificationOutcome.JWT))
    return tuple(spans)


# --- Bank card numbers (PAN) -----------------------------------------------
# Contiguous 13-19 digits, or 4-digit groups (Amex 4-6-5) joined by one
# consistent separator. Digit, ASCII letter and underscore neighbours are
# boundaries, so order numbers like SF1247..., hashes and longer runs never
# yield a substring match. CJK text directly before the digits is fine.
_SEP = r"[ \t\u00a0\u2007\u202f\u3000\-\u2010-\u2015\u2212\uff0d\u3001]"
_CARD_CANDIDATE = re.compile(
    r"(?<![0-9A-Za-z_])(?:[0-9]{13,19}"
    r"|[0-9]{4}(" + _SEP + r")[0-9]{6}\1[0-9]{5}"
    # 4 + 11: an Amex 4-6-5 whose 6+5 tail a normalization view has rejoined
    # as one phone-shaped run; accepted for Amex numbers only (see below).
    r"|3[47][0-9]{2}" + _SEP + r"[0-9]{11}"
    r"|[0-9]{4}(" + _SEP + r")[0-9]{4}(?:\2[0-9]{4}){1,3}(?:\2[0-9]{1,3})?"
    r")(?![0-9A-Za-z_])"
)
_CARD_CONTEXT = re.compile(
    r"(?:卡号|银行卡|信用卡|借记卡|储蓄卡|贷记卡|银联|开户行|收款账号|银行账号|"
    r"\bcard\b|\bcard[ _-]?(?:no|num|number)\b|\bpan\b|\bcredit\b|\bdebit\b|\bvisa\b|"
    r"\bmastercard\b|\bamex\b|\bunionpay\b)",
    re.IGNORECASE | re.ASCII,
)
_CARD_CONTEXT_WINDOW = 24
# Irregular grouping (6-8-2, 8 + line break + 8, **6**10, 4.4.4.4) is only
# accepted for a known network number with a card word, or 卡/账号, before it.
_CARD_LOOSE = re.compile(
    r"(?<![0-9A-Za-z_])[0-9]{2,}(?:(?:" + _SEP + r"|\r?\n|[*`./]){1,2}[0-9]{2,}){1,6}(?![0-9A-Za-z_])"
)
_CARD_LOOSE_CONTEXT = re.compile(r"卡|账号|账户|\bcard\b|\bpan\b", re.IGNORECASE | re.ASCII)
# Digit-by-digit Chinese numerals (六二二八…, 陆贰贰捌…), alone or mixed with
# ASCII digits; positional 十/百/千/万 never take part. Same rule as loose.
_CN_CARD_DIGITS = {
    "〇": "0", "零": "0", "一": "1", "幺": "1", "二": "2", "三": "3", "四": "4", "五": "5",
    "六": "6", "七": "7", "八": "8", "九": "9", "壹": "1", "贰": "2", "貳": "2", "叁": "3",
    "參": "3", "肆": "4", "伍": "5", "陆": "6", "陸": "6", "柒": "7", "捌": "8", "玖": "9",
}
_CN_CARD_CLASS = "[0-9" + "".join(_CN_CARD_DIGITS) + "]"
_CARD_CN_NUMERAL = re.compile(r"(?<!" + _CN_CARD_CLASS + r")" + _CN_CARD_CLASS + r"{13,19}(?!"
                              + _CN_CARD_CLASS + r")")
_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)


def luhn_valid(digits):
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = ord(char) - 48
        if index % 2:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


def card_brand(digits):
    """Issuer network for an IIN/length pair the networks actually issue, else None."""
    length = len(digits)
    if digits.startswith("62") and 16 <= length <= 19:
        return "unionpay"
    if digits[0] == "4" and length in (13, 16, 19):
        return "visa"
    if length == 16 and ("51" <= digits[:2] <= "55" or "2221" <= digits[:4] <= "2720"):
        return "mastercard"
    if length == 15 and digits[:2] in ("34", "37"):
        return "amex"
    return None


def _looks_like_resident_id(digits):
    # A Gansu (62xxxx) resident ID is also 62 + 16 digits; leave valid IDs to
    # the resident-ID rule instead of reporting them as cards.
    if len(digits) != 18:
        return False
    import datetime
    try:
        birth = datetime.date(int(digits[6:10]), int(digits[10:12]), int(digits[12:14]))
    except ValueError:
        return False
    if birth.year < 1900:
        return False
    total = sum((ord(c) - 48) * w for c, w in zip(digits[:17], _ID_WEIGHTS))
    return "10X98765432"[total % 11] == digits[17]


def bank_card_spans(text):
    """Luhn-valid card numbers measured in the original text.

    Strong: a known network IIN and length (UnionPay 62, Visa 4, Mastercard
    51-55/2221-2720, Amex 34/37). Weak: any other Luhn-valid 13-19 digits, only
    with a card word (卡号, 银行卡, card number, ...) shortly before it on the
    same line. A number of one repeated digit is never reported.
    """
    spans = []
    for match in _CARD_CANDIDATE.finditer(text):
        start, end = match.span()
        before = text[start - 2:start] if start >= 2 else ""
        after = text[end:end + 2]
        # A separator plus digit next to the match means a longer grouped run.
        if (len(before) == 2 and before[0].isdigit() and re.fullmatch(_SEP, before[1])) or (
                len(after) == 2 and after[1].isdigit() and re.fullmatch(_SEP, after[0])):
            continue
        digits = "".join(c for c in match.group(0) if "0" <= c <= "9")
        if not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or not luhn_valid(digits):
            continue
        if re.fullmatch(r"[0-9]{4}\D[0-9]{11}", match.group(0)) and card_brand(digits) != "amex":
            continue
        if _looks_like_resident_id(digits):
            continue
        if card_brand(digits) is None:
            line_start = text.rfind("\n", 0, start) + 1
            window = text[max(line_start, start - _CARD_CONTEXT_WINDOW):start]
            if not _CARD_CONTEXT.search(window):
                continue
        spans.append((start, end, ClassificationOutcome.BANK_CARD_NUMBER))
    loose = list(_CARD_LOOSE.finditer(text))
    if any(c in _CN_CARD_DIGITS for c in text):
        loose.extend(m for m in _CARD_CN_NUMERAL.finditer(text)
                     if any(c in _CN_CARD_DIGITS for c in m.group(0)))
    for match in loose:
        start, end = match.span()
        if any(start < s_end and s_start < end for s_start, s_end, _ in spans):
            continue
        digits = "".join(c for c in (_CN_CARD_DIGITS.get(c, c) for c in match.group(0)) if "0" <= c <= "9")
        if (not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or card_brand(digits) is None
                or not luhn_valid(digits) or _looks_like_resident_id(digits)):
            continue
        line_start = text.rfind("\n", 0, start) + 1
        window = text[max(line_start, start - _CARD_CONTEXT_WINDOW):start]
        if _CARD_LOOSE_CONTEXT.search(window) or _CARD_CONTEXT.search(window):
            spans.append((start, end, ClassificationOutcome.BANK_CARD_NUMBER))
    return tuple(sorted(spans, key=lambda span: (span[0], span[1])))


def _contains_pkcs8_private_key(text):
    """Recognize a complete textual block without parsing its key material."""
    end = None
    body = []
    for raw_line in text.splitlines():
        line = raw_line.strip(" \t")
        if line in _PKCS8_BOUNDARIES:
            end = _PKCS8_BOUNDARIES[line]
            body.clear()
        elif end is not None:
            if line == end:
                encoded = "".join(body)
                if encoded and _PEM_BASE64.fullmatch(encoded):
                    return True
                end = None
            else:
                body.append(line)
    return False


def _contains_labeled_private_key(text, label, *, allow_encrypted_headers=False):
    begin = f"-----BEGIN {label} PRIVATE KEY-----"
    end = f"-----END {label} PRIVATE KEY-----"
    body = None
    for raw_line in text.splitlines():
        line = raw_line.strip(" \t")
        if line == begin:
            body = []
        elif body is not None:
            if line == end:
                lines = body
                if allow_encrypted_headers and lines and lines[0].startswith("Proc-Type:"):
                    if (len(lines) < 4 or
                        not re.fullmatch(r"Proc-Type:[ \t]*4,ENCRYPTED", lines[0]) or
                        not re.fullmatch(r"DEK-Info:[ \t]*[A-Za-z0-9-]+,(?:[0-9A-Fa-f]{2})+", lines[1]) or
                        lines[2] != ""):
                        body = None
                        continue
                    lines = lines[3:]
                encoded = "".join(lines)
                if encoded and _PEM_BASE64.fullmatch(encoded):
                    return True
                body = None
            else:
                body.append(line)
    return False


def _is_python_source_module(text, *, fenced=False):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            module = ast.parse(text, mode="exec")
        except SyntaxError:
            return False
    first_definition = 1 if ast.get_docstring(module, clean=False) is not None else 0
    while (first_definition < len(module.body)
           and isinstance(module.body[first_definition], (ast.Import, ast.ImportFrom))):
        first_definition += 1
    definitions = module.body[first_definition:]
    function_nodes = (ast.FunctionDef, ast.AsyncFunctionDef)
    has_class = False
    for statement in definitions:
        if isinstance(statement, function_nodes):
            continue
        if (isinstance(statement, ast.ClassDef)
                and any(isinstance(member, function_nodes) for member in statement.body)):
            has_class = True
            continue
        return False
    # A bare module of only functions still requires definitions from the start.
    return bool(definitions) and (fenced or has_class or first_definition == 0)


def _markdown_python_blocks(text):
    from ai360_vendor.mistune.block_parser import BlockParser, BlockState

    class LiteralInfoParser(BlockParser):
        def parse_fenced_code(self, match, state):
            end = super().parse_fenced_code(match, state)
            if end is not None:
                # Mistune unescapes and strips the info string in its token.
                state.tokens[-1]["literal_info"] = match.group("fenced_3")
            return end

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    state = BlockState()
    state.process(text if text.endswith("\n") else text + "\n")
    LiteralInfoParser().parse(state)
    for token in state.tokens:
        if token["type"] == "block_code" and token["style"] == "fenced":
            label = token["literal_info"].strip(" \t")
            if label.isascii() and label.lower() == "python":
                yield token["raw"]


def is_python_function_source(text):
    """Recognize supported bare modules and source in root-level Python fences."""
    if _is_python_source_module(text):
        return True
    if "```" not in text and "~~~" not in text:
        return False
    return any(_is_python_source_module(block, fenced=True)
               for block in _markdown_python_blocks(text))


def _classify_worker(result, text, *, table_content=False):
    if type(text) is tuple:
        try:
            import base64
            from m2_csv_attachment import parse_csv_attachment
            from m2_tsv_attachment import parse_tsv_attachment
            filename, raw, *format_tag = text
            if format_tag not in ([], ['tsv']):
                raise ValueError('invalid classification format')
            parser = parse_tsv_attachment if format_tag else parse_csv_attachment
            attachment = parser(filename, base64.b64encode(raw).decode('ascii'))
            outcomes = []
            for item in (attachment.text, *(cell for row in attachment.rows for cell in row)):
                _classify_worker(result, item, table_content=True)
                outcomes.append(result.value)
            for row in attachment.rows[1:]:
                for column, value in zip(attachment.columns, row):
                    if value and column == 'phone':
                        outcomes.append(12)
                    elif value and column == 'email':
                        outcomes.append(13)
            result.value = next((v for v in (0, 3, 4, 5, 6, 2, 7, 8, 9, 10, 11, 14, 12, 13)
                                 if v in outcomes), 1)
        except Exception:
            result.value = 0
        return
    if _contains_pkcs8_private_key(text):
        result.value = 3
        return
    for value, label, headers in ((4, "RSA", True), (5, "EC", True), (6, "OPENSSH", False)):
        if _contains_labeled_private_key(text, label, allow_encrypted_headers=headers):
            result.value = value
            return
    restricted = RESTRICTED_MARKER in unicodedata.normalize("NFKC", text).casefold()
    if restricted:
        result.value = 2
        return
    if not table_content and jwt_spans(text):
        result.value = 18
        return
    categories = {outcome for _, _, outcome in github_token_spans(text)}
    for value, _ in _GITHUB_TOKEN_PATTERNS:
        if _WORKER_OUTCOMES[value] in categories:
            result.value = value
            return
    contacts = {outcome for _, _, outcome in contact_spans(text, include_resident_id=not table_content)}
    for value in (12, 13, 16):
        if _WORKER_OUTCOMES[value] in contacts:
            result.value = value
            return
    if not table_content and bank_card_spans(text):
        result.value = 19
        return
    try:
        result.value = 15 if not table_content and is_python_function_source(text) else 1
    except Exception:
        # Parser failures must stop submission without logging source or diagnostics.
        result.value = 0


@dataclass
class _ClassificationJob:
    completed: threading.Event = field(default_factory=threading.Event)
    process: object | None = None
    started: bool = False
    outcome: ClassificationOutcome = ClassificationOutcome.UNAVAILABLE


class TextClassifier:
    """One process at a time; a failed reap keeps the admission slot occupied."""

    def __init__(self, *, timeout=1.0):
        if not 0 < timeout <= 1.0:
            raise ValueError("invalid classification timeout")
        self.timeout = timeout
        self._context = multiprocessing.get_context("spawn")
        self._lock = threading.Lock()
        self._active = None
        self._closed = False

    def classify(self, text):
        if not isinstance(text, str) or len(text) > 2048:
            return ClassificationOutcome.ERROR
        return self._classify(text)

    def classify_csv(self, filename, raw):
        if type(filename) is not str or type(raw) is not bytes or not 1 <= len(raw) <= 8192:
            return ClassificationOutcome.ERROR
        return self._classify((filename, raw))

    def classify_tsv(self, filename, raw):
        if type(filename) is not str or type(raw) is not bytes or not 1 <= len(raw) <= 8192:
            return ClassificationOutcome.ERROR
        return self._classify((filename, raw, 'tsv'))

    def _classify(self, text):
        with self._lock:
            if self._closed or self._active is not None:
                return ClassificationOutcome.UNAVAILABLE
            deadline = time.monotonic() + self.timeout
            job = _ClassificationJob()
            self._active = job
        # Windows process startup can block on its bootstrap pipe. Keep that
        # wait off the request thread, without admitting replacement jobs.
        supervisor = threading.Thread(
            target=self._supervise, args=(job, text, deadline), daemon=True)
        try:
            supervisor.start()
        except RuntimeError:
            with self._lock:
                self._active = None
            return ClassificationOutcome.UNAVAILABLE

        remaining = deadline - time.monotonic() + _REAP_TIMEOUT
        if not job.completed.wait(max(0, remaining)):
            return ClassificationOutcome.TIMEOUT
        with self._lock:
            return ClassificationOutcome.UNAVAILABLE if self._closed else job.outcome

    def _supervise(self, job, text, deadline):
        try:
            job.outcome = self._run_worker(job, text, deadline)
        finally:
            reaped = self._reap(job)
            with self._lock:
                if reaped:
                    self._active = None
                elif job.outcome in _WORKER_OUTCOMES.values():
                    job.outcome = ClassificationOutcome.UNAVAILABLE
                job.completed.set()

    def _run_worker(self, job, text, deadline):
        try:
            result = self._context.RawValue("i", 0)
            job.process = self._context.Process(target=_classify_worker, args=(result, text))
            with self._lock:
                if self._closed:
                    return ClassificationOutcome.UNAVAILABLE
            if time.monotonic() >= deadline:
                return ClassificationOutcome.TIMEOUT
            job.process.start()
            job.started = True
        except Exception:
            return ClassificationOutcome.UNAVAILABLE

        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not wait([job.process.sentinel], remaining):
                return ClassificationOutcome.TIMEOUT
            value = result.value if job.process.exitcode == 0 else 0
            outcome = _WORKER_OUTCOMES.get(value, ClassificationOutcome.ERROR)
            if time.monotonic() >= deadline:
                return ClassificationOutcome.TIMEOUT
            return outcome
        except (OSError, ValueError, AssertionError):
            return ClassificationOutcome.ERROR

    @staticmethod
    def _reap(job):
        process = job.process
        if process is None:
            return True
        try:
            if job.started or getattr(process, "pid", None) is not None:
                if process.is_alive():
                    process.terminate()
                process.join(_REAP_TIMEOUT)
                if process.is_alive():
                    return False
            process.close()
            return True
        except (OSError, ValueError, AssertionError):
            return False

    def close(self):
        with self._lock:
            self._closed = True
            job = self._active
        if job is not None and job.completed.wait(self.timeout + _REAP_TIMEOUT):
            # Only retry cleanup after the supervisor has stopped using the handle.
            with self._lock:
                if self._active is job and self._reap(job):
                    self._active = None
