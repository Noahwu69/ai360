"""Bounded, position-mapped detection view for the DLP detectors.

Detectors (private keys, GitHub tokens, labeled contacts, and whatever later
detectors are added) are exact ASCII grammars. Before this module, trivially
transformed secrets -- a zero-width space inside a token, fullwidth digits, a
Cyrillic "р" in ``ghp_``, an HTML entity, a percent-encoded or base64-wrapped
value, a phone number written ``138 0013 8000`` -- were classified CLEAR and
submitted.

``detection_view(text)`` builds a *view* of the text in which such encodings are
undone. Every view character remembers the original span it came from, so a
detector match in the view maps back to an original span that covers every
original character the match was built from (``DetectionView.original_span``).
Redaction therefore still replaces the complete original spelling, including
the invisible characters and entity/percent/base64 wrapping around it.

The view is used only for detection. Submitted and redacted text always keeps
the user's original characters outside redacted spans.

Decisions (see also docs in the PR):

* Always: drop default-ignorable / format characters (ZWSP, ZWNJ, ZWJ, WJ, BOM,
  soft hyphen, bidi embeddings/isolates/marks, variation selectors, tag
  characters, Hangul fillers, ...); per-character NFKC; strip combining marks
  from ASCII bases; map other Unicode decimal digits to ASCII; map dash
  punctuation to ``-``; fold a small table of Cyrillic/Greek/Latin-extension
  homoglyphs to ASCII.
* Refuse (fail closed): bidi *override* characters U+202D/U+202E. They have no
  legitimate use in text sent to an AI service and make the logical order of a
  secret differ from what the user saw (CVE-2021-42574, "Trojan Source").
* Decode, bounded: HTML character references (``&#103;``, ``&#x67;``,
  ``&lowbar;``) and percent-encoded UTF-8 (``%5F``), at most three nested
  layers; text still changing after that is refused. Both only shrink the text.
* Decode, narrowly: a standalone base64 / base64url run of at least 16
  characters is replaced by its decoding only when it decodes to strictly valid
  UTF-8 that is entirely printable text. Random binary (hashes, DER key bodies,
  images) is left alone, and nothing inside PEM armor is ever decoded, so
  existing key-block detection is unchanged. Hex and ROT13 are deliberately
  out of scope (high false-positive rate, no bounded canonical form).
* Decode, bounded: JSON ``\\uXXXX`` escape runs (surrogate pairs combined, a
  lone surrogate or an escaped backslash leaves the run alone), in the same
  bounded rounds as entities and percent-encoding.
* Rejoin, narrowly: digit groups separated by short runs of spaces, dashes,
  dots, slashes, middle dots, ``、`` or commas are joined only when the joined
  run has the exact length of a mainland mobile number (11 digits) or resident
  ID (18 characters) *and* the grouping looks like a deliberate split (every
  group >= 3 digits, or >= 2 for IDs, or every group a single digit); thousands
  grouping (``13,800,138,000``) is never joined.
* Chinese numerals, narrowly: digit-by-digit numerals (一三八…, 壹贰叁…, 〇, 幺),
  alone or mixed with ASCII digits, become digits only when the run then spells
  exactly one mobile number or resident ID under the same grouping rules as
  the digit join. Positional numerals (十百千万) never take part, so dates and
  amounts stay as written.
* Phone formats: ``~``, ``～`` and ``。`` also separate digit groups; a leading
  ``(150)`` group joins; a ``+86`` / ``0086`` / ``(+86)`` prefix in front of an
  eleven-digit mobile number is folded into the number's first digit, so
  redaction replaces the prefix too. Landlines and other countries are left.
* Spelled-out e-mail: ``a at b dot com``, ``a(at)b(dot)com``, ``a [at] b [dot] com``,
  ``（at）``/``【at】``, ``a 艾特 b 点 com`` and ``a @ b . com`` are rewritten to
  ``a@b.com`` only when the whole run spells one address ending in an
  alphabetic TLD; a bare word ``at`` additionally needs a spelled ``dot`` /
  ``点`` / bracketed dot, so prose such as "look at example.com" is kept.
* Rejoin, narrowly: a known token prefix (``ghp_`` ... ``github_pat_``,
  ``AKIA``/``ASIA``, ``AIza``) whose body is split by whitespace or line breaks
  is rejoined when the pieces add up to exactly the format's body length
  (at most six pieces of four or more characters; gaps are blanks, line
  breaks, a shell ``\\`` line continuation, or a hyphen when the body alphabet
  has none).
* PEM armor: markers are matched case-insensitively with flexible spacing and
  rewritten canonically; single-line, JSON-escaped (``\\n``, ``\\/``) and
  ``"..."``-embedded blocks are re-split into lines so the existing strict block
  parser sees them. ``armor_outcome`` reports any private-key armor at all
  (truncated blocks, unsupported labels such as DSA/PGP) so the classifier can
  fail closed on it.

Limits: the view may not exceed ``MAX_VIEW_LENGTH`` characters or four times
the input; everything is linear in the input apart from the bounded rounds.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import html.entities
import re
import unicodedata

MAX_DECODE_ROUNDS = 3
MAX_VIEW_LENGTH = 8192
_MIN_BASE64_RUN = 16


class NormalizationRefused(ValueError):
    """The text cannot be put into a single unambiguous detection view."""


# --- character tables -------------------------------------------------------

# Default_Ignorable_Code_Point entries outside general category Cf.
_IGNORABLE_RANGES = (
    (0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0x1BCA0, 0x1BCA3),
    (0xE0000, 0xE0FFF), (0x2065, 0x2065),
)
_BIDI_OVERRIDES = frozenset('\u202d\u202e')

_HOMOGLYPHS = {
    # Cyrillic
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
    '\u0443': 'y', '\u0445': 'x', '\u0455': 's', '\u0456': 'i', '\u0458': 'j',
    '\u04bb': 'h', '\u0501': 'd', '\u051b': 'q', '\u051d': 'w', '\u04cf': 'l',
    '\u043a': 'k', '\u043c': 'm', '\u0442': 't', '\u0432': 'b', '\u043d': 'h',
    '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M',
    '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
    '\u0425': 'X', '\u0423': 'Y', '\u0405': 'S', '\u0406': 'I', '\u0408': 'J',
    '\u051a': 'Q', '\u051c': 'W', '\u04c0': 'I',
    # Greek
    '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H',
    '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O',
    '\u03a1': 'P', '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X', '\u03bf': 'o',
    '\u03b1': 'a', '\u03c1': 'p', '\u03bd': 'v', '\u03b9': 'i', '\u03ba': 'k',
    '\u03c5': 'u',
    # Armenian / Latin extensions that NFKC leaves alone
    '\u0585': 'o', '\u057d': 'u', '\u0261': 'g', '\u0251': 'a', '\u0131': 'i',
    '\u0237': 'j',
}
_DASHES = frozenset('\u2010\u2011\u2012\u2013\u2014\u2015\u2212\u2e3a\u2e3b\ufe58\ufe63\uff0d')


def _ignorable(char):
    code = ord(char)
    if unicodedata.category(char) == 'Cf':
        return True
    return any(low <= code <= high for low, high in _IGNORABLE_RANGES)


def _fold_char(char, previous_ascii):
    """Return the view spelling of one original character ('' drops it)."""
    if char.isascii():
        return char
    if _ignorable(char):
        return ''
    if unicodedata.category(char) in ('Mn', 'Me'):
        # Combining marks are dropped when they decorate an ASCII base.
        return '' if previous_ascii else char
    out = []
    for folded in unicodedata.normalize('NFKC', char):
        if folded.isascii():
            out.append(folded)
            continue
        if _ignorable(folded):
            continue
        if folded in _DASHES or unicodedata.category(folded) == 'Pd':
            out.append('-')
            continue
        if folded in _HOMOGLYPHS:
            out.append(_HOMOGLYPHS[folded])
            continue
        if unicodedata.category(folded) == 'Nd':
            out.append(str(unicodedata.decimal(folded)))
            continue
        decomposed = unicodedata.normalize('NFD', folded)
        base = decomposed[0]
        if (base.isascii() and base.isalnum()
                and all(unicodedata.category(c) in ('Mn', 'Me') for c in decomposed[1:])):
            out.append(base)
            continue
        out.append(folded)
    return ''.join(out)


# --- the view ---------------------------------------------------------------

class DetectionView:
    """Normalized text plus, per view character, the original [start, end) it came from."""

    __slots__ = ('original', 'text', 'starts', 'ends')

    def __init__(self, original, chars, starts, ends):
        self.original = original
        self.text = ''.join(chars)
        self.starts = starts
        self.ends = ends

    @property
    def changed(self):
        return self.text != self.original

    def original_span(self, start, end):
        if not 0 <= start < end <= len(self.text):
            raise NormalizationRefused('span outside view')
        return min(self.starts[start:end]), max(self.ends[start:end])

    def map_spans(self, spans):
        """Map (start, end, payload) view spans to original spans.

        Identical or fully contained mapped spans keep the outer one; a partial
        overlap means two findings share original characters ambiguously and
        is refused, matching the existing redaction contract.
        """
        mapped = sorted(((*self.original_span(start, end), payload) for start, end, payload in spans),
                        key=lambda span: (span[0], -span[1]))
        merged = []
        for start, end, payload in mapped:
            if merged and start < merged[-1][1]:
                if end <= merged[-1][1]:
                    continue
                raise NormalizationRefused('overlapping mapped spans')
            merged.append((start, end, payload))
        return merged


class _Builder:
    __slots__ = ('chars', 'starts', 'ends')

    def __init__(self):
        self.chars, self.starts, self.ends = [], [], []

    def add(self, text, start, end):
        for char in text:
            self.chars.append(char)
            self.starts.append(start)
            self.ends.append(end)

    def copy(self, view_chars, starts, ends, low, high):
        self.chars.extend(view_chars[low:high])
        self.starts.extend(starts[low:high])
        self.ends.extend(ends[low:high])


def _fold(chars, starts, ends):
    out = _Builder()
    previous_ascii = False
    for char, start, end in zip(chars, starts, ends):
        folded = _fold_char(char, previous_ascii)
        out.add(folded, start, end)
        if folded:
            previous_ascii = folded[-1].isascii()
    return out


def _substitute(builder, matches, decode):
    """Replace regex matches on the builder's text by decode(match) -> str | None."""
    text = ''.join(builder.chars)
    out = _Builder()
    cursor = 0
    changed = False
    for match in matches(text):
        decoded = decode(match, text)
        if decoded is None:
            continue
        out.copy(builder.chars, builder.starts, builder.ends, cursor, match.start())
        pieces = decoded if isinstance(decoded, list) else [(decoded, match.start(), match.end())]
        for piece, low, high in pieces:
            out.add(piece, min(builder.starts[low:high]), max(builder.ends[low:high]))
        cursor = match.end()
        changed = True
    if not changed:
        return builder, False
    out.copy(builder.chars, builder.starts, builder.ends, cursor, len(builder.chars))
    return out, True


_ENTITY = re.compile(r'&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});')


def _decode_entity(match, _text):
    entity = match.group(0)
    if entity[1] != '#' and entity[1:] not in html.entities.html5:
        return None   # only exact named references, never legacy prefixes such as "&not"
    decoded = html.unescape(entity)
    return None if decoded == entity else decoded


_PERCENT_RUN = re.compile(r'(?:%[0-9A-Fa-f]{2})+')


def _decode_percent(match, _text):
    """Decode a %XX run as UTF-8, mapping each character to its own %XX triplets."""
    decoder = codecs.getincrementaldecoder('utf-8')('strict')
    pieces = []
    char_start = match.start()
    try:
        for index in range(match.start(), match.end(), 3):
            produced = decoder.decode(bytes((int(match.string[index + 1:index + 3], 16),)))
            if produced:
                pieces.append((produced, char_start, index + 3))
                char_start = index + 3
        decoder.decode(b'', final=True)
    except UnicodeDecodeError:
        return None
    return pieces if char_start == match.end() else None


_JSON_UNICODE_RUN = re.compile(r'(?<!\\)(?:\\u[0-9A-Fa-f]{4})+')


def _decode_json_unicode(match, _text):
    """Decode a run of JSON ``\\uXXXX`` escapes; each character maps to its own escape(s).

    Surrogate pairs become one character mapped to both escapes; a lone
    surrogate leaves the whole run untouched. An escape preceded by a backslash
    (``\\\\u0067``, an escaped backslash) is literal text and is not decoded.
    """
    run, base = match.group(0), match.start()
    units = [int(run[k + 2:k + 6], 16) for k in range(0, len(run), 6)]
    pieces = []
    k = 0
    while k < len(units):
        unit = units[k]
        low, high = base + 6 * k, base + 6 * k + 6
        if 0xD800 <= unit <= 0xDBFF and k + 1 < len(units) and 0xDC00 <= units[k + 1] <= 0xDFFF:
            pieces.append((chr(0x10000 + ((unit - 0xD800) << 10) + (units[k + 1] - 0xDC00)), low, high + 6))
            k += 2
            continue
        if 0xD800 <= unit <= 0xDFFF:
            return None
        pieces.append((chr(unit), low, high))
        k += 1
    return pieces


_ARMOR_BEGIN = re.compile(
    r'(?<!-)-{3,}[ \t]*BEGIN[ \t]+((?:[A-Z0-9]+[ \t]+){0,4}?PRIVATE[ \t]+KEY(?:[ \t]+BLOCK)?)[ \t]*-{3,}',
    re.IGNORECASE | re.ASCII)
_ARMOR_END = re.compile(
    r'(?<!-)-{3,}[ \t]*END[ \t]+((?:[A-Z0-9]+[ \t]+){0,4}?PRIVATE[ \t]+KEY(?:[ \t]+BLOCK)?)[ \t]*-{3,}',
    re.IGNORECASE | re.ASCII)


def _armor_regions(text):
    regions = []
    for begin in _ARMOR_BEGIN.finditer(text):
        end = _ARMOR_END.search(text, begin.end())
        regions.append((begin.start(), end.end() if end else len(text)))
    return regions


_BASE64_RUN = re.compile(r'(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{%d,}={0,2}(?![A-Za-z0-9+/=_\-])'
                         % _MIN_BASE64_RUN)


def _printable_text(decoded):
    return all(c.isprintable() or c in '\t\r\n' for c in decoded)


def _decode_base64_factory(regions):
    def decode(match, _text):
        if any(low <= match.start() < high for low, high in regions):
            return None
        run = match.group(0)
        body = run.rstrip('=')
        if ('+' in body or '/' in body) and ('-' in body or '_' in body):
            return None
        if len(body) % 4 == 1:
            return None
        padded = body + '=' * (-len(body) % 4)
        try:
            if '-' in body or '_' in body:
                raw = base64.urlsafe_b64decode(padded)
            else:
                raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode('utf-8', errors='strict')
        except (binascii.Error, ValueError):
            return None
        if len(decoded) < 8 or not _printable_text(decoded):
            return None
        return decoded
    return decode


def _limit(builder, original):
    if len(builder.chars) > min(MAX_VIEW_LENGTH, 4 * len(original) + 64):
        raise NormalizationRefused('normalized view too large')


# --- structural repairs on the final view -------------------------------------

def _canonical_armor(builder):
    """Rewrite armor markers canonically and give each marker and body chunk its own line."""
    text = ''.join(builder.chars)
    if not _ARMOR_BEGIN.search(text):
        return builder
    pieces = []   # (view_low, view_high, replacement or None)
    for begin in _ARMOR_BEGIN.finditer(text):
        end = _ARMOR_END.search(text, begin.end())
        label = ' '.join(begin.group(1).upper().split())
        pieces.append((begin.start(), begin.end(), f'-----BEGIN {label}-----'))
        body_end = end.start() if end else len(text)
        body = text[begin.end():body_end]
        json_escaped = '\\n' in body or '\\/' in body or '\\r' in body
        single_line = '\n' not in body and '\r' not in body
        if json_escaped or single_line:
            pieces.append((begin.end(), body_end, None))
        if end:
            end_label = ' '.join(end.group(1).upper().split())
            pieces.append((end.start(), end.end(), f'-----END {end_label}-----'))
    out = _Builder()
    cursor = 0
    for low, high, replacement in sorted(pieces):
        if low < cursor:
            continue
        out.copy(builder.chars, builder.starts, builder.ends, cursor, low)
        if replacement is not None:
            line_start = text.rfind('\n', 0, low) + 1
            if text[line_start:low].strip(' \t') and replacement.startswith('-----BEGIN'):
                out.add('\n', builder.starts[low], builder.starts[low])
            out.add(replacement, min(builder.starts[low:high]), max(builder.ends[low:high]))
            following = text[high:high + 1]
            if replacement.startswith('-----END') and following and following not in '\r\n':
                out.add('\n', builder.ends[high - 1], builder.ends[high - 1])
        else:
            _rewrite_body(out, builder, text, low, high)
        cursor = high
    out.copy(builder.chars, builder.starts, builder.ends, cursor, len(builder.chars))
    return out


_BODY_TOKEN = re.compile(r'\\r\\n|\\n|\\r|\\/|[ \t]+|.', re.DOTALL)


def _rewrite_body(out, builder, text, low, high):
    """JSON escapes become real line breaks / slashes; blanks between base64 chunks become line breaks."""
    out.add('\n', builder.starts[low] if low < len(builder.starts) else 0,
            builder.starts[low] if low < len(builder.starts) else 0)
    for match in _BODY_TOKEN.finditer(text, low, high):
        token = match.group(0)
        start, end = match.start(), match.end()
        span = (min(builder.starts[start:end]), max(builder.ends[start:end]))
        if token in ('\\r\\n', '\\n', '\\r'):
            out.add('\n', *span)
        elif token == '\\/':
            out.add('/', *span)
        elif token[0] in ' \t':
            out.add('\n', *span)
        else:
            out.add(token, *span)
    position = builder.starts[high] if high < len(builder.starts) else (builder.ends[-1] if builder.ends else 0)
    out.add('\n', position, position)


_SEP_CLASS = r'[ \t\-./,_|~\u00b7\u30fb\u3001\u3002]'
# An optional parenthesised leading group, ``(150)2328-7628``, joins like any other group.
_DIGIT_RUN = re.compile(r'(?:\((?=[0-9]{3,4}\)))?(?<![0-9])[0-9]+(?:\)?%s{1,3}|\))[0-9]+'
                        r'(?:%s{1,3}[0-9]+)*(?:%s{0,3}[Xx](?![A-Za-z0-9]))?(?![0-9])'
                        % (_SEP_CLASS, _SEP_CLASS, _SEP_CLASS))
_RUN_PART = re.compile(r'[0-9Xx]+|[)%s]+' % _SEP_CLASS[1:-1])


def _window_ok(groups, separators):
    """Whether consecutive digit groups spell one mobile number or resident ID."""
    joined = ''.join(groups)
    if (separators and all(sep == ',' for sep in separators)
            and 1 <= len(groups[0]) <= 3 and all(len(g) == 3 for g in groups[1:])):
        return False   # thousands grouping such as 13,800,138,000
    sizes = [len(g) for g in groups]
    if len(joined) == 11 and joined.isdigit() and joined[0] == '1' and joined[1] in '3456789':
        return all(s >= 3 for s in sizes) or all(s == 1 for s in sizes)
    if len(joined) == 18 and joined[:17].isdigit():
        return all(s >= 2 for s in sizes) or all(s == 1 for s in sizes)
    return False


def _join_windows(match):
    """View pieces for one digit-group run with every phone/ID-shaped window joined."""
    run, base = match.group(0), match.start()
    paren = run.startswith('(')
    if paren:
        run, base = run[1:], base + 1
    groups, seps = [], []   # (text, start, end) relative to the run
    for part in _RUN_PART.finditer(run):
        target = groups if part.group(0)[0] in '0123456789Xx' else seps
        target.append((part.group(0), part.start(), part.end()))
    check_letter_sep = None
    if len(groups) > 1 and groups[-1][0] in ('X', 'x'):
        # A check letter written as its own group belongs to the group before it.
        groups[-2:] = [(groups[-2][0] + groups[-1][0], groups[-2][1], groups[-1][2])]
        check_letter_sep = seps.pop()
    dropped = set()
    joined_starts = set()
    i = 0
    while i < len(groups):
        total, joined_at = 0, None
        for j in range(i, len(groups)):
            total += len(groups[j][0])
            if total > 18:
                break
            if j > i and total in (11, 18) and _window_ok(
                    [g[0] for g in groups[i:j + 1]], [sep[0] for sep in seps[i:j]]):
                joined_at = j
                break
        if joined_at is None:
            i += 1
            continue
        for sep in seps[i:joined_at]:
            dropped.update(range(sep[1], sep[2]))
        joined_starts.add(i)
        if check_letter_sep and joined_at == len(groups) - 1:
            dropped.update(range(check_letter_sep[1], check_letter_sep[2]))
        i = joined_at + 1
    if not dropped:
        return None
    pieces = [(c, base + k, base + k + 1) for k, c in enumerate(run) if k not in dropped]
    if paren:
        if 0 not in joined_starts:
            return None   # "(150)" was not part of a joined number; leave the run alone
        first = pieces[0]
        pieces[0] = (first[0], base - 1, first[2])   # the "(" is redacted with the first digit
    return pieces


def _join_digit_groups(builder):
    regions = _armor_regions(''.join(builder.chars))

    def decode(match, _text):
        if any(low <= match.start() < high for low, high in regions):
            return None
        return _join_windows(match)
    return _substitute(builder, _DIGIT_RUN.finditer, decode)[0]


# Mainland country code in front of a mobile number: +86 / 0086 / (+86) / (86).
_COUNTRY_PHONE = re.compile(
    r'(?<![0-9A-Za-z+])(?:\+86|0086|\((?:\+|00)?86\))[ \t\-.]{0,3}(1[3-9][0-9]{9})(?![0-9A-Za-z])')


def _strip_country_code(builder):
    """Drop a +86-style prefix in front of a (joined) mobile number.

    The prefix is folded into the first digit's original span, so redaction
    replaces "+86 138..." as a whole. Only runs on numbers already spelled as
    exactly eleven mobile digits; landlines and other countries are untouched.
    """
    def decode(match, _text):
        digits = match.start(1)
        pieces = [(match.group(1)[0], match.start(), digits + 1)]
        pieces += [(c, digits + k, digits + k + 1) for k, c in enumerate(match.group(1)) if k]
        return pieces
    return _substitute(builder, _COUNTRY_PHONE.finditer, decode)[0]


# Chinese numerals that spell a single digit (no positional 十/百/千/万).
_CN_DIGITS = {
    '\u3007': '0', '零': '0', '一': '1', '幺': '1', '二': '2', '三': '3', '四': '4', '五': '5',
    '六': '6', '七': '7', '八': '8', '九': '9',
    '壹': '1', '贰': '2', '貳': '2', '叁': '3', '參': '3', '肆': '4', '伍': '5', '陆': '6', '陸': '6',
    '柒': '7', '捌': '8', '玖': '9',
}
_CN_DIGIT_CLASS = '[0-9%s]' % ''.join(_CN_DIGITS)
_CN_NUMERAL_RUN = re.compile(r'(?<!%s)%s+(?:[ \t\-]{1,3}%s+)*(?:[Xx](?![A-Za-z0-9]))?(?!%s)'
                             % (_CN_DIGIT_CLASS, _CN_DIGIT_CLASS, _CN_DIGIT_CLASS, _CN_DIGIT_CLASS))


def _convert_cn_numerals(builder):
    """Spell digit-by-digit Chinese numerals (一三八…, 壹贰…, 〇) as ASCII digits.

    Only a run that then spells exactly one mobile number or resident ID (same
    length, prefix and grouping rules as the digit-group join) is converted, so
    dates (二〇二六年), amounts (一千三百八十万) and short codes (一三八班) stay as
    written. Each numeral maps 1:1 to its own original character.
    """
    def decode(match, _text):
        run = match.group(0)
        if not any(c in _CN_DIGITS for c in run):
            return None
        converted = ''.join(_CN_DIGITS.get(c, c) for c in run)
        groups = re.findall(r'[0-9Xx]+', converted)
        separators = re.findall(r'[ \t\-]+', converted)
        if len(groups) > 1 and groups[-1] in ('X', 'x'):
            groups[-2:] = [groups[-2] + groups[-1]]
        if not _window_ok(groups, separators) and not (
                len(groups) == 1 and _window_ok(list(groups[0]), [])):
            return None
        return [(c, match.start() + k, match.start() + k + 1) for k, c in enumerate(converted)]
    return _substitute(builder, _CN_NUMERAL_RUN.finditer, decode)[0]


# Spelled-out e-mail separators: "a at b dot com", "a(at)b(dot)com", "a [at] b [dot] com",
# "a 艾特 b 点 com", "a @ b . com". Rewritten only when the whole thing spells one address.
_OPEN = r'[(\[{<\u3010\u3014\u300c]'
_CLOSE = r'[)\]}>\u3011\u3015\u300d]'
_AT = (r'(?P<at>[ \t]*%s[ \t]*(?i:at)[ \t]*%s[ \t]*|[ \t]+(?i:at)[ \t]+|[ \t]*艾特[ \t]*|[ \t]*@[ \t]*)'
       % (_OPEN, _CLOSE))
_DOT = (r'(?:[ \t]*%s[ \t]*(?i:dot)[ \t]*%s[ \t]*|[ \t]+(?i:dot)[ \t]+|[ \t]*点[ \t]*|[ \t]*\.[ \t]*)'
        % (_OPEN, _CLOSE))
_LABEL = r'[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?'
_SPELLED_EMAIL = re.compile(
    r'(?<![A-Za-z0-9._%%+\-])[A-Za-z0-9._%%+\-]{1,64}%s%s(?:%s%s){1,6}(?![A-Za-z0-9\-]|\.[A-Za-z0-9])'
    % (_AT, _LABEL, _DOT, _LABEL), re.ASCII)
_SEPARATOR_PART = re.compile(r'%s|%s' % (_AT.replace('?P<at>', ''), _DOT))


def _rewrite_spelled_email(builder):
    def decode(match, _text):
        text = match.group(0)
        at = match.group('at')
        if '@' in at and not at.strip(' \t') == '@':
            return None
        local_end = match.start('at') - match.start()
        tail = text[local_end:]
        pieces, words, cursor = [], [], 0
        for k, c in enumerate(text[:local_end]):
            pieces.append((c, match.start() + k, match.start() + k + 1))
        for part in _SEPARATOR_PART.finditer(tail):
            if part.start() < cursor:
                continue
            core = part.group(0).strip(' \t')
            if not core:
                continue
            for k in range(cursor, part.start()):
                pieces.append((tail[k], match.start() + local_end + k, match.start() + local_end + k + 1))
            symbol = '@' if not pieces or '@' not in ''.join(p[0] for p in pieces) else '.'
            pieces.append((symbol, match.start() + local_end + part.start(),
                           match.start() + local_end + part.end()))
            words.append(core)
            cursor = part.end()
        for k in range(cursor, len(tail)):
            pieces.append((tail[k], match.start() + local_end + k, match.start() + local_end + k + 1))
        spelled = ''.join(p[0] for p in pieces)
        if spelled == text or not re.fullmatch(r'[A-Za-z]{2,63}', spelled.rsplit('.', 1)[-1]):
            return None
        if words[0].lower() == 'at' and not any(w.lower() != '.' and w != '.' for w in words[1:]):
            return None   # bare "look at example.com" is prose, not an address
        return pieces
    return _substitute(builder, _SPELLED_EMAIL.finditer, decode)[0]


# (prefix, body length, body alphabet)
_SPLIT_PREFIXES = (
    ('github_pat_', 82, re.compile(r'[A-Za-z0-9_]')),
    ('ghp_', 36, re.compile(r'[A-Za-z0-9]')), ('gho_', 36, re.compile(r'[A-Za-z0-9]')),
    ('ghu_', 36, re.compile(r'[A-Za-z0-9]')), ('ghr_', 36, re.compile(r'[A-Za-z0-9]')),
    ('ghs_', 36, re.compile(r'[A-Za-z0-9]')),
    ('AKIA', 16, re.compile(r'[A-Z2-7]')), ('ASIA', 16, re.compile(r'[A-Z2-7]')),
    ('AIza', 35, re.compile(r'[A-Za-z0-9_\-]')),
)
_SPLIT_START = re.compile(r'(?<![A-Za-z0-9_])(?:%s)' % '|'.join(re.escape(p) for p, _, _ in _SPLIT_PREFIXES))
_MAX_GAP = 8
_MAX_PIECES = 6
_MIN_PIECE = 4   # every piece but the last; keeps prose such as "ghp_ followed by ..." out


def _gap_end(text, index, alphabet):
    """End of one separator gap inside a split token, or ``index`` when there is none.

    A gap is a run of blanks / line breaks, a shell line continuation (``\\``
    then a line break), or one hyphen when hyphens are not part of the body.
    """
    end = index
    if text[end] == '\\' and text[end + 1:end + 2] in ('\n', '\r'):
        end += 1
    elif text[end] == '-' and not alphabet.match('-'):
        return end + 1
    while end < len(text) and text[end] in ' \t\r\n' and end - index < _MAX_GAP:
        end += 1
    return end


def _rejoin_split_tokens(builder):
    text = ''.join(builder.chars)
    drops = set()
    for match in _SPLIT_START.finditer(text):
        prefix, length, alphabet = next(spec for spec in _SPLIT_PREFIXES if spec[0] == match.group(0))
        index, collected, gaps, piece = match.end(), 0, [], 0
        while index < len(text) and collected < length:
            if alphabet.match(text, index):
                collected += 1
                piece += 1
                index += 1
                continue
            if piece < _MIN_PIECE or len(gaps) + 1 >= _MAX_PIECES:
                break
            piece = 0
            gap_end = _gap_end(text, index, alphabet)
            if gap_end == index or gap_end >= len(text) or not alphabet.match(text, gap_end):
                break
            gaps.append((index, gap_end))
            index = gap_end
        if collected == length and gaps and not (index < len(text) and alphabet.match(text, index)):
            for low, high in gaps:
                drops.update(range(low, high))
    if not drops:
        return builder
    out = _Builder()
    for i, char in enumerate(builder.chars):
        if i not in drops:
            out.chars.append(char)
            out.starts.append(builder.starts[i])
            out.ends.append(builder.ends[i])
    return out


# --- public API -------------------------------------------------------------

def detection_view(text):
    """Build the bounded detection view of ``text`` or raise NormalizationRefused."""
    if type(text) is not str:
        raise NormalizationRefused('invalid input')
    builder = _Builder()
    builder.chars = list(text)
    builder.starts = list(range(len(text)))
    builder.ends = list(range(1, len(text) + 1))
    for _ in range(MAX_DECODE_ROUNDS + 1):
        # Decoded layers (``&#8238;``, ``%E2%80%AE``) are checked again before folding.
        if any(char in _BIDI_OVERRIDES for char in builder.chars):
            raise NormalizationRefused('bidi override')
        builder = _fold(builder.chars, builder.starts, builder.ends)
        _limit(builder, text)
        changed = False
        builder, step = _substitute(builder, _ENTITY.finditer, _decode_entity)
        changed |= step
        builder, step = _substitute(builder, _PERCENT_RUN.finditer, _decode_percent)
        changed |= step
        builder, step = _substitute(builder, _JSON_UNICODE_RUN.finditer, _decode_json_unicode)
        changed |= step
        regions = _armor_regions(''.join(builder.chars))
        builder, step = _substitute(builder, _BASE64_RUN.finditer, _decode_base64_factory(regions))
        changed |= step
        _limit(builder, text)
        if not changed:
            break
    else:
        raise NormalizationRefused('too many encoding layers')
    builder = _canonical_armor(builder)
    builder = _convert_cn_numerals(builder)
    builder = _join_digit_groups(builder)
    builder = _strip_country_code(builder)
    builder = _rewrite_spelled_email(builder)
    builder = _rejoin_split_tokens(builder)
    _limit(builder, text)
    return DetectionView(text, builder.chars, builder.starts, builder.ends)


_ARMOR_OUTCOMES = (('RSA PRIVATE KEY', 4), ('EC PRIVATE KEY', 5), ('OPENSSH PRIVATE KEY', 6))


_KEY_MATERIAL = re.compile(r'[A-Za-z0-9+/=]{16,}')


def armor_outcome(view_text):
    """Worker code for private-key armor that carries key material, complete or not (0 when none).

    A BEGIN marker followed by any base64 run of 16+ characters, or an END
    marker preceded by one, is treated as a (possibly truncated, possibly
    unsupported-label) private key. A bare marker mentioned in prose is not.
    """
    for begin in _ARMOR_BEGIN.finditer(view_text):
        end = _ARMOR_END.search(view_text, begin.end())
        if _KEY_MATERIAL.search(view_text, begin.end(), end.start() if end else len(view_text)):
            return _armor_code(begin.group(1))
    for end in _ARMOR_END.finditer(view_text):
        if _KEY_MATERIAL.search(view_text, 0, end.start()):
            return _armor_code(end.group(1))
    return 0


def _armor_code(label):
    label = ' '.join(label.upper().split())
    return next((value for name, value in _ARMOR_OUTCOMES if label == name), 3)


# Same precedence as the attachment branch of the classifier: failures first,
# then private keys, restricted marker, tokens, contacts; unknown codes rank
# just before CLEAR so a new detector added later still blocks.
_PRECEDENCE = (0, 3, 4, 5, 6, 2, 7, 8, 9, 10, 11, 14, 12, 13)
_CLEAR = 1


def most_restrictive(values):
    values = list(values)
    for value in _PRECEDENCE:
        if value in values:
            return value
    others = [value for value in values if value != _CLEAR]
    return others[0] if others else _CLEAR


def classify_with_views(classify_one, text):
    """Classify the original text and its detection view; return the most restrictive code.

    ``classify_one(text) -> int`` is the exact-grammar classifier. A view that
    cannot be built fails closed with code 0 (classification error).
    """
    try:
        view = detection_view(text)
    except NormalizationRefused:
        return 0
    values = [classify_one(text)]
    if view.changed:
        values.append(classify_one(view.text))
    armor = armor_outcome(view.text)
    if armor:
        values.append(armor)
    return most_restrictive(values)
