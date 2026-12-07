"""Shared envelope checks for single in-memory text attachments (TXT, CSV, TSV).

The filename and base64 rules below were previously copied verbatim into
``m2_text_attachment.parse_attachment`` and ``m2_csv_attachment``. Keep them in
one place so the three formats cannot drift apart; format-specific grammar
(CSV quoting, TSV tabs) stays in each format's own module.
"""
import base64
import binascii
import unicodedata

MAX_FILENAME_LENGTH = 128
MAX_ENCODED_LENGTH = 10924  # base64 length of MAX_RAW_BYTES
MAX_RAW_BYTES = 8192
MAX_TEXT_LENGTH = 2048


def decode_text_attachment(filename, content_b64, extension):
    """Validate ``filename`` and strict canonical base64 UTF-8 text; return ``(raw, text)``.

    ``extension`` is matched case-insensitively, for example ``'.txt'``.
    Every failure raises ``ValueError('invalid filename')`` or
    ``ValueError('invalid content')`` without echoing the input.
    """
    if (type(filename) is not str or not 1 <= len(filename) <= MAX_FILENAME_LENGTH or
        filename in ('.', '..') or ':' in filename or '/' in filename or '\\' in filename or
        any(unicodedata.category(c) in ('Cc', 'Cs') for c in filename) or
        not filename.lower().endswith(extension)):
        raise ValueError('invalid filename')
    if type(content_b64) is not str or not 1 <= len(content_b64) <= MAX_ENCODED_LENGTH:
        raise ValueError('invalid content')
    try:
        raw = base64.b64decode(content_b64, validate=True)
        if (base64.b64encode(raw).decode('ascii') != content_b64
                or not 1 <= len(raw) <= MAX_RAW_BYTES or raw.startswith(b'\xef\xbb\xbf')):
            raise ValueError('invalid content')
        text = raw.decode('utf-8', errors='strict')
    except (UnicodeError, binascii.Error) as exc:
        raise ValueError('invalid content') from exc
    if (len(text) > MAX_TEXT_LENGTH or not text.strip() or
        any((ord(c) < 32 and c not in '\r\n\t') or ord(c) == 127 for c in text)):
        raise ValueError('invalid content')
    return raw, text
