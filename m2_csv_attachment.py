"""Bounded, strictly parsed contact CSV attachments; no dialect guessing."""
import base64
import hashlib
import re
from dataclasses import dataclass

# Kept under its historical private name: m2_tsv_attachment imports it from here.
from m2_attachment_envelope import decode_text_attachment as _decode_contact_attachment


@dataclass(frozen=True)
class CsvAttachment:
    filename: str
    raw: bytes
    text: str
    sha256: str
    rows: tuple
    columns: tuple


_HEADERS = {'name': 'name', '姓名': 'name', 'company': 'company', '公司': 'company',
            '手机': 'phone', '手机号': 'phone', 'mobile': 'phone', 'phone': 'phone',
            '邮箱': 'email', 'email': 'email'}


def _rows(text, *, spans=None):
    """Parse a deliberately narrow CSV grammar; fields may not contain newlines."""
    rows, row, field = [], [], []
    state = 'start'
    i = 0
    line_start = field_start = 0
    while i < len(text):
        c = text[i]
        if c in '\r\n':
            if state == 'quoted' or (c == '\r' and (i + 1 == len(text) or text[i + 1] != '\n')):
                raise ValueError('invalid CSV line')
            if not text[line_start:i].strip(' \t'):
                raise ValueError('blank CSV line')
            if spans is not None:
                spans.append((field_start, i))
            if c == '\r':
                i += 1
            row.append(''.join(field))
            rows.append(tuple(row))
            if len(rows) > 101:
                raise ValueError('too many CSV rows')
            row, field, state = [], [], 'start'
            line_start = field_start = i + 1
        elif state == 'quoted':
            if c == '"':
                if i + 1 < len(text) and text[i + 1] == '"':
                    field.append('"')
                    i += 1
                else:
                    state = 'after_quote'
            else:
                field.append(c)
        elif c == ',':
            if spans is not None:
                spans.append((field_start, i))
                field_start = i + 1
            row.append(''.join(field))
            if len(row) >= 4:
                raise ValueError('too many CSV columns')
            field, state = [], 'start'
        elif state == 'after_quote':
            raise ValueError('invalid quoted field')
        elif c == '"':
            if state != 'start':
                raise ValueError('invalid CSV quote')
            state = 'quoted'
        else:
            field.append(c)
            state = 'unquoted'
        if len(field) > 512:
            raise ValueError('CSV field too long')
        i += 1
    if state == 'quoted':
        raise ValueError('unterminated CSV quote')
    if row or field or state != 'start':
        if not text[line_start:].strip(' \t'):
            raise ValueError('blank CSV line')
        if spans is not None:
            spans.append((field_start, len(text)))
        row.append(''.join(field))
        rows.append(tuple(row))
    if not 2 <= len(rows) <= 101:
        raise ValueError('invalid CSV row count')
    return tuple(rows)


def _contact_columns(rows, *, minimum=1, format_name='CSV', allow_resident_id=False):
    header = rows[0]
    headers = _HEADERS | {'身份证号': 'resident_id', '居民身份证号': 'resident_id'} if allow_resident_id else _HEADERS
    columns = tuple(headers.get(h.lower() if h.isascii() else h) for h in header)
    if (not minimum <= len(columns) <= 4 or None in columns or len(set(columns)) != len(columns)
            or not {'phone', 'email'}.intersection(columns)):
        raise ValueError(f'invalid {format_name} header')
    from m1_text_classification import _CONTACT_PHONE, _RESIDENT_ID_VALUE, _contact_email
    for row in rows[1:]:
        if len(row) != len(columns):
            raise ValueError(f'invalid {format_name} row')
        for column, value in zip(columns, row):
            if value and ((column == 'phone' and not _CONTACT_PHONE.fullmatch(value)) or
                          (column == 'email' and not _contact_email(value)) or
                          (column == 'resident_id' and not _RESIDENT_ID_VALUE.fullmatch(value))):
                raise ValueError('invalid contact value')
    return columns


def parse_csv_attachment(filename, content_b64):
    return _parse_csv(filename, content_b64, allow_resident_id=False)


def parse_csv_redaction_source(filename, content_b64):
    return _parse_csv(filename, content_b64, allow_resident_id=True)


def _parse_csv(filename, content_b64, *, allow_resident_id):
    raw, text = _decode_contact_attachment(filename, content_b64, '.csv')
    rows = _rows(text)
    columns = _contact_columns(rows, allow_resident_id=allow_resident_id)
    return CsvAttachment(filename, raw, text, hashlib.sha256(raw).hexdigest(), rows, columns)


CSV_REDACTED_FILENAME = 'redacted.csv'


class CsvContactResidual(ValueError):
    """A removed value is still present in content slated for retention."""


def _validate_contact_output(output, expected_rows, columns, removed, format_name):
    if output.rows != tuple(expected_rows) or output.columns != columns:
        raise ValueError(f'invalid redacted {format_name}')
    retained = [output.text.casefold()]
    retained.extend(value.casefold() for row in output.rows for value in row)
    if any(value in content for value in removed for content in retained):
        raise CsvContactResidual(f'contact value remains in the redacted {format_name}')


def redact_csv_contacts(attachment):
    """Clear contact cells, drop any identity column, and preserve other CSV lexemes."""
    spans = []
    rows = _rows(attachment.text, spans=spans)
    width = len(attachment.columns)
    identity_column = (attachment.columns.index('resident_id')
                       if 'resident_id' in attachment.columns else None)
    keep = tuple(i for i in range(width) if i != identity_column)
    columns = tuple(attachment.columns[i] for i in keep)
    expected_rows = []
    removed = set()
    pieces = []
    count = 0
    for row_index, row in enumerate(rows):
        if row_index and identity_column is not None and row[identity_column]:
            removed.add(row[identity_column].casefold())
        expected_row = []
        cells = []
        for index in keep:
            start, end = spans[row_index * width + index]
            lexeme = attachment.text[start:end]
            value = row[index]
            if row_index and value and attachment.columns[index] in ('phone', 'email'):
                removed.add(value.casefold())
                count += 1
                value = ''
                lexeme = '""' if lexeme.startswith('"') else ''
            if len(keep) == 1 and not lexeme:
                lexeme = '""'
            expected_row.append(value)
            cells.append(lexeme)
        next_row = (row_index + 1) * width
        next_start = spans[next_row][0] if next_row < len(spans) else len(attachment.text)
        ending = attachment.text[spans[next_row - 1][1]:next_start]
        pieces.append(','.join(cells) + ending)
        expected_rows.append(tuple(expected_row))
    if not count and identity_column is None:
        raise ValueError('no contact cells to clear')
    candidate = ''.join(pieces)
    output = parse_csv_attachment(CSV_REDACTED_FILENAME, base64.b64encode(candidate.encode('utf-8')).decode('ascii'))
    _validate_contact_output(output, expected_rows, columns, removed, 'CSV')
    return output, count
