"""Strict, in-memory single text attachment validation."""
import hashlib
from dataclasses import dataclass

from m2_attachment_envelope import decode_text_attachment


@dataclass(frozen=True)
class TextAttachment:
    filename: str
    raw: bytes
    text: str
    sha256: str


def parse_attachment(filename, content_b64):
    raw, text = decode_text_attachment(filename, content_b64, '.txt')
    return TextAttachment(filename, raw, text, hashlib.sha256(raw).hexdigest())
