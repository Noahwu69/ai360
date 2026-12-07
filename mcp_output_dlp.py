"""DLP for what upstream MCP tools return to the Agent (proxy mode).

A tool result is data flowing *into* the model's context -- and from there,
possibly, to a hosted LLM provider. The proxy therefore screens it with the
project's existing detectors before the Agent sees it:

* ``m1_text_classification.TextClassifier`` decides per chunk;
* sensitive categories (private key blocks, GitHub tokens, contact
  phone/e-mail lines, resident ID lines, and whatever the shared detector
  adds later) are rewritten by ``m2_text_redaction.BoundedRedactor`` -- the
  same ``scan_redaction`` the M2 redaction preview uses -- and the redacted
  chunk must classify ``CLEAR`` again;
* the explicit restricted marker, and Python source unless the administrator
  allows it for that server, withhold the result (``DLP_BLOCKED``);
* any detector failure (timeout, unavailable, error) withholds the result
  (``DLP_UNAVAILABLE``): fail closed, never "probably fine".

Nothing is partially returned: if one chunk of one content item must be
withheld, the whole result is withheld. Non-text content (images, audio,
embedded resources, resource links) cannot be screened by these detectors and
is replaced by a notice. ``structuredContent`` is dropped (the proxy does not
re-expose ``outputSchema``), so it can never bypass the text screen.

The detectors accept at most 2048 characters per call, so text is split into
chunks on line boundaries. A private-key block is always kept inside one
chunk; a line longer than a chunk is split only at characters no supported
token can contain. Text that cannot be chunked that way is withheld
(``OUTPUT_UNSCANNABLE``). Each chunk costs one or more short-lived spawned
processes (the detectors' own time budget), which is the main latency cost of
the proxy -- see docs/mcp-proxy.md.
"""
from __future__ import annotations

import re
import time
import unicodedata
from dataclasses import dataclass, field

CHUNK_CHARS = 2048
MAX_CONTENT_ITEMS = 64
DEFAULT_BUDGET_SECONDS = 15.0
_SEPARATORS = frozenset(" \t,;\"'<>()[]{}|\\")
_BEGIN = re.compile(r"^[ \t]*-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----[ \t]*\r?$")
_END = re.compile(r"^[ \t]*-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----[ \t]*\r?$")
# Anything that still looks like the start of a private key after redaction
# (truncated, unsupported label such as DSA/PGP, split across chunks) withholds.
_RESIDUAL_KEY = re.compile(r"-{3,}\s*begin[^\n]{0,48}private\s+key")

# Stable reason codes, also used by the proxy audit.
DLP_BLOCKED = "DLP_BLOCKED"
DLP_SECRET_WITHHELD = "DLP_SECRET_WITHHELD"
DLP_REDACTION_FAILED = "DLP_REDACTION_FAILED"
DLP_UNAVAILABLE = "DLP_UNAVAILABLE"
OUTPUT_TOO_LARGE = "OUTPUT_TOO_LARGE"
OUTPUT_UNSCANNABLE = "OUTPUT_UNSCANNABLE"
OUTPUT_MALFORMED = "OUTPUT_MALFORMED"

WITHHELD_REASONS = {
    DLP_BLOCKED: "返回内容含受限标记或源代码，按策略不返回给 Agent",
    DLP_SECRET_WITHHELD: "返回内容含敏感信息（密钥、令牌或联系方式），该服务器配置为整体扣留",
    DLP_REDACTION_FAILED: "返回内容含敏感信息，且无法可靠脱敏",
    DLP_UNAVAILABLE: "敏感信息检测不可用或超时，已按失败关闭处理",
    OUTPUT_TOO_LARGE: "返回内容超过该服务器的大小上限",
    OUTPUT_UNSCANNABLE: "返回内容的格式无法分块检测（单行过长或密钥块过大）",
    OUTPUT_MALFORMED: "上游返回的结果格式无效",
}


class Withheld(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class ScreenedResult:
    content: list[dict] = field(default_factory=list)
    is_error: bool = False
    redactions: int = 0
    blocked_types: dict[str, int] = field(default_factory=dict)
    text_chars: int = 0
    dropped_structured: bool = False


def _lines(text: str) -> list[str]:
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _split_long_line(line: str) -> list[str]:
    pieces = []
    rest = line
    while len(rest) > CHUNK_CHARS:
        window = rest[:CHUNK_CHARS]
        cut = max((i for i, char in enumerate(window) if char in _SEPARATORS), default=-1)
        if cut < 0:
            raise Withheld(OUTPUT_UNSCANNABLE)
        pieces.append(rest[:cut + 1])
        rest = rest[cut + 1:]
    if rest:
        pieces.append(rest)
    return pieces


def chunk_text(text: str) -> list[str]:
    """Split ``text`` into detector-sized chunks; ``"".join(chunks) == text``."""
    units: list[tuple[str, bool]] = []  # (text, is_key_block)
    lines = _lines(text)
    index = 0
    while index < len(lines):
        line = lines[index]
        if _BEGIN.match(line.rstrip("\n")):
            end = index
            while end < len(lines) and not _END.match(lines[end].rstrip("\n")):
                end += 1
            block = "".join(lines[index:end + 1])
            units.append((block, True))
            index = end + 1
            continue
        if len(line) > CHUNK_CHARS:
            units.extend((piece, False) for piece in _split_long_line(line))
        else:
            units.append((line, False))
        index += 1
    chunks: list[str] = []
    current = ""
    for unit, is_block in units:
        if len(unit) > CHUNK_CHARS:
            # Only key blocks can get here; splitting one would hide it.
            raise Withheld(OUTPUT_UNSCANNABLE if not is_block else DLP_REDACTION_FAILED)
        if len(current) + len(unit) > CHUNK_CHARS:
            chunks.append(current)
            current = ""
        current += unit
    if current:
        chunks.append(current)
    return chunks


def residual_key_marker(text: str) -> bool:
    folded = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return _RESIDUAL_KEY.search(unicodedata.normalize("NFKC", folded).casefold()) is not None


class OutputDlp:
    """Screen upstream tool results with the shared bounded detectors."""

    def __init__(self, *, timeout: float = 1.0, budget_seconds: float = DEFAULT_BUDGET_SECONDS,
                 classifier=None, redactor=None):
        from m1_text_classification import TextClassifier
        from m2_text_redaction import BoundedRedactor
        if not 0 < budget_seconds <= 120:
            raise ValueError("invalid DLP budget")
        self._classifier = classifier if classifier is not None else TextClassifier(timeout=timeout)
        self._redactor = redactor if redactor is not None else BoundedRedactor(timeout=timeout)
        self._budget = budget_seconds

    def close(self) -> None:
        for detector in (self._classifier, self._redactor):
            try:
                detector.close()
            except Exception:
                pass

    def _screen_chunk(self, chunk: str, *, mode: str, allow_source_code: bool) -> tuple[str, int]:
        from m1_text_classification import ClassificationOutcome as C
        if not chunk.strip():
            return chunk, 0
        failures = {C.TIMEOUT, C.UNAVAILABLE, C.ERROR, C.INDETERMINATE}
        outcome = self._classifier.classify(chunk)
        if outcome is C.CLEAR:
            return chunk, 0
        if outcome is C.PYTHON_FUNCTION_SOURCE:
            if allow_source_code:
                return chunk, 0
            raise Withheld(DLP_BLOCKED)
        if outcome is C.RESTRICTED:
            raise Withheld(DLP_BLOCKED)
        if not isinstance(outcome, C) or outcome in failures:
            raise Withheld(DLP_UNAVAILABLE)
        # Everything else is a sensitive category the redactor must handle.
        if mode == "withhold":
            raise Withheld(DLP_SECRET_WITHHELD)
        redacted = self._redactor.classify(chunk)
        if redacted in (C.TIMEOUT, C.UNAVAILABLE):
            raise Withheld(DLP_UNAVAILABLE)
        # ERROR from the redactor means scan_redaction refused this text
        # (incomplete key block, ambiguous boundary, source code, residue).
        if (type(redacted) is not tuple or len(redacted) != 2 or type(redacted[0]) is not str
                or type(redacted[1]) is not int or redacted[1] < 1):
            raise Withheld(DLP_REDACTION_FAILED)
        candidate, count = redacted
        again = self._classifier.classify(candidate)
        if again in failures:
            raise Withheld(DLP_UNAVAILABLE)
        if again is not C.CLEAR and not (again is C.PYTHON_FUNCTION_SOURCE and allow_source_code):
            raise Withheld(DLP_REDACTION_FAILED)
        return candidate, count

    def screen_text(self, text: str, *, mode: str = "redact", allow_source_code: bool = False,
                    deadline: float | None = None) -> tuple[str, int]:
        if mode not in ("redact", "withhold"):
            raise ValueError("invalid DLP mode")
        deadline = deadline if deadline is not None else time.monotonic() + self._budget
        out = []
        total = 0
        for chunk in chunk_text(text):
            if time.monotonic() >= deadline:
                raise Withheld(DLP_UNAVAILABLE)
            screened, count = self._screen_chunk(chunk, mode=mode, allow_source_code=allow_source_code)
            out.append(screened)
            total += count
        result = "".join(out)
        if residual_key_marker(result):
            raise Withheld(DLP_REDACTION_FAILED)
        return result, total

    def screen_result(self, result: object, *, max_chars: int, mode: str = "redact",
                      allow_source_code: bool = False) -> ScreenedResult:
        """Screen a CallToolResult. Raises :class:`Withheld` to withhold it all."""
        if not isinstance(result, dict):
            raise Withheld(OUTPUT_MALFORMED)
        content = result.get("content", [])
        is_error = result.get("isError", False)
        if not isinstance(content, list) or len(content) > MAX_CONTENT_ITEMS or type(is_error) is not bool:
            raise Withheld(OUTPUT_MALFORMED)
        screened = ScreenedResult(is_error=is_error,
                                  dropped_structured="structuredContent" in result)
        texts = []
        for item in content:
            if not isinstance(item, dict) or type(item.get("type")) is not str:
                raise Withheld(OUTPUT_MALFORMED)
            if item["type"] == "text":
                if type(item.get("text")) is not str:
                    raise Withheld(OUTPUT_MALFORMED)
                texts.append(item["text"])
            else:
                kind = item["type"] if item["type"] in ("image", "audio", "resource", "resource_link") else "other"
                screened.blocked_types[kind] = screened.blocked_types.get(kind, 0) + 1
                texts.append(None)
        screened.text_chars = sum(len(t) for t in texts if t is not None)
        if screened.text_chars > max_chars:
            raise Withheld(OUTPUT_TOO_LARGE)
        deadline = time.monotonic() + self._budget
        for text in texts:
            if text is None:
                continue
            clean, count = self.screen_text(text, mode=mode, allow_source_code=allow_source_code,
                                            deadline=deadline)
            screened.redactions += count
            screened.content.append({"type": "text", "text": clean})
        if screened.blocked_types:
            kinds = "、".join(f"{k}×{n}" for k, n in sorted(screened.blocked_types.items()))
            screened.content.append({"type": "text", "text":
                                     f"[AI360] 已拦截无法做敏感信息检测的非文本内容：{kinds}"})
        if screened.redactions:
            screened.content.append({"type": "text", "text":
                                     f"[AI360] 已对返回内容脱敏 {screened.redactions} 处"})
        return screened
