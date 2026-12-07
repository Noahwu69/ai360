"""Canonical resource names for policy matching (local simulated security core).

Policy allow-lists and tool-call resources are compared as strings. A string
comparison is only sound if every resource has exactly ONE accepted spelling:
otherwise a policy entry, an audit record, a reviewer and any future executor
can each read the same text as a different resource (``a/../b``, ``a\\b``,
``guide.txt.``, fullwidth letters, bidi overrides, ``HTTPS://Host:443``...).

This module defines that single spelling and is deliberately **reject, don't
repair**: ``canonical_resource`` computes the canonical form, and callers
accept a resource only when it is ALREADY canonical (``canonical == raw``).
Rewriting an input into something else and then authorising the rewritten
form would create a gate/executor parser differential, so it is never done.
Anything that cannot be canonicalised unambiguously raises
``ResourceNotCanonical`` and must be treated as a denial (fail closed).

Three resource kinds are recognised, by syntax only:

* ``http``/``https`` URLs (``scheme://host[:port]/path[?query]``)
* e-mail style recipients (``local@domain``, no ``/``)
* relative logical paths / opaque identifiers (``demo_files/guide.txt``,
  ``knowledge/general``, ``target-a``)

No file system or network access happens here. Case is preserved for paths and
e-mail local parts: ``DEMO_FILES/x`` is simply a different, unlisted resource.
"""
from __future__ import annotations

import re
import unicodedata

MAX_RESOURCE_LENGTH = 512

__all__ = [
    "MAX_RESOURCE_LENGTH", "ResourceNotCanonical", "check_resource_text",
    "canonical_resource", "is_canonical_resource",
]


class ResourceNotCanonical(ValueError):
    """The resource has no single unambiguous canonical spelling."""


# --- character level ---------------------------------------------------------

def check_resource_text(value: object) -> str:
    """Reject text that is unsafe to store, display or compare.

    Applies to every resource kind and is cheap enough for request intake:
    exact ``str`` only (a subclass can override ``__eq__``/``__hash__``),
    bounded length, NFKC-stable (no fullwidth/compatibility/combining forms),
    no control, format (bidi, zero-width), surrogate, private-use, unassigned
    or line/paragraph separator code points, no whitespace other than an
    interior ASCII space, and no leading/trailing whitespace.
    """
    if type(value) is not str:
        raise ResourceNotCanonical("resource must be an exact str")
    if not value or len(value) > MAX_RESOURCE_LENGTH:
        raise ResourceNotCanonical("resource length out of range")
    if unicodedata.normalize("NFKC", value) != value:
        raise ResourceNotCanonical("resource is not NFKC-normalised")
    for ch in value:
        category = unicodedata.category(ch)
        if category[0] == "C" or category in ("Zl", "Zp"):
            raise ResourceNotCanonical("resource contains a control or format character")
        if ch != " " and (category == "Zs" or ch.isspace()):
            raise ResourceNotCanonical("resource contains non-ASCII-space whitespace")
    if value != value.strip():
        raise ResourceNotCanonical("resource has leading or trailing whitespace")
    return value


# --- relative logical paths --------------------------------------------------

# Characters Win32 refuses or reinterprets in a path component, plus '%'
# (percent-encoding would give one name several spellings) and ':' (drive
# letters, NTFS alternate data streams, URL-like schemes).
_PATH_FORBIDDEN = frozenset('\\:%<>"|?*')
_WINDOWS_DEVICES = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
    + [f"COM{i}" for i in range(1, 10)] + [f"LPT{i}" for i in range(1, 10)]
)


def _canonical_path(value: str) -> str:
    bad = _PATH_FORBIDDEN.intersection(value)
    if bad:
        raise ResourceNotCanonical("path contains a forbidden character")
    if value.startswith("/"):
        raise ResourceNotCanonical("absolute paths are not resources")
    if value.startswith("~"):
        raise ResourceNotCanonical("home-relative paths are not resources")
    for segment in value.split("/"):
        if segment in ("", ".", ".."):
            raise ResourceNotCanonical("empty or dot path segment")
        if segment[-1] in ". " or segment[0] == " ":
            raise ResourceNotCanonical("path segment ends with dot/space or starts with space")
        if segment.split(".", 1)[0].rstrip(" ").upper() in _WINDOWS_DEVICES:
            raise ResourceNotCanonical("reserved device name")
    return value


# --- e-mail style recipients -------------------------------------------------

_LOCAL_ATOM = re.compile(r"[A-Za-z0-9!#$&'*+=^_`{|}~-]+")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _canonical_domain(domain: str) -> str:
    if not domain.isascii():
        raise ResourceNotCanonical("internationalised domains are not supported")
    lowered = domain.lower()
    labels = lowered.split(".")
    if len(lowered) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ResourceNotCanonical("invalid domain")
    if labels[-1].isdigit():
        raise ResourceNotCanonical("numeric top-level label")
    return lowered


def _canonical_email(value: str) -> str:
    if value.count("@") != 1 or " " in value:
        raise ResourceNotCanonical("invalid recipient")
    local, domain = value.split("@")
    if (not local or len(local) > 64 or not local.isascii()
            or not all(_LOCAL_ATOM.fullmatch(part) for part in local.split("."))):
        raise ResourceNotCanonical("unsupported recipient local part")
    return local + "@" + _canonical_domain(domain)


# --- http(s) URLs ------------------------------------------------------------

_DEFAULT_PORT = {"http": 80, "https": 443}
_URL = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<authority>[^/?#]*)"
    r"(?P<path>[^?#]*)(?:\?(?P<query>[^#]*))?")
_HOST_PORT = re.compile(r"(?P<host>[^:]*)(?::(?P<port>[0-9]*))?")
_IPV4 = re.compile(r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
                   r"(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}")
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_URL_CHARS = frozenset("!$&'()*+,;=:@/") | _UNRESERVED
_PCT = re.compile(r"%([0-9A-Fa-f]{2})")


def _canonical_host(host: str) -> str:
    if not host or not host.isascii():
        raise ResourceNotCanonical("missing or internationalised host")
    lowered = host.lower()
    labels = lowered.split(".")
    if all(label.isdigit() for label in labels if label) or labels[-1].isdigit():
        # Only strict dotted-quad: rejects 2130706433, 0x7f.1, 0177.0.0.1, 127.1
        if not _IPV4.fullmatch(lowered):
            raise ResourceNotCanonical("ambiguous numeric host")
        return lowered
    if len(lowered) > 253 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ResourceNotCanonical("invalid host (trailing dot, empty or bad label)")
    return lowered


def _canonical_component(text: str, *, path: bool) -> str:
    """Upper-case escapes, decode unreserved escapes, refuse ambiguous ones."""
    allowed = _URL_CHARS if path else _URL_CHARS | {"?"}
    if any(ch not in allowed and ch != "%" for ch in text):
        raise ResourceNotCanonical("URL contains a character that must be escaped")
    if "%" in _PCT.sub("", text):
        raise ResourceNotCanonical("malformed percent-encoding")

    def fix(match: re.Match) -> str:
        byte = int(match.group(1), 16)
        if byte < 0x20 or byte == 0x7F:
            raise ResourceNotCanonical("encoded control character")
        if path and chr(byte) in "/\\.":
            raise ResourceNotCanonical("encoded separator or dot in path")
        if chr(byte) in _UNRESERVED:
            return chr(byte)
        return "%" + match.group(1).upper()

    return _PCT.sub(fix, text)


def _canonical_url(value: str) -> str:
    if not value.isascii() or "#" in value or "\\" in value or " " in value:
        raise ResourceNotCanonical("unsupported URL characters or fragment")
    match = _URL.fullmatch(value)
    if match is None:
        raise ResourceNotCanonical("unsupported URL")
    scheme = match["scheme"].lower()
    if scheme not in _DEFAULT_PORT:
        raise ResourceNotCanonical("unsupported URL scheme")
    authority = match["authority"]
    if "@" in authority or "[" in authority or "]" in authority:
        raise ResourceNotCanonical("userinfo and IPv6 literals are not supported")
    host_port = _HOST_PORT.fullmatch(authority)
    if host_port is None:
        raise ResourceNotCanonical("invalid authority")
    host = _canonical_host(host_port["host"])
    port = host_port["port"]
    netloc = host
    if port is not None:
        if not port or port[0] == "0" or int(port) > 65535:
            raise ResourceNotCanonical("invalid port")
        if int(port) != _DEFAULT_PORT[scheme]:
            netloc += ":" + port
    path = match["path"] or "/"
    for segment in path.split("/")[1:-1]:
        if segment == "":
            raise ResourceNotCanonical("empty URL path segment")
    if any(seg in (".", "..") for seg in path.split("/")):
        raise ResourceNotCanonical("dot segment in URL path")
    path = _canonical_component(path, path=True)
    result = f"{scheme}://{netloc}{path}"
    query = match["query"]
    if query is not None:
        if not query:
            raise ResourceNotCanonical("empty query")
        result += "?" + _canonical_component(query, path=False)
    return result


# --- public API --------------------------------------------------------------

_SCHEME_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")


def canonical_resource(value: object) -> str:
    """Return the single canonical spelling of ``value`` or raise.

    Callers that authorise must additionally require ``result == value``;
    see :func:`is_canonical_resource`.
    """
    text = check_resource_text(value)
    if _SCHEME_PREFIX.match(text):
        if re.match(r"(?i)https?://", text):
            return _canonical_url(text)
        # file:, mailto:, javascript:, C:, knowledge:general ... fail closed.
        raise ResourceNotCanonical("unsupported scheme or drive prefix")
    if "@" in text and "/" not in text:
        return _canonical_email(text)
    return _canonical_path(text)


def is_canonical_resource(value: object) -> bool:
    """True only for an exact ``str`` that is already in canonical form."""
    try:
        return canonical_resource(value) == value
    except ResourceNotCanonical:
        return False
