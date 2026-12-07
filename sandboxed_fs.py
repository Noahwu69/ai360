"""Opt-in, read-only filesystem executor confined to one workspace root.

This is the first *real* executor behind ``ToolGateway``: ``read_file`` (and,
when enabled, ``list_dir``) open actual files, but only after the gateway's
unchanged allow decision, SQLite claim and audit, and only beneath a root that
trusted host code configured. The mock stays the default; nothing here runs
unless a host builds its registry with :func:`sandboxed_fs_tools`.

Path resolution ("reject, don't repair")
    The authorised ``resource`` must already be a plain relative path:
    ``/``-separated, no empty/``.``/``..`` segments, no absolute or drive
    paths, no backslash, ``:`` (drive letters, NTFS streams), control, format
    (bidi/zero-width) or non-NFKC characters, no trailing dot/space, no
    Windows device names. Anything else is refused before any ``open`` call;
    the executor never rewrites a resource into another spelling.

POSIX (default, required): ``dir_fd`` walking
    The root is opened with ``O_DIRECTORY|O_NOFOLLOW`` and its (st_dev,
    st_ino) compared with the identity recorded at configuration time. Every
    intermediate segment is opened *relative to the previous descriptor* with
    ``O_DIRECTORY|O_NOFOLLOW``, so a symlink anywhere in the path fails with
    ELOOP instead of being followed, and swapping an already opened directory
    for a symlink has no effect. The leaf is:

    * Linux: opened ``O_PATH|O_NOFOLLOW`` (no open side effect even for a
      device or FIFO), checked with ``fstat`` (regular file, link count,
      same filesystem, size) and only then re-opened for reading through
      ``/proc/self/fd/N``, which refers to that exact inode with no path
      lookup; a second ``fstat`` must report the same inode.
    * Other POSIX: an advisory ``fstatat(..., AT_SYMLINK_NOFOLLOW)`` refuses
      devices/FIFOs before they are ever opened, then the leaf is opened
      ``O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY`` and ``fstat`` on the
      descriptor (open-then-fstat, never stat-then-open) is authoritative and
      must match the pre-check's inode.

Windows / no ``dir_fd``: documented, explicitly opted-in fallback
    Without ``dir_fd`` support the constructor refuses unless the host sets
    ``allow_path_fallback=True``. The fallback uses ``lstat`` per segment
    (rejecting symlinks and every reparse point, which includes junctions),
    opens the leaf, ``fstat``s the descriptor and re-``lstat``s every segment
    afterwards; any identity change is refused. A narrow TOCTOU window remains
    and is documented in docs/fs-executor.md.

Content
    Regular files only, at most ``max_bytes`` (<= 8192) bytes, read through a
    bounded loop (a growing file cannot bypass the cap). Binary data (NUL, a
    C0 control other than TAB/LF/CR, invalid UTF-8) is refused, and so is text
    whose line framing could hide data from the shared detectors (a lone CR,
    U+2028/U+2029/U+0085, format characters such as zero-width or bidi
    controls). The decoded text must fit the detector's 2048-character bound;
    it is never truncated, because cutting a private key block in half would
    make it undetectable. Finally the text passes the existing DLP pipeline
    (``m1_text_classification.TextClassifier`` + ``m2_text_redaction.
    BoundedRedactor``); see :class:`DlpGuard`.

Hard links are refused by default (``st_nlink != 1``): a link inside the root
to an inode outside it is indistinguishable by path. Crossing a mount point
below the root is refused by default: every *directory* walked must have the
root's ``st_dev`` (regular files are not compared, because overlayfs reports
a different device for files than for directories; a single-file bind mount
is therefore not detected, see docs/fs-executor.md).
"""
from __future__ import annotations

import errno
import os
import stat
import threading
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from result_receipt import FS_READONLY_KIND
from tool_executor import (
    MAX_TOOL_OUTPUT_CHARS, ExecutorOutput, ExecutorRefused, ToolExecutor,
)

__all__ = [
    "DlpGuard", "FsSandboxConfig", "SandboxedFs", "ReadFileExecutor", "ListDirExecutor",
    "sandboxed_fs_tools", "validate_relative_path", "secure_walk_supported",
    "MAX_FILE_BYTES",
]

MAX_FILE_BYTES = 8192          # hard upper bound for max_bytes
MAX_PATH_CHARS = 512           # AgentIntent.resource bound
MAX_SEGMENTS = 32
MAX_SEGMENT_BYTES = 255
MAX_LIST_ENTRIES = 256
_READ_CHUNK = 4096

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_NOCTTY = getattr(os, "O_NOCTTY", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_O_NOINHERIT = getattr(os, "O_NOINHERIT", 0)
_O_PATH = getattr(os, "O_PATH", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400

_FORBIDDEN_CHARS = frozenset('\\:%<>"|?*')
_WINDOWS_DEVICES = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
    + [f"COM{i}" for i in range(1, 10)] + [f"LPT{i}" for i in range(1, 10)]
    + ["COM\u00b9", "COM\u00b2", "COM\u00b3", "LPT\u00b9", "LPT\u00b2", "LPT\u00b3"]
)
_SYMLINK_ERRNOS = frozenset(e for e in (getattr(errno, "ELOOP", None),
                                         getattr(errno, "EMLINK", None),
                                         getattr(errno, "EFTYPE", None)) if e is not None)


# Captured once at import, from the real os functions.
_SECURE_WALK = bool(_O_NOFOLLOW and _O_DIRECTORY
                    and os.open in os.supports_dir_fd
                    and os.stat in os.supports_dir_fd
                    and os.stat in os.supports_follow_symlinks
                    and os.scandir in os.supports_fd)


def secure_walk_supported() -> bool:
    """True when the platform offers the dir_fd/O_NOFOLLOW primitives used."""
    return _SECURE_WALK


def _linux_reopen_supported() -> bool:
    return bool(_O_PATH) and os.path.isdir("/proc/self/fd")


# --- lexical validation ------------------------------------------------------

def _check_text(value: str) -> None:
    if unicodedata.normalize("NFKC", value) != value:
        raise ExecutorRefused("FS_PATH_INVALID")
    for ch in value:
        category = unicodedata.category(ch)
        if category[0] == "C" or category in ("Zl", "Zp"):
            raise ExecutorRefused("FS_PATH_INVALID")
        if ch != " " and (category == "Zs" or ch.isspace()):
            raise ExecutorRefused("FS_PATH_INVALID")


def validate_relative_path(resource: object) -> tuple[str, ...]:
    """Return the path segments, or raise ``ExecutorRefused('FS_PATH_INVALID')``.

    Pure function: performs no filesystem access. Accepts only the single
    canonical spelling of a relative path; never normalises.
    """
    if type(resource) is not str or not 1 <= len(resource) <= MAX_PATH_CHARS:
        raise ExecutorRefused("FS_PATH_INVALID")
    _check_text(resource)
    if _FORBIDDEN_CHARS.intersection(resource):
        raise ExecutorRefused("FS_PATH_INVALID")
    if resource.startswith(("/", "~")):
        raise ExecutorRefused("FS_PATH_INVALID")
    segments = tuple(resource.split("/"))
    if len(segments) > MAX_SEGMENTS:
        raise ExecutorRefused("FS_PATH_INVALID")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise ExecutorRefused("FS_PATH_INVALID")
        if segment[0] == " " or segment[-1] in ". ":
            raise ExecutorRefused("FS_PATH_INVALID")
        if len(segment.encode("utf-8")) > MAX_SEGMENT_BYTES:
            raise ExecutorRefused("FS_PATH_INVALID")
        if segment.split(".", 1)[0].rstrip(" ").upper() in _WINDOWS_DEVICES:
            raise ExecutorRefused("FS_PATH_INVALID")
    return segments


# --- DLP ---------------------------------------------------------------------

class DlpGuard:
    """Run text through the project's existing bounded detectors; never duplicate them.

    * ``TextClassifier.classify`` decides: CLEAR passes unchanged;
    * any sensitive category (today: private key block, GitHub token, contact
      phone/e-mail, resident ID; plus whatever the shared detector adds) is
      redacted by ``BoundedRedactor`` (the same ``scan_redaction`` the M2
      redaction preview uses) and the redacted text must classify CLEAR again,
      otherwise it is withheld (``DLP_REDACTION_FAILED``);
    * the explicit restricted marker and Python function source are refused
      (``DLP_BLOCKED``), as the M1 submission policy treats them;
    * TIMEOUT/UNAVAILABLE/ERROR/INDETERMINATE fail closed (``DLP_UNAVAILABLE``).

    Each detector runs in its own spawned process with the existing time
    budget. Calls are serialised; a caller that cannot get the guard within
    ``wait`` seconds is refused rather than queued indefinitely.
    """

    def __init__(self, *, timeout: float = 1.0, wait: float = 5.0):
        from m1_text_classification import TextClassifier
        from m2_text_redaction import BoundedRedactor
        self._classifier = TextClassifier(timeout=timeout)
        self._redactor = BoundedRedactor(timeout=timeout)
        self._lock = threading.Lock()
        if not 0 < wait <= 30:
            raise ValueError("invalid DLP wait")
        self._wait = wait

    def screen(self, text: str) -> tuple[str, int]:
        from m1_text_classification import ClassificationOutcome as C
        # Infrastructure outcomes never mean "clean". Everything that is
        # neither CLEAR, explicitly blocked nor a failure is a sensitive
        # category the redactor must handle (including categories added to
        # the shared detector later); if it cannot, the text is withheld.
        failures = {C.TIMEOUT, C.UNAVAILABLE, C.ERROR, C.INDETERMINATE}
        blocked = {C.RESTRICTED, C.PYTHON_FUNCTION_SOURCE}
        if type(text) is not str or len(text) > MAX_TOOL_OUTPUT_CHARS:
            raise ExecutorRefused("DLP_UNAVAILABLE", opened=True)
        if not self._lock.acquire(timeout=self._wait):
            raise ExecutorRefused("DLP_UNAVAILABLE", opened=True)
        try:
            outcome = self._classifier.classify(text)
            if outcome is C.CLEAR:
                return text, 0
            if outcome in blocked:
                raise ExecutorRefused("DLP_BLOCKED", opened=True)
            if not isinstance(outcome, C) or outcome in failures:
                raise ExecutorRefused("DLP_UNAVAILABLE", opened=True)
            redacted = self._redactor.classify(text)
            if (type(redacted) is not tuple or len(redacted) != 2
                    or type(redacted[0]) is not str or type(redacted[1]) is not int
                    or redacted[1] < 1):
                raise ExecutorRefused("DLP_REDACTION_FAILED", opened=True)
            candidate, count = redacted
            if self._classifier.classify(candidate) is not C.CLEAR:
                # Residual or newly exposed sensitive content: never return it.
                raise ExecutorRefused("DLP_REDACTION_FAILED", opened=True)
            return candidate, count
        finally:
            self._lock.release()

    def close(self) -> None:
        self._classifier.close()
        self._redactor.close()


# --- configuration -----------------------------------------------------------

@dataclass(frozen=True)
class FsSandboxConfig:
    """Trusted host configuration. Nothing here comes from the Agent."""
    root: str | os.PathLike
    max_bytes: int = MAX_FILE_BYTES
    enable_list_dir: bool = False
    max_entries: int = MAX_LIST_ENTRIES
    allow_hardlinks: bool = False
    allow_mount_crossing: bool = False
    # Platforms without dir_fd (Windows): refuse unless explicitly accepted.
    allow_path_fallback: bool = False


def _refuse_oserror(exc: OSError, *, opened: bool = False, leaf: bool = False) -> ExecutorRefused:
    code = exc.errno
    if code in _SYMLINK_ERRNOS:
        return ExecutorRefused("FS_SYMLINK_REJECTED", opened=opened)
    if code == errno.ENOENT:
        return ExecutorRefused("FS_NOT_FOUND", opened=opened)
    if code == errno.ENOTDIR:
        return ExecutorRefused("FS_NOT_A_DIRECTORY", opened=opened)
    if code == errno.EISDIR:
        return ExecutorRefused("FS_IS_A_DIRECTORY", opened=opened)
    if code in (errno.EACCES, errno.EPERM):
        return ExecutorRefused("FS_ACCESS_DENIED", opened=opened)
    if code == errno.ENAMETOOLONG:
        return ExecutorRefused("FS_PATH_INVALID", opened=opened)
    return ExecutorRefused("FS_IO_ERROR", opened=opened)


def _is_symlink_at(name: str, dir_fd: int) -> bool:
    """Diagnostic only (picks the refusal code); never used to allow access."""
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _close(fd: int | None) -> None:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


class SandboxedFs:
    """Shared, read-only access beneath one configured root.

    Holds the DLP guard and the root identity. Thread-safe: no per-request
    state is stored on the instance.
    """

    def __init__(self, config: FsSandboxConfig, *, dlp: DlpGuard | None = None,
                 _force_mode: str | None = None):
        if not isinstance(config, FsSandboxConfig):
            raise TypeError("FsSandboxConfig required")
        if (type(config.max_bytes) is not int or not 1 <= config.max_bytes <= MAX_FILE_BYTES
                or type(config.max_entries) is not int or not 1 <= config.max_entries <= MAX_LIST_ENTRIES):
            raise ValueError("invalid sandbox limits")
        for flag in (config.enable_list_dir, config.allow_hardlinks,
                     config.allow_mount_crossing, config.allow_path_fallback):
            if type(flag) is not bool:
                raise ValueError("invalid sandbox flag")
        if dlp is not None and not isinstance(dlp, DlpGuard):
            # There is no "no DLP" configuration: content always passes the guard.
            raise TypeError("DlpGuard required")
        raw = os.fspath(config.root)
        if type(raw) is not str or not raw or "\x00" in raw:
            raise ValueError("invalid sandbox root")
        if not os.path.isabs(raw):
            raise ValueError("sandbox root must be an absolute path")
        # The root path itself is administrator configuration; resolve its
        # symlinks once (e.g. /tmp -> /private/tmp) and pin its identity.
        root = os.path.realpath(raw)
        info = os.lstat(root)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("sandbox root must be a directory")
        self._root = root
        self._root_id = (info.st_dev, info.st_ino)
        self.config = config
        if _force_mode is not None:
            if _force_mode not in ("linux", "posix", "fallback"):
                raise ValueError("invalid mode")
            mode = _force_mode
        elif secure_walk_supported():
            mode = "linux" if _linux_reopen_supported() else "posix"
        else:
            mode = "fallback"
        if mode == "fallback" and not config.allow_path_fallback:
            raise RuntimeError(
                "platform lacks dir_fd/O_NOFOLLOW; set allow_path_fallback=True to accept the "
                "documented path-based fallback")
        if mode == "linux" and not _linux_reopen_supported():
            raise RuntimeError("O_PATH re-open unavailable")
        if mode in ("linux", "posix") and not secure_walk_supported():
            raise RuntimeError("dir_fd walking unavailable")
        self.mode = mode
        self._dlp = dlp if dlp is not None else DlpGuard()

    @property
    def root(self) -> str:
        return self._root

    def close(self) -> None:
        self._dlp.close()

    # -- public operations ---------------------------------------------------

    def read_text(self, resource: str) -> ExecutorOutput:
        segments = validate_relative_path(resource)
        data = self._read_bytes(segments)
        text = _decode_text(data)
        if len(text) > MAX_TOOL_OUTPUT_CHARS:
            raise ExecutorRefused("FS_FILE_TOO_LARGE", opened=True)
        screened, count = self._dlp.screen(text)
        output = ExecutorOutput(screened, count, len(data))
        output.validate()
        return output

    def list_dir(self, resource: str) -> ExecutorOutput:
        segments = validate_relative_path(resource)
        names = self._list_names(segments)
        text = _format_listing(names, self.config.max_entries)
        screened, count = self._dlp.screen(text)
        output = ExecutorOutput(screened, count, 0)
        output.validate()
        return output

    # -- POSIX dir_fd walking -------------------------------------------------

    def _open_root(self) -> int:
        try:
            fd = os.open(self._root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except OSError:
            raise ExecutorRefused("FS_ROOT_UNAVAILABLE") from None
        try:
            info = os.fstat(fd)
        except OSError:
            _close(fd)
            raise ExecutorRefused("FS_ROOT_UNAVAILABLE") from None
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != self._root_id:
            _close(fd)
            raise ExecutorRefused("FS_ROOT_UNAVAILABLE")
        return fd

    def _walk_dirs(self, segments: tuple[str, ...]) -> int:
        """Open every segment as a directory beneath the root; return its fd."""
        current = self._open_root()
        try:
            for name in segments:
                try:
                    child = os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                                    dir_fd=current)
                except OSError as exc:
                    if exc.errno == errno.ENOTDIR and _is_symlink_at(name, current):
                        # Linux reports O_DIRECTORY|O_NOFOLLOW on a symlink as
                        # ENOTDIR; refused either way, only the code differs.
                        raise ExecutorRefused("FS_SYMLINK_REJECTED") from None
                    raise _refuse_oserror(exc) from None
                _close(current)
                current = child
                try:
                    info = os.fstat(current)
                except OSError:
                    raise ExecutorRefused("FS_IO_ERROR") from None
                if not stat.S_ISDIR(info.st_mode):
                    raise ExecutorRefused("FS_NOT_A_DIRECTORY")
                if not self.config.allow_mount_crossing and info.st_dev != self._root_id[0]:
                    raise ExecutorRefused("FS_MOUNT_CROSSING_REJECTED")
        except BaseException:
            _close(current)
            raise
        return current

    def _check_leaf(self, info: os.stat_result) -> None:
        mode = info.st_mode
        if stat.S_ISLNK(mode):
            raise ExecutorRefused("FS_SYMLINK_REJECTED")
        if stat.S_ISDIR(mode):
            raise ExecutorRefused("FS_IS_A_DIRECTORY")
        if not stat.S_ISREG(mode):
            raise ExecutorRefused("FS_SPECIAL_FILE_REJECTED")
        if not self.config.allow_hardlinks and info.st_nlink != 1:
            raise ExecutorRefused("FS_HARDLINK_REJECTED")
        # No st_dev comparison for the leaf: overlayfs (e.g. Docker) reports the
        # upper layer's device for regular files but the overlay's device for
        # directories, so a file's st_dev legitimately differs from its parent.
        # Mount points are directories and are checked during the walk.
        if info.st_size > self.config.max_bytes:
            raise ExecutorRefused("FS_FILE_TOO_LARGE")

    def _open_leaf_posix(self, parent: int, name: str) -> int:
        if self.mode == "linux":
            try:
                handle = os.open(name, _O_PATH | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=parent)
            except OSError as exc:
                raise _refuse_oserror(exc) from None
            try:
                try:
                    first = os.fstat(handle)
                except OSError:
                    raise ExecutorRefused("FS_IO_ERROR") from None
                self._check_leaf(first)
                try:
                    # Magic link to exactly this inode: no path re-resolution.
                    fd = os.open(f"/proc/self/fd/{handle}",
                                 os.O_RDONLY | _O_CLOEXEC | _O_NOCTTY | _O_NONBLOCK)
                except OSError as exc:
                    raise _refuse_oserror(exc) from None
            finally:
                _close(handle)
        else:
            try:
                first = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError as exc:
                raise _refuse_oserror(exc) from None
            # Advisory only (never trusted alone): avoids ever opening a
            # device or FIFO by name. The fstat below is authoritative.
            self._check_leaf(first)
            try:
                fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_NOCTTY | _O_CLOEXEC,
                             dir_fd=parent)
            except OSError as exc:
                raise _refuse_oserror(exc) from None
        try:
            self._verify_opened(fd, first)
        except BaseException:
            _close(fd)
            raise
        return fd

    def _verify_opened(self, fd: int, first: os.stat_result) -> None:
        """Authoritative check on the open descriptor (open, then fstat)."""
        try:
            second = os.fstat(fd)
        except OSError:
            raise ExecutorRefused("FS_IO_ERROR", opened=True) from None
        if (second.st_dev, second.st_ino) != (first.st_dev, first.st_ino):
            raise ExecutorRefused("FS_RACE_DETECTED", opened=True)
        try:
            self._check_leaf(second)
        except ExecutorRefused as refused:
            raise ExecutorRefused(refused.code, opened=True) from None

    def _read_bytes(self, segments: tuple[str, ...]) -> bytes:
        if self.mode == "fallback":
            return self._fallback_read(segments)
        parent = self._walk_dirs(segments[:-1])
        try:
            fd = self._open_leaf_posix(parent, segments[-1])
        finally:
            _close(parent)
        try:
            return self._bounded_read(fd)
        finally:
            _close(fd)

    def _bounded_read(self, fd: int) -> bytes:
        limit = self.config.max_bytes
        chunks = []
        total = 0
        try:
            while True:
                chunk = os.read(fd, min(_READ_CHUNK, limit + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise ExecutorRefused("FS_FILE_TOO_LARGE", opened=True)
        except OSError:
            raise ExecutorRefused("FS_IO_ERROR", opened=True) from None
        return b"".join(chunks)

    def _list_names(self, segments: tuple[str, ...]) -> tuple[list[tuple[str, str]], bool]:
        if self.mode == "fallback":
            return self._fallback_list(segments)
        fd = self._walk_dirs(segments)
        try:
            try:
                with os.scandir(fd) as iterator:
                    return _collect(iterator)
            except OSError:
                raise ExecutorRefused("FS_IO_ERROR", opened=True) from None
        finally:
            _close(fd)

    # -- path-based fallback (Windows / no dir_fd) ----------------------------

    def _fallback_identity(self, path: str, *, want_dir: bool) -> os.stat_result:
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise _refuse_oserror(exc) from None
        attributes = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise ExecutorRefused("FS_SYMLINK_REJECTED")
        if want_dir and not stat.S_ISDIR(info.st_mode):
            raise ExecutorRefused("FS_NOT_A_DIRECTORY")
        if (want_dir and not self.config.allow_mount_crossing
                and info.st_dev != self._root_id[0]):
            raise ExecutorRefused("FS_MOUNT_CROSSING_REJECTED")
        return info

    def _fallback_chain(self, segments: tuple[str, ...], *, leaf_dir: bool):
        try:
            root = self._fallback_identity(self._root, want_dir=True)
        except ExecutorRefused:
            raise ExecutorRefused("FS_ROOT_UNAVAILABLE") from None
        if (root.st_dev, root.st_ino) != self._root_id:
            raise ExecutorRefused("FS_ROOT_UNAVAILABLE")
        chain = [(self._root, root.st_dev, root.st_ino)]
        path = self._root
        info = root
        for index, name in enumerate(segments):
            path = os.path.join(path, name)
            is_leaf = index == len(segments) - 1
            info = self._fallback_identity(path, want_dir=leaf_dir or not is_leaf)
            chain.append((path, info.st_dev, info.st_ino))
        return path, chain, info

    def _fallback_recheck(self, chain) -> None:
        for path, dev, ino in chain:
            try:
                info = os.lstat(path)
            except OSError:
                raise ExecutorRefused("FS_RACE_DETECTED", opened=True) from None
            attributes = getattr(info, "st_file_attributes", 0)
            if ((info.st_dev, info.st_ino) != (dev, ino) or stat.S_ISLNK(info.st_mode)
                    or attributes & _FILE_ATTRIBUTE_REPARSE_POINT):
                raise ExecutorRefused("FS_RACE_DETECTED", opened=True)

    def _fallback_read(self, segments: tuple[str, ...]) -> bytes:
        path, chain, first = self._fallback_chain(segments, leaf_dir=False)
        self._check_leaf(first)  # advisory; the fstat below is authoritative
        try:
            fd = os.open(path, os.O_RDONLY | _O_BINARY | _O_NOINHERIT | _O_NOFOLLOW
                         | _O_NONBLOCK | _O_NOCTTY | _O_CLOEXEC)
        except OSError as exc:
            raise _refuse_oserror(exc) from None
        try:
            self._verify_opened(fd, first)
            # Every segment must still be the same, non-link object after the
            # open. This narrows, but cannot close, the path-based race.
            self._fallback_recheck(chain)
            return self._bounded_read(fd)
        finally:
            _close(fd)

    def _fallback_list(self, segments: tuple[str, ...]) -> tuple[list[tuple[str, str]], bool]:
        path, chain, _ = self._fallback_chain(segments, leaf_dir=True)
        try:
            with os.scandir(path) as iterator:
                collected = _collect(iterator)
        except OSError as exc:
            raise _refuse_oserror(exc, opened=True) from None
        self._fallback_recheck(chain)
        return collected


_SCAN_LIMIT = MAX_LIST_ENTRIES * 4


def _collect(iterator) -> tuple[list[tuple[str, str]], bool]:
    """Read at most _SCAN_LIMIT entries; report whether more were left unread."""
    entries = []
    for entry in iterator:
        if len(entries) >= _SCAN_LIMIT:
            return entries, True
        entries.append((entry.name, _entry_kind(entry)))
    return entries, False


def _entry_kind(entry: os.DirEntry) -> str:
    try:
        # Never follows symlinks: a link is reported as a link, not its target.
        if entry.is_symlink():
            return "symlink"
        if entry.is_dir(follow_symlinks=False):
            return "dir"
        if entry.is_file(follow_symlinks=False):
            return "file"
    except OSError:
        pass
    return "other"


_SUFFIX = {"dir": "/", "symlink": "@", "file": "", "other": "?"}


def _safe_name(name: str) -> bool:
    if type(name) is not str or not name or len(name) > 255:
        return False
    for ch in name:
        category = unicodedata.category(ch)
        if category[0] == "C" or category in ("Zl", "Zp"):
            return False
        if ch != " " and (category == "Zs" or ch.isspace()):
            return False
    return True


def _format_listing(collected: tuple[list[tuple[str, str]], bool], max_entries: int) -> str:
    """One entry per line, sorted; unsafe names are omitted, never escaped."""
    entries, unread = collected
    safe = sorted((name, kind) for name, kind in entries if _safe_name(name))
    omitted = len(entries) - len(safe)
    lines = []
    size = 0
    shown = 0
    for name, kind in safe[:max_entries]:
        line = name + _SUFFIX[kind]
        # Reserve room for the trailing summary line.
        if size + len(line) + 1 > MAX_TOOL_OUTPUT_CHARS - 64:
            break
        lines.append(line)
        size += len(line) + 1
        shown += 1
    hidden = len(safe) - shown
    if hidden or omitted or unread:
        more = "至少 " if unread else ""
        lines.append(f"(另有{more} {hidden} 项未显示，{omitted} 项名称含不安全字符被省略)")
    return "\n".join(lines)


def _decode_text(data: bytes) -> str:
    if b"\x00" in data:
        raise ExecutorRefused("FS_BINARY_REJECTED", opened=True)
    try:
        text = data.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        raise ExecutorRefused("FS_BINARY_REJECTED", opened=True) from None
    for index, ch in enumerate(text):
        code = ord(ch)
        if ch in "\t\n":
            continue
        if ch == "\r":
            # The shared contact detector only frames LF/CRLF lines; a lone CR
            # would hide the rest of its line from it.
            if text[index + 1:index + 2] != "\n":
                raise ExecutorRefused("FS_TEXT_UNSUPPORTED", opened=True)
            continue
        if code < 0x20 or code == 0x7F:
            raise ExecutorRefused("FS_BINARY_REJECTED", opened=True)
        category = unicodedata.category(ch)
        # C1 controls (incl. U+0085), line/paragraph separators and format
        # characters (zero-width, bidi) can split or disguise a secret so the
        # detectors miss it. Refuse rather than strip.
        if category in ("Cc", "Cf", "Zl", "Zp", "Cs"):
            raise ExecutorRefused("FS_TEXT_UNSUPPORTED", opened=True)
    return text


class ReadFileExecutor(ToolExecutor):
    tool_name = "read_file"
    receipt_kind = FS_READONLY_KIND
    executor_kind = "sandboxed_fs_read"

    def __init__(self, sandbox: SandboxedFs):
        if not isinstance(sandbox, SandboxedFs):
            raise TypeError("SandboxedFs required")
        self._sandbox = sandbox

    def execute(self, resource: str) -> ExecutorOutput:
        return self._sandbox.read_text(resource)


class ListDirExecutor(ToolExecutor):
    tool_name = "list_dir"
    receipt_kind = FS_READONLY_KIND
    executor_kind = "sandboxed_fs_list"

    def __init__(self, sandbox: SandboxedFs):
        if not isinstance(sandbox, SandboxedFs):
            raise TypeError("SandboxedFs required")
        if not sandbox.config.enable_list_dir:
            raise ValueError("list_dir not enabled in FsSandboxConfig")
        self._sandbox = sandbox

    def execute(self, resource: str) -> ExecutorOutput:
        return self._sandbox.list_dir(resource)


def sandboxed_fs_tools(config: FsSandboxConfig, *, dlp: DlpGuard | None = None,
                       sandbox: SandboxedFs | None = None):
    """Build a tool registry where read_file (and optionally list_dir) are real.

    ``search_knowledge`` and ``execute_action`` keep the mock. Trusted host
    startup code only; pass the result as ``ToolGateway(tools=...)``.
    """
    from tool_registry import MockToolDefinition, MockToolRegistry
    if sandbox is None:
        sandbox = SandboxedFs(config, dlp=dlp)
    elif sandbox.config is not config:
        raise ValueError("sandbox/config mismatch")
    definitions = [
        MockToolDefinition("read_file", executor=ReadFileExecutor(sandbox)),
        MockToolDefinition("search_knowledge"),
        MockToolDefinition("execute_action"),
    ]
    if config.enable_list_dir:
        definitions.append(MockToolDefinition("list_dir", executor=ListDirExecutor(sandbox)))
    return MockToolRegistry(tuple(definitions))
