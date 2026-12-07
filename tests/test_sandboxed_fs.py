"""Unit tests for the sandboxed read-only filesystem executor (sandboxed_fs).

The DLP guard is replaced by a recording subclass here so the path, race and
content rules are tested in isolation; tests/test_fs_executor_gateway.py runs
the real detectors end to end.
"""
import errno
import os
import socket
import stat
import sys
import threading

import pytest

import sandboxed_fs
from sandboxed_fs import (
    DlpGuard, FsSandboxConfig, ListDirExecutor, ReadFileExecutor, SandboxedFs,
    sandboxed_fs_tools, validate_relative_path,
)
from tool_executor import ExecutorOutput, ExecutorRefused, ToolExecutor
from tool_registry import MockToolDefinition, MockToolRegistry

pytestmark = pytest.mark.skipif(not sandboxed_fs.secure_walk_supported(),
                                reason="POSIX dir_fd walking required")

SECRET = "TOP-SECRET-OUTSIDE-THE-ROOT"
INSIDE = "inside the workspace\n"
MODES = ["linux", "posix", "fallback"] if sandboxed_fs._linux_reopen_supported() else ["posix", "fallback"]


class RecordingDlp(DlpGuard):
    """Pass-through DLP that records what it was shown (no subprocesses)."""

    def __init__(self):  # deliberately no super().__init__: no spawned detectors
        self.seen = []

    def screen(self, text):
        self.seen.append(text)
        return text, 0

    def close(self):
        pass


@pytest.fixture()
def layout(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    (root / "demo_files" / "sub").mkdir(parents=True)
    outside.mkdir()
    (root / "demo_files" / "guide.txt").write_text(INSIDE, encoding="utf-8")
    (root / "demo_files" / "sub" / "deep.txt").write_text("deep\n", encoding="utf-8")
    (outside / "secret.txt").write_text(SECRET, encoding="utf-8")
    (outside / "guide.txt").write_text(SECRET, encoding="utf-8")
    return root, outside


def make(root, mode="linux" if "linux" in MODES else "posix", dlp=None, **options):
    options.setdefault("enable_list_dir", True)
    config = FsSandboxConfig(root=str(root), allow_path_fallback=(mode == "fallback"), **options)
    return SandboxedFs(config, dlp=dlp or RecordingDlp(), _force_mode=mode)


def refused(callable_, *args):
    with pytest.raises(ExecutorRefused) as info:
        callable_(*args)
    return info.value.code


@pytest.fixture()
def open_spy(monkeypatch):
    calls = []
    real = os.open

    def spy(path, flags, *args, **kwargs):
        calls.append(path)
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(sandboxed_fs.os, "open", spy)
    return calls


# --- lexical validation: refused before any open() ------------------------------

ESCAPES = [
    "../outside/secret.txt", "demo_files/../../outside/secret.txt", "demo_files/..",
    "..", ".", "./demo_files/guide.txt", "demo_files/./guide.txt", "demo_files//guide.txt",
    "/etc/passwd", "//server/share/x", "~/secret.txt", "~root/x",
    "demo_files\\guide.txt", "..\\outside\\secret.txt", "C:/Windows/win.ini", "C:secret",
    "demo_files/guide.txt:stream", "demo_files/guide.txt::$DATA", "demo_files/",
    "", " demo_files/guide.txt", "demo_files/guide.txt ", "demo_files/guide.txt.",
    "demo_files /guide.txt", "CON", "demo_files/nul.txt", "demo_files/COM1", "LPT9.log",
    "demo_files/guide.txt\x00", "demo_files/\nguide.txt", "demo_files/guide\u202etxt.exe",
    "demo_files/gu\u200bide.txt", "ｄｅｍｏ_files/guide.txt", "demo_files/guide.txt\u2028",
    "%2e%2e/outside/secret.txt", "demo_files/%2fetc", "demo_files/*", "demo_files/?.txt",
    "demo_files/\"q\"", "demo_files/a<b", "demo_files/a|b", "demo_files/\tguide.txt",
    "demo_files/guide.txt\u00a0", "a" * 513, "/".join(["d"] * 33), "x" * 256,
]


@pytest.mark.parametrize("resource", ESCAPES)
def test_lexical_escape_vectors_are_refused_without_any_open(layout, open_spy, resource):
    root, _ = layout
    fs = make(root)
    assert refused(fs.read_text, resource) == "FS_PATH_INVALID"
    assert refused(fs.list_dir, resource) == "FS_PATH_INVALID"
    assert open_spy == []


@pytest.mark.parametrize("value", [None, b"demo_files/guide.txt", 5, ["a"]])
def test_non_str_resources_refused(value):
    with pytest.raises(ExecutorRefused):
        validate_relative_path(value)


def test_str_subclass_refused():
    class Sneaky(str):
        def split(self, *a, **k):
            return ["guide.txt"]
    with pytest.raises(ExecutorRefused):
        validate_relative_path(Sneaky("../x"))


def test_valid_paths_are_returned_as_is():
    assert validate_relative_path("demo_files/guide.txt") == ("demo_files", "guide.txt")
    assert validate_relative_path("中文 目录/说明.txt") == ("中文 目录", "说明.txt")
    assert validate_relative_path(".hidden/x") == (".hidden", "x")


# --- reading -----------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
def test_reads_regular_file_and_passes_text_through_dlp(layout, mode):
    root, _ = layout
    dlp = RecordingDlp()
    fs = make(root, mode, dlp=dlp)
    out = fs.read_text("demo_files/guide.txt")
    assert out == ExecutorOutput(INSIDE, 0, len(INSIDE.encode()))
    assert dlp.seen == [INSIDE]
    assert fs.read_text("demo_files/sub/deep.txt").text == "deep\n"


@pytest.mark.parametrize("mode", MODES)
def test_leaf_symlink_to_outside_is_refused(layout, mode):
    root, outside = layout
    os.symlink(outside / "secret.txt", root / "demo_files" / "link.txt")
    dlp = RecordingDlp()
    fs = make(root, mode, dlp=dlp)
    assert refused(fs.read_text, "demo_files/link.txt") == "FS_SYMLINK_REJECTED"
    assert dlp.seen == []


@pytest.mark.parametrize("mode", MODES)
def test_symlink_inside_root_is_also_refused(layout, mode):
    root, _ = layout
    os.symlink("guide.txt", root / "demo_files" / "alias.txt")
    assert refused(make(root, mode).read_text, "demo_files/alias.txt") == "FS_SYMLINK_REJECTED"


@pytest.mark.parametrize("mode", MODES)
def test_dangling_and_relative_dotdot_symlinks_refused(layout, mode):
    root, _ = layout
    os.symlink("../../outside/secret.txt", root / "demo_files" / "up.txt")
    os.symlink("/nonexistent/target", root / "demo_files" / "dangling.txt")
    fs = make(root, mode)
    assert refused(fs.read_text, "demo_files/up.txt") == "FS_SYMLINK_REJECTED"
    assert refused(fs.read_text, "demo_files/dangling.txt") == "FS_SYMLINK_REJECTED"


@pytest.mark.parametrize("mode", MODES)
def test_intermediate_directory_symlink_to_outside_is_refused(layout, mode):
    root, outside = layout
    os.symlink(outside, root / "escape")
    fs = make(root, mode)
    assert refused(fs.read_text, "escape/secret.txt") == "FS_SYMLINK_REJECTED"
    assert refused(fs.list_dir, "escape") == "FS_SYMLINK_REJECTED"


@pytest.mark.parametrize("mode", MODES)
def test_missing_and_wrong_types(layout, mode):
    root, _ = layout
    fs = make(root, mode)
    assert refused(fs.read_text, "demo_files/missing.txt") == "FS_NOT_FOUND"
    assert refused(fs.read_text, "nope/guide.txt") == "FS_NOT_FOUND"
    assert refused(fs.read_text, "demo_files/guide.txt/x") == "FS_NOT_A_DIRECTORY"
    assert refused(fs.read_text, "demo_files/sub") == "FS_IS_A_DIRECTORY"


@pytest.mark.parametrize("mode", MODES)
def test_fifo_is_refused_and_never_blocks(layout, mode):
    root, _ = layout
    os.mkfifo(root / "demo_files" / "pipe")
    fs = make(root, mode)
    result = {}

    def attempt():
        try:
            fs.read_text("demo_files/pipe")
        except ExecutorRefused as exc:
            result["code"] = exc.code

    worker = threading.Thread(target=attempt, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "reading a FIFO must never block"
    assert result["code"] == "FS_SPECIAL_FILE_REJECTED"


@pytest.mark.parametrize("mode", MODES)
def test_unix_socket_is_refused(layout, mode):
    root, _ = layout
    path = root / "demo_files" / "s.sock"
    if len(str(path)) > 100:
        pytest.skip("socket path too long for AF_UNIX")
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.bind(str(path))
        assert refused(make(root, mode).read_text, "demo_files/s.sock") == "FS_SPECIAL_FILE_REJECTED"
    finally:
        sock.close()


@pytest.mark.parametrize("mode", MODES)
def test_hardlink_refused_by_default(layout, mode):
    root, outside = layout
    try:
        os.link(outside / "secret.txt", root / "demo_files" / "hard.txt")
    except OSError as exc:
        pytest.skip(f"hard links unsupported here: {exc}")
    assert refused(make(root, mode).read_text, "demo_files/hard.txt") == "FS_HARDLINK_REJECTED"
    # An explicit opt-in documents the trade-off and then reads it.
    assert make(root, mode, allow_hardlinks=True).read_text("demo_files/hard.txt").text == SECRET


@pytest.mark.parametrize("mode", MODES)
def test_size_cap_is_checked_before_reading(layout, mode, monkeypatch):
    root, _ = layout
    (root / "demo_files" / "big.txt").write_bytes(b"a" * 101)
    reads = []
    real_read = os.read
    monkeypatch.setattr(sandboxed_fs.os, "read", lambda fd, n: reads.append(n) or real_read(fd, n))
    fs = make(root, mode, max_bytes=100)
    assert refused(fs.read_text, "demo_files/big.txt") == "FS_FILE_TOO_LARGE"
    assert reads == []


def test_growing_file_cannot_exceed_cap(layout, monkeypatch):
    root, _ = layout
    fs = make(root, max_bytes=100)
    served = []

    def endless(fd, n):
        served.append(n)
        return b"x" * n

    monkeypatch.setattr(sandboxed_fs.os, "read", endless)
    with pytest.raises(ExecutorRefused) as info:
        fs.read_text("demo_files/guide.txt")
    assert info.value.code == "FS_FILE_TOO_LARGE" and info.value.opened
    assert sum(served) == 101  # never more than cap + 1 bytes


def test_text_longer_than_detector_bound_is_refused_not_truncated(layout):
    root, _ = layout
    (root / "demo_files" / "ok.txt").write_text("a" * 2048, encoding="utf-8")
    (root / "demo_files" / "long.txt").write_text("a" * 2049, encoding="utf-8")
    dlp = RecordingDlp()
    fs = make(root, dlp=dlp)
    assert fs.read_text("demo_files/ok.txt").text == "a" * 2048
    assert refused(fs.read_text, "demo_files/long.txt") == "FS_FILE_TOO_LARGE"
    assert len(dlp.seen) == 1


def test_config_limits():
    with pytest.raises(ValueError):
        SandboxedFs(FsSandboxConfig(root="/", max_bytes=8193), dlp=RecordingDlp())
    with pytest.raises(ValueError):
        SandboxedFs(FsSandboxConfig(root="/", max_bytes=0), dlp=RecordingDlp())
    with pytest.raises(ValueError):
        SandboxedFs(FsSandboxConfig(root="relative/root"), dlp=RecordingDlp())
    with pytest.raises(TypeError):
        SandboxedFs(FsSandboxConfig(root="/"), dlp=object())
    with pytest.raises(ValueError):
        SandboxedFs(FsSandboxConfig(root="/", allow_hardlinks=1), dlp=RecordingDlp())


def test_root_must_be_directory(tmp_path):
    (tmp_path / "f").write_text("x")
    with pytest.raises(ValueError):
        SandboxedFs(FsSandboxConfig(root=str(tmp_path / "f")), dlp=RecordingDlp())


def test_fallback_requires_explicit_opt_in(tmp_path, monkeypatch):
    monkeypatch.setattr(sandboxed_fs, "secure_walk_supported", lambda: False)
    with pytest.raises(RuntimeError):
        SandboxedFs(FsSandboxConfig(root=str(tmp_path)), dlp=RecordingDlp())
    fs = SandboxedFs(FsSandboxConfig(root=str(tmp_path), allow_path_fallback=True), dlp=RecordingDlp())
    assert fs.mode == "fallback"


@pytest.mark.parametrize("payload,code", [
    (b"abc\x00def", "FS_BINARY_REJECTED"),
    (b"\xff\xfe\x00a", "FS_BINARY_REJECTED"),
    (b"caf\xe9", "FS_BINARY_REJECTED"),
    (b"bell\x07", "FS_BINARY_REJECTED"),
    (b"esc\x1b[31m", "FS_BINARY_REJECTED"),
    (b"del\x7f", "FS_BINARY_REJECTED"),
    (b"x\rphone: 13800138000\n", "FS_TEXT_UNSUPPORTED"),
    ("phone: 13800138000\u2028".encode(), "FS_TEXT_UNSUPPORTED"),
    ("ghp_ABC\u200bDEF".encode(), "FS_TEXT_UNSUPPORTED"),
    ("rtl \u202e".encode(), "FS_TEXT_UNSUPPORTED"),
    ("nel\u0085".encode(), "FS_TEXT_UNSUPPORTED"),
    ("bom-in-middle \ufeff".encode(), "FS_TEXT_UNSUPPORTED"),
])
def test_binary_and_detector_evading_text_refused(layout, payload, code):
    root, _ = layout
    (root / "demo_files" / "x.bin").write_bytes(payload)
    dlp = RecordingDlp()
    fs = make(root, dlp=dlp)
    with pytest.raises(ExecutorRefused) as info:
        fs.read_text("demo_files/x.bin")
    assert info.value.code == code and info.value.opened
    assert dlp.seen == []


@pytest.mark.parametrize("payload,text", [
    (b"", ""), (b"a\r\nb\r\n", "a\r\nb\r\n"), (b"\xef\xbb\xbfbom", "bom"),
    ("中文\t内容\n".encode(), "中文\t内容\n"),
])
def test_accepted_text_forms(layout, payload, text):
    root, _ = layout
    (root / "demo_files" / "t.txt").write_bytes(payload)
    assert make(root).read_text("demo_files/t.txt").text == text


def test_root_replaced_after_configuration_is_refused(layout):
    root, _ = layout
    fs = make(root)
    os.rename(root, root.parent / "moved")
    root.mkdir()
    (root / "demo_files").mkdir()
    (root / "demo_files" / "guide.txt").write_text(SECRET)
    assert refused(fs.read_text, "demo_files/guide.txt") == "FS_ROOT_UNAVAILABLE"


def test_root_given_through_symlink_is_resolved_once(layout, tmp_path):
    root, _ = layout
    os.symlink(root, tmp_path / "root-link")
    fs = make(tmp_path / "root-link")
    assert fs.root == os.path.realpath(root)
    assert fs.read_text("demo_files/guide.txt").text == INSIDE


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses permission bits")
def test_permission_denied(layout):
    root, _ = layout
    target = root / "demo_files" / "locked.txt"
    target.write_text("x")
    target.chmod(0)
    try:
        assert refused(make(root).read_text, "demo_files/locked.txt") == "FS_ACCESS_DENIED"
    finally:
        target.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_mount_crossing_detected_on_directories(layout, monkeypatch):
    root, _ = layout
    fs = make(root)
    real_fstat = os.fstat
    sub_ino = os.lstat(root / "demo_files").st_ino

    def fake_fstat(fd):
        info = real_fstat(fd)
        if stat.S_ISDIR(info.st_mode) and info.st_ino == sub_ino:
            values = list(info)
            values[stat.ST_DEV] = info.st_dev + 1
            return os.stat_result(values)
        return info

    monkeypatch.setattr(sandboxed_fs.os, "fstat", fake_fstat)
    assert refused(fs.read_text, "demo_files/guide.txt") == "FS_MOUNT_CROSSING_REJECTED"
    monkeypatch.undo()
    assert make(root, allow_mount_crossing=True).read_text("demo_files/guide.txt").text == INSIDE


# --- TOCTOU / race attempts -----------------------------------------------------------

def test_posix_swap_to_symlink_between_check_and_open_is_refused(layout, monkeypatch):
    """lstat sees a regular file; an attacker swaps in a symlink before open()."""
    root, outside = layout
    fs = make(root, "posix")
    target = root / "demo_files" / "guide.txt"
    real_open = os.open

    def racing_open(path, flags, *args, **kwargs):
        if path == "guide.txt":
            os.unlink(target)
            os.symlink(outside / "secret.txt", target)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(sandboxed_fs.os, "open", racing_open)
    assert refused(fs.read_text, "demo_files/guide.txt") == "FS_SYMLINK_REJECTED"


def test_posix_swap_to_other_file_between_check_and_open_is_detected(layout, monkeypatch):
    root, outside = layout
    fs = make(root, "posix")
    target = root / "demo_files" / "guide.txt"
    real_open = os.open

    def racing_open(path, flags, *args, **kwargs):
        if path == "guide.txt":
            os.unlink(target)
            target.write_text(SECRET)  # a different inode
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(sandboxed_fs.os, "open", racing_open)
    with pytest.raises(ExecutorRefused) as info:
        fs.read_text("demo_files/guide.txt")
    assert info.value.code == "FS_RACE_DETECTED" and info.value.opened


def test_posix_swap_to_fifo_between_check_and_open_does_not_block(layout, monkeypatch):
    root, _ = layout
    fs = make(root, "posix")
    target = root / "demo_files" / "guide.txt"
    real_open = os.open

    def racing_open(path, flags, *args, **kwargs):
        if path == "guide.txt":
            os.unlink(target)
            os.mkfifo(target)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(sandboxed_fs.os, "open", racing_open)
    box = {}
    worker = threading.Thread(target=lambda: box.setdefault("code", refused(fs.read_text, "demo_files/guide.txt")),
                              daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive()
    assert box["code"] in ("FS_RACE_DETECTED", "FS_SPECIAL_FILE_REJECTED")


@pytest.mark.skipif("linux" not in MODES, reason="Linux O_PATH mode")
def test_linux_swap_after_opath_reads_the_checked_inode_only(layout, monkeypatch):
    """Swapping the path after the O_PATH open cannot redirect the read."""
    root, outside = layout
    fs = make(root, "linux")
    target = root / "demo_files" / "guide.txt"
    real_open = os.open

    def racing_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == "guide.txt":
            os.rename(target, root / "demo_files" / "old.txt")
            os.symlink(outside / "secret.txt", target)
        return fd

    monkeypatch.setattr(sandboxed_fs.os, "open", racing_open)
    assert fs.read_text("demo_files/guide.txt").text == INSIDE


@pytest.mark.parametrize("mode", ["linux", "posix"] if "linux" in MODES else ["posix"])
def test_directory_swapped_for_symlink_after_open_is_not_followed(layout, monkeypatch, mode):
    """Once a directory fd is held, renaming it and planting a symlink is inert."""
    root, outside = layout
    fs = make(root, mode)
    real_open = os.open

    def racing_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == "demo_files":
            os.rename(root / "demo_files", root / "was_demo")
            os.symlink(outside, root / "demo_files")
        return fd

    monkeypatch.setattr(sandboxed_fs.os, "open", racing_open)
    assert fs.read_text("demo_files/guide.txt").text == INSIDE


def test_fallback_detects_component_swapped_during_open(layout, monkeypatch):
    root, outside = layout
    fs = make(root, "fallback")
    real_open = os.open

    def racing_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if str(path).endswith("guide.txt"):
            os.rename(root / "demo_files", root / "was_demo")
            os.symlink(outside, root / "demo_files")
        return fd

    monkeypatch.setattr(sandboxed_fs.os, "open", racing_open)
    assert refused(fs.read_text, "demo_files/guide.txt") == "FS_RACE_DETECTED"


@pytest.mark.parametrize("mode", MODES)
def test_concurrent_symlink_swapping_never_leaks_outside_content(layout, mode):
    """A live attacker flips the leaf and a directory between real and symlink."""
    root, outside = layout
    (outside / "sub").mkdir()
    (outside / "sub" / "deep.txt").write_text(SECRET)
    fs = make(root, mode)
    leaf = root / "demo_files" / "guide.txt"
    real_dir = root / "demo_files" / "sub"
    parked = root / "demo_files" / "parked"
    stop = threading.Event()
    rounds = []

    def attacker():
        while not stop.is_set():
            rounds.append(1)
            try:
                os.rename(leaf, root / "demo_files" / "g.bak")
                os.symlink(outside / "secret.txt", leaf)
                os.unlink(leaf)
                os.rename(root / "demo_files" / "g.bak", leaf)
                os.rename(real_dir, parked)
                os.symlink(outside / "sub", real_dir)
                os.unlink(real_dir)
                os.rename(parked, real_dir)
            except OSError:
                pass

    thread = threading.Thread(target=attacker, daemon=True)
    thread.start()
    outcomes = set()
    try:
        for _ in range(400):
            for resource in ("demo_files/guide.txt", "demo_files/sub/deep.txt"):
                try:
                    text = fs.read_text(resource).text
                except ExecutorRefused as exc:
                    outcomes.add(exc.code)
                    continue
                assert SECRET not in text
                outcomes.add("ok")
    finally:
        stop.set()
        thread.join(5)
    assert rounds, "attacker thread never ran"
    assert outcomes <= {"ok", "FS_SYMLINK_REJECTED", "FS_NOT_FOUND", "FS_RACE_DETECTED",
                        "FS_NOT_A_DIRECTORY"}


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc/self/fd")
@pytest.mark.parametrize("mode", MODES)
def test_no_descriptor_leaks(layout, mode):
    root, outside = layout
    os.symlink(outside / "secret.txt", root / "demo_files" / "link.txt")
    os.mkfifo(root / "demo_files" / "pipe")
    (root / "demo_files" / "big.txt").write_bytes(b"a" * 9000)
    fs = make(root, mode)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(25):
        for resource in ("demo_files/guide.txt", "demo_files/link.txt", "demo_files/pipe",
                         "demo_files/big.txt", "demo_files/missing", "demo_files/sub",
                         "demo_files/guide.txt/x"):
            try:
                fs.read_text(resource)
            except ExecutorRefused:
                pass
        for resource in ("demo_files", "demo_files/link.txt", "demo_files/missing"):
            try:
                fs.list_dir(resource)
            except ExecutorRefused:
                pass
    assert len(os.listdir("/proc/self/fd")) == before


# --- list_dir ---------------------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
def test_list_dir_marks_types_and_never_follows_symlinks(layout, mode):
    root, outside = layout
    os.symlink(outside, root / "demo_files" / "escape")
    os.mkfifo(root / "demo_files" / "pipe")
    dlp = RecordingDlp()
    out = make(root, mode, dlp=dlp).list_dir("demo_files")
    assert out.text == "escape@\nguide.txt\npipe?\nsub/"
    assert dlp.seen == [out.text]
    assert "secret" not in out.text


@pytest.mark.parametrize("mode", MODES)
def test_list_dir_omits_unsafe_names(layout, mode):
    root, _ = layout
    (root / "demo_files" / "evil\nguide.txt").write_text("x")
    (root / "demo_files" / "bidi\u202etxt").write_text("x")
    out = make(root, mode).list_dir("demo_files").text
    assert "evil" not in out and "bidi" not in out
    assert out.splitlines()[-1] == "(另有 0 项未显示，2 项名称含不安全字符被省略)"


def test_list_dir_truncates_at_entry_boundaries(layout):
    root, _ = layout
    many = root / "many"
    many.mkdir()
    for index in range(300):
        (many / f"file-{index:04d}-{'x' * 20}.txt").write_text("")
    out = make(root).list_dir("many").text
    assert len(out) <= 2048
    lines = out.splitlines()
    assert all(line.startswith("file-") and line.endswith(".txt") for line in lines[:-1])
    assert lines[-1].startswith("(另有 ")


@pytest.mark.parametrize("mode", MODES)
def test_list_dir_refusals(layout, mode):
    root, _ = layout
    fs = make(root, mode)
    assert refused(fs.list_dir, "demo_files/guide.txt") == "FS_NOT_A_DIRECTORY"
    assert refused(fs.list_dir, "missing") == "FS_NOT_FOUND"


def test_list_dir_executor_requires_opt_in(layout):
    root, _ = layout
    fs = make(root, enable_list_dir=False)
    with pytest.raises(ValueError):
        ListDirExecutor(fs)
    tools = sandboxed_fs_tools(fs.config, sandbox=fs)
    assert tools.get("list_dir") is None
    assert isinstance(tools.get("read_file").executor, ReadFileExecutor)
    assert tools.get("search_knowledge").executor is None
    assert tools.get("execute_action").executor is None


# --- registry binding -----------------------------------------------------------------

def test_registry_rejects_misbound_executors(layout):
    root, _ = layout
    fs = make(root)
    with pytest.raises(ValueError):
        MockToolRegistry((MockToolDefinition("search_knowledge", executor=ReadFileExecutor(fs)),))
    with pytest.raises(ValueError):
        MockToolRegistry((MockToolDefinition("read_file", executor=object()),))
    with pytest.raises(ValueError):
        MockToolRegistry((MockToolDefinition("read_file", requires_resource=False,
                                             executor=ReadFileExecutor(fs)),))

    class BadKind(ToolExecutor):
        tool_name = "read_file"
        receipt_kind = "Not A Kind!"
        executor_kind = "x"

    with pytest.raises(ValueError):
        MockToolRegistry((MockToolDefinition("read_file", executor=BadKind()),))


def test_refusal_codes_are_bounded():
    assert ExecutorRefused("not a code").code == "FS_IO_ERROR"
    assert ExecutorRefused("FS_SYMLINK_REJECTED").code == "FS_SYMLINK_REJECTED"


def test_oserror_mapping():
    mapping = sandboxed_fs._refuse_oserror
    assert mapping(OSError(errno.ELOOP, "x")).code == "FS_SYMLINK_REJECTED"
    assert mapping(OSError(errno.ENOENT, "x")).code == "FS_NOT_FOUND"
    assert mapping(OSError(errno.EIO, "x")).code == "FS_IO_ERROR"
