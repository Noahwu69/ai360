"""本机可执行文件发现：显式参数 > 环境变量 > 默认安装位置 > PATH，且不含机器专属路径。"""
import os
from pathlib import Path
import re
import sys

import pytest

import local_executables as le
import m2_csv_demo
import m2_discovery_report as report

ROOT = Path(__file__).resolve().parents[1]
EXE = '.exe' if os.name == 'nt' else ''
NODE_NAME = 'node' + EXE
GIT_NAME = 'git' + EXE


def make_exe(directory, name):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_bytes(b'')
    path.chmod(0o755)
    return path


def no_which(name, path=None):
    return None


def test_explicit_path_must_be_absolute():
    with pytest.raises(le.ExecutableNotFound, match='必须是绝对路径'):
        le.find_executable('X', names=('x',), env_var='AI360_X', explicit=Path('x'),
                           option='--x', environ={}, which=no_which)


def test_explicit_path_must_have_expected_name(tmp_path):
    other = make_exe(tmp_path, 'python' + EXE)
    with pytest.raises(le.ExecutableNotFound, match='文件名应为'):
        le.find_executable('X', names=('x',), env_var='AI360_X', explicit=other,
                           option='--x', environ={}, which=no_which)


def test_explicit_path_must_exist(tmp_path):
    with pytest.raises(le.ExecutableNotFound, match='文件不存在'):
        le.find_executable('X', names=('x',), env_var='AI360_X', explicit=tmp_path / 'x',
                           option='--x', environ={}, which=no_which)


def test_lookup_order(tmp_path):
    explicit = make_exe(tmp_path / 'explicit', 'x')
    configured = make_exe(tmp_path / 'env', 'x')
    candidate = make_exe(tmp_path / 'candidate', 'x')
    on_path = make_exe(tmp_path / 'path', 'x')
    which = lambda name, path=None: str(on_path) if name == 'x' else None  # noqa: E731
    kwargs = dict(names=('x',), env_var='AI360_X', which=which)
    env = {'AI360_X': str(configured)}
    assert le.find_executable('X', explicit=explicit, environ=env, candidates=[candidate], **kwargs) == explicit
    assert le.find_executable('X', environ=env, candidates=[candidate], **kwargs) == configured
    assert le.find_executable('X', environ={}, candidates=[candidate], **kwargs) == candidate
    assert le.find_executable('X', environ={}, candidates=[tmp_path / 'missing'], **kwargs) == on_path


def test_which_receives_environment_path(tmp_path):
    seen = []
    with pytest.raises(le.ExecutableNotFound):
        le.find_executable('X', names=('x', 'y'), env_var='AI360_X', environ={'PATH': 'p1'},
                           which=lambda name, path=None: seen.append((name, path)))
    # 每个候选名字都按传入环境的 PATH 查找，全部落空才报错。
    assert seen == [('x', 'p1'), ('y', 'p1')]


def test_relative_env_value_is_rejected():
    with pytest.raises(le.ExecutableNotFound, match='环境变量 AI360_X'):
        le.find_executable('X', names=('x',), env_var='AI360_X', environ={'AI360_X': 'x'},
                           which=no_which)


def test_missing_executable_has_actionable_chinese_hint():
    with pytest.raises(le.ExecutableNotFound) as caught:
        le.find_node(environ={}, which=no_which)
    message = str(caught.value)
    assert message.startswith('未找到 Node.js 运行时')
    assert '--node-exe' in message and 'AI360_NODE_EXE' in message and 'PATH' in message


def test_windows_program_dirs_ignores_relative_and_duplicates(tmp_path):
    env = {'ProgramFiles': str(tmp_path), 'ProgramW6432': str(tmp_path), 'ProgramFiles(x86)': 'rel'}
    assert le.windows_program_dirs(env) == [tmp_path]


@pytest.mark.skipif(os.name != 'nt', reason='Program Files 仅存在于 Windows')
def test_windows_standard_node_install_is_found(tmp_path):
    node = make_exe(tmp_path / 'nodejs', 'node.exe')
    assert le.find_node(environ={'ProgramFiles': str(tmp_path)}, which=no_which) == node


@pytest.fixture
def isolated_env(monkeypatch, tmp_path):
    """隔离真实机器：清空 AI360_*、把 Program Files 指向空目录、PATH 只含临时目录。"""
    for name in (le.NODE_ENV, le.EDGE_ENV, le.GIT_ENV):
        monkeypatch.delenv(name, raising=False)
    for name in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432'):
        monkeypatch.setenv(name, str(tmp_path / 'empty-program-files'))
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    monkeypatch.setenv('PATH', str(bin_dir))
    return bin_dir


def test_node_runtime_from_env_var(isolated_env, monkeypatch, tmp_path):
    node = make_exe(tmp_path / 'custom', NODE_NAME)
    monkeypatch.setenv(le.NODE_ENV, str(node))
    assert report.node_runtime(None) == node.absolute()


def test_node_runtime_from_path(isolated_env):
    node = make_exe(isolated_env, NODE_NAME)
    assert report.node_runtime(None) == node.resolve()


def test_node_runtime_explicit_wins(isolated_env, monkeypatch, tmp_path):
    make_exe(isolated_env, NODE_NAME)
    explicit = make_exe(tmp_path / 'explicit', NODE_NAME)
    monkeypatch.setenv(le.NODE_ENV, str(make_exe(tmp_path / 'env', NODE_NAME)))
    assert report.node_runtime(explicit) == explicit.absolute()


def test_node_runtime_missing_is_reported_in_chinese(isolated_env, tmp_path, capsys):
    with pytest.raises(report.RuntimeUnavailable, match='AI360_NODE_EXE'):
        report.node_runtime(None)
    admission = tmp_path / 'admission.json'
    admission.write_text('{}', encoding='ascii')
    assert report.main(['--r02-admission', str(admission)]) == 1
    err = capsys.readouterr().err
    assert err.startswith('发现报告不可用：未找到 Node.js 运行时') and 'AI360_NODE_EXE' in err


def test_verifier_environment_adds_git_directory(isolated_env):
    make_exe(isolated_env, GIT_NAME)
    entries = report.verifier_environment()['PATH'].split(os.pathsep)
    assert str(isolated_env) in entries
    if os.name == 'nt':
        assert entries[0].lower().endswith('system32')
    else:
        assert entries[:-1] == [e for e in os.defpath.split(os.pathsep) if e]


def test_verifier_environment_without_git(isolated_env):
    env = report.verifier_environment()
    assert str(isolated_env) not in env['PATH'].split(os.pathsep)
    assert ('SystemRoot' in env) == (os.name == 'nt')


def test_csv_demo_reports_missing_edge(isolated_env, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['m2_csv_demo.py'])
    assert m2_csv_demo.main() == 1
    out = capsys.readouterr().out
    assert '未找到 Microsoft Edge' in out and 'AI360_EDGE_EXE' in out


def test_csv_demo_uses_discovered_edge(isolated_env, monkeypatch, tmp_path):
    edge = make_exe(tmp_path / 'edge', 'msedge.exe' if os.name == 'nt' else 'microsoft-edge')
    monkeypatch.setenv(le.EDGE_ENV, str(edge))
    monkeypatch.setattr(sys, 'argv', ['m2_csv_demo.py', '--tsv'])
    calls = []
    monkeypatch.setattr(m2_csv_demo, 'run', lambda *args, **kwargs: calls.append((args, kwargs)) or 0)
    assert m2_csv_demo.main() == 0
    assert calls == [((edge,), {'redact': False, 'fmt': 'tsv'})]


def test_no_machine_specific_paths_in_sources():
    pattern = re.compile(r'[A-Za-z]:[\\/]+(?:Program Files|Users)|WindowsApps|CodexPrimaryRuntime',
                         re.IGNORECASE)
    offenders = [f'{path.name}:{number}'
                 for path in sorted(ROOT.glob('*.py'))
                 for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1)
                 if pattern.search(line)]
    assert offenders == []
