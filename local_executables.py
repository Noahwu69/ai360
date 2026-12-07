"""Cross-platform discovery of local executables (Node.js, Microsoft Edge, Git).

Lookup order, first hit wins:

1. an explicit path from the command line;
2. the matching ``AI360_*`` environment variable;
3. well-known install locations derived from the environment (Windows
   ``%ProgramFiles%`` and friends; never a hard-coded drive letter or user profile);
4. ``shutil.which`` on ``PATH``.

An explicit or environment path must be absolute, must exist, and must carry one
of the expected file names, so a typo cannot silently select another program.
Failures raise :class:`ExecutableNotFound` with a Chinese message that can be
shown to the operator as-is.
"""
import os
from pathlib import Path
import shutil

NODE_ENV = 'AI360_NODE_EXE'
EDGE_ENV = 'AI360_EDGE_EXE'
GIT_ENV = 'AI360_GIT_EXE'


class ExecutableNotFound(LookupError):
    """No usable local executable; ``str(exc)`` is an operator-facing Chinese hint."""


_PROGRAM_DIR_VARIABLES = ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432')


def windows_program_dirs(environ=None, variables=_PROGRAM_DIR_VARIABLES):
    """Return the distinct Program Files directories named by the environment."""
    environ = os.environ if environ is None else environ
    seen = []
    for name in variables:
        value = environ.get(name)
        if value and Path(value).is_absolute() and Path(value) not in seen:
            seen.append(Path(value))
    return seen


def _checked(path, names, source):
    if not path.is_absolute():
        raise ExecutableNotFound(f'{source} 必须是绝对路径：{path}')
    if path.name.lower() not in {name.lower() for name in names}:
        expected = '、'.join(names)
        raise ExecutableNotFound(f'{source} 指向的文件名应为 {expected}：{path}')
    if not path.is_file():
        raise ExecutableNotFound(f'{source} 指向的文件不存在：{path}')
    return path


def find_executable(label, *, names, env_var, explicit=None, option=None, candidates=(),
                    environ=None, which=shutil.which):
    """Locate ``label`` and return an absolute :class:`~pathlib.Path`.

    ``names`` are the acceptable file names (searched on ``PATH`` in order);
    ``option`` is the command-line flag shown in the error hint, if any.
    """
    environ = os.environ if environ is None else environ
    if explicit is not None:
        return _checked(Path(explicit), names, f'参数 {option}' if option else f'{label} 路径')
    configured = environ.get(env_var)
    if configured:
        return _checked(Path(configured), names, f'环境变量 {env_var}')
    for candidate in candidates:
        candidate = Path(candidate)
        if candidate.is_absolute() and candidate.is_file():
            return candidate
    search_path = environ.get('PATH')
    for name in names:
        found = which(name, path=search_path)
        if found:
            return Path(found).absolute()
    ways = ([f'用 {option} 指定绝对路径'] if option else []) + [
        f'设置环境变量 {env_var}', f'把 {names[0]} 所在目录加入 PATH']
    raise ExecutableNotFound(f'未找到 {label}。请任选其一：' + '；'.join(ways) + '。')


def find_node(explicit=None, *, option='--node-exe', environ=None, which=shutil.which):
    if os.name == 'nt':
        names = ('node.exe',)
        candidates = [d / 'nodejs' / 'node.exe' for d in windows_program_dirs(environ)]
    else:
        names, candidates = ('node', 'nodejs'), ()
    return find_executable('Node.js 运行时', names=names, env_var=NODE_ENV, explicit=explicit,
                           option=option, candidates=candidates, environ=environ, which=which)


def find_edge(explicit=None, *, option=None, environ=None, which=shutil.which):
    if os.name == 'nt':
        names = ('msedge.exe',)
        candidates = [d / 'Microsoft' / 'Edge' / 'Application' / 'msedge.exe'
                      for d in windows_program_dirs(
                          environ, ('ProgramFiles(x86)', 'ProgramFiles', 'ProgramW6432'))]
    else:
        names, candidates = ('microsoft-edge', 'microsoft-edge-stable', 'msedge'), ()
    return find_executable('Microsoft Edge', names=names, env_var=EDGE_ENV, explicit=explicit,
                           option=option, candidates=candidates, environ=environ, which=which)


def find_git(*, environ=None, which=shutil.which):
    if os.name == 'nt':
        names = ('git.exe',)
        candidates = [d / 'Git' / 'cmd' / 'git.exe' for d in windows_program_dirs(environ)]
    else:
        names, candidates = ('git',), ()
    return find_executable('Git', names=names, env_var=GIT_ENV, candidates=candidates,
                           environ=environ, which=which)
