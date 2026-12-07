"""Run the self-checks that ship inside the modules, so CI catches regressions."""
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("module", ["security_engine", "policy_loader", "audit_logger"])
def test_module_self_check(module, tmp_path):
    proc = subprocess.run([sys.executable, str(ROOT / f"{module}.py")], cwd=tmp_path,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_all_modules_compile():
    import py_compile
    for path in ROOT.glob("*.py"):
        py_compile.compile(str(path), doraise=True)

