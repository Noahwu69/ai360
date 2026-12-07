"""Check that code references in docs/*.md point at real files and names.

Convention (see docs/architecture.md): inline code spans of the form
`path.py` or `path.py:Name.attr` must name a repository file, and the part
after the colon must be a function, class, method, nested function or
module-level assignment in that file. Paths that start with "/" or contain
"..", and spans that are not ``.py`` references, are ignored. Files that do not
exist yet are written in bold, not in code spans, so they are not checked.

Standard library only; no repository module is imported.
"""
from __future__ import annotations

import ast
import re
import sys
import unittest
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
_SPAN = re.compile(r"`([^`\n]+)`")
_REFERENCE = re.compile(r"(?P<path>[A-Za-z0-9_][A-Za-z0-9_./-]*\.py)(?::(?P<name>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*))?")


def _names(tree: ast.AST) -> set[str]:
    """Qualified names of every def/class and module or class level assignment."""
    found: set[str] = set()

    def targets(node):
        if isinstance(node, ast.Assign):
            items = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            items = [node.target]
        else:
            return []
        out = []
        for item in items:
            if isinstance(item, ast.Name):
                out.append(item.id)
            elif isinstance(item, (ast.Tuple, ast.List)):
                out.extend(e.id for e in item.elts if isinstance(e, ast.Name))
        return out

    def visit(body, prefix, scope_is_function):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + node.name
                found.add(name)
                visit(node.body, name + ".", isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))
            elif not scope_is_function:
                for target in targets(node):
                    found.add(prefix + target)
                # Definitions guarded by `if` / `try` / `with` at module or class level.
                if isinstance(node, (ast.If, ast.Try, ast.With)):
                    for field in ("body", "orelse", "finalbody"):
                        visit(getattr(node, field, []), prefix, False)
                    for handler in getattr(node, "handlers", []):
                        visit(handler.body, prefix, False)

    visit(tree.body, "", False)
    return found


@lru_cache(maxsize=None)
def _defined(path: str) -> frozenset[str]:
    source = (ROOT / path).read_text(encoding="utf-8")
    return frozenset(_names(ast.parse(source, filename=path)))


def collect_references(docs_dir: Path = DOCS):
    """Yield (doc name, line number, path, name-or-None) for every checked span."""
    for doc in sorted(docs_dir.glob("*.md")):
        for number, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            for span in _SPAN.findall(line):
                match = _REFERENCE.fullmatch(span.strip())
                if match is None or ".." in match["path"]:
                    continue
                yield doc.name, number, match["path"], match["name"]


def problems(docs_dir: Path = DOCS) -> list[str]:
    errors = []
    for doc, number, path, name in collect_references(docs_dir):
        target = ROOT / path
        if not target.is_file():
            errors.append(f"{doc}:{number}: missing file {path}")
            continue
        if name is not None and name not in _defined(path):
            errors.append(f"{doc}:{number}: {path} has no {name}")
    return errors


class DocsReferenceTest(unittest.TestCase):
    def test_docs_exist(self):
        for name in ("architecture.md", "threat-model.md", "glossary.md"):
            self.assertTrue((DOCS / name).is_file(), name)

    def test_references_found(self):
        # Guard against the pattern silently matching nothing.
        self.assertGreater(sum(1 for _ in collect_references()), 100)

    def test_every_reference_resolves(self):
        self.assertEqual(problems(), [])

    def test_checker_rejects_bad_reference(self):
        self.assertIn("ToolGateway.dispatch", _defined("tool_gateway.py"))
        self.assertNotIn("no_such_function_x", _defined("tool_gateway.py"))
        self.assertIsNone(_REFERENCE.fullmatch("/path/to/x.py"))
        self.assertIsNone(_REFERENCE.fullmatch("controlled_executor.simulate_operation"))


if __name__ == "__main__":
    errors = problems()
    for error in errors:
        print(error)
    print(f"checked {sum(1 for _ in collect_references())} references, {len(errors)} problems")
    sys.exit(1 if errors else 0)
