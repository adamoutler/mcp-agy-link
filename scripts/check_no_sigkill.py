"""Static AST security gate permanently banning SIGKILL, killpg, os.kill, and .kill()."""

from __future__ import annotations

import argparse
import ast
import sys
from collections.abc import Sequence
from pathlib import Path

_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".git",
        ".venv",
        ".isolated-venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".worktrees",
        "dist",
        "build",
    }
)
_EXEMPT_REL_PATHS: frozenset[str] = frozenset({"tests/conftest.py"})
_SIGNAL_MODULES: frozenset[str] = frozenset({"os", "posix", "signal", "libc"})
_BANNED_GETATTR_NAMES: frozenset[str] = frozenset({"SIGKILL", "killpg", "kill"})
_SUBPROCESS_PATCH_SUFFIXES: tuple[str, ...] = (
    "Popen",
    "create_subprocess_exec",
    "create_subprocess_shell",
)


def _is_patch_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name) and func.id == "patch":
        return True
    return isinstance(func, ast.Attribute) and func.attr in {"patch", "object"}


class _NoSigkillVisitor(ast.NodeVisitor):
    """AST visitor detecting banned process-signal and mock-Popen patterns."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self.violations: list[str] = []

    def _record(self, node: ast.AST, reason: str) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        self.violations.append(f"{self._path}:{lineno}:{col}: {reason}")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name in {"SIGKILL", "killpg"}:
                self._record(node, f"banned import '{alias.name}'")
            elif mod in _SIGNAL_MODULES and alias.name == "kill":
                self._record(node, f"banned import '{mod}.kill'")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "SIGKILL":
            self._record(node, "SIGKILL reference is permanently banned")
        elif node.attr == "killpg":
            self._record(node, "killpg reference is permanently banned")
        elif (
            node.attr == "kill"
            and isinstance(node.value, ast.Name)
            and node.value.id in _SIGNAL_MODULES
        ):
            self._record(node, f"{node.value.id}.kill reference is permanently banned")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "kill":
            self._record(
                node,
                "'.kill()' method call is permanently banned; use proc_safety SIGTERM helpers",
            )
        elif (
            isinstance(func, ast.Name)
            and func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value in _BANNED_GETATTR_NAMES
        ):
            self._record(
                node,
                f"getattr(..., {node.args[1].value!r}) signal evasion is permanently banned",
            )
        elif (
            isinstance(func, ast.Attribute)
            and func.attr == "send_signal"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == 9
        ):
            self._record(node, "send_signal(9) [SIGKILL] is permanently banned")
        elif _is_patch_call(node):
            target_str = self._extract_patch_target(node)
            if target_str and target_str.endswith(_SUBPROCESS_PATCH_SUFFIXES):
                has_side_effect = any(kw.arg == "side_effect" for kw in node.keywords)
                if not has_side_effect:
                    self._record(
                        node,
                        "mocking Popen/create_subprocess without side_effect is banned "
                        "(prevents MagicMock().pid == 1 hazard); spawn a real Python child instead",
                    )
        self.generic_visit(node)

    @staticmethod
    def _extract_patch_target(node: ast.Call) -> str | None:
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "object"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            return node.args[1].value
        if (
            node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            return node.args[0].value
        return None


def scan_source(source: str, path: Path) -> list[str]:
    """Scan Python source code and return a sorted list of violation strings."""
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        lineno = exc.lineno or 1
        col = exc.offset or 1
        return [f"{path}:{lineno}:{col}: syntax error while scanning: {exc.msg}"]

    visitor = _NoSigkillVisitor(path)
    visitor.visit(tree)
    return sorted(set(visitor.violations))


def _iter_python_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".py" else []
    if not target.is_dir():
        return []
    found: list[Path] = []
    for child in sorted(target.iterdir()):
        if child.name in _SKIP_DIR_NAMES:
            continue
        if child.is_dir():
            found.extend(_iter_python_files(child))
        elif child.is_file() and child.suffix == ".py":
            found.append(child)
    return found


def scan_paths(roots: Sequence[Path], *, repo_root: Path | None = None) -> list[str]:
    """Scan all non-exempt Python files under ``roots`` and return violations."""
    base = (repo_root if repo_root is not None else Path.cwd()).resolve()
    violations: list[str] = []
    for root in roots:
        for py_file in _iter_python_files(root):
            resolved = py_file.resolve()
            try:
                rel = resolved.relative_to(base).as_posix()
            except ValueError:
                rel = py_file.as_posix()
            if rel in _EXEMPT_REL_PATHS:
                continue
            source = py_file.read_text(encoding="utf-8")
            violations.extend(scan_source(source, py_file))
    return violations


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for the static No-SIGKILL AST gate."""
    parser = argparse.ArgumentParser(
        description=(
            "Verify zero SIGKILL, killpg, os.kill, or .kill() calls exist in Python sources."
        )
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["src", "tests", "scripts"],
        help="Directories or Python files to scan.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    violations = scan_paths([Path(p) for p in args.paths])
    if violations:
        print("No-SIGKILL static AST gate FAILED:", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("No-SIGKILL static AST gate passed (0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
