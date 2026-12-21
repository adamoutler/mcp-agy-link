"""Check installed runtime dependency licenses against a permissive allowlist."""

from __future__ import annotations

import argparse
import importlib.metadata as importlib_metadata
import re
import sys
from collections import deque

ALLOWED_LICENSES: frozenset[str] = frozenset(
    {
        "MIT",
        "MIT-0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Apache-2.0",
        "ISC",
        "PSF-2.0",
        "Python-2.0",
        "MPL-2.0",
        "0BSD",
        "Unlicense",
    }
)

_CLASSIFIER_MAP: dict[str, str] = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: Public Domain": "Unlicense",
}

_NAME_NORMALIZE_RE = re.compile(r"[-_.]+")
_REQ_SPEC_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?")
_SPDX_TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|[^\s()]+")
_EXTRA_MARKER_RE = re.compile(r"""extra\s*(==|!=)\s*['"]([^'"]+)['"]""")


def _normalize_name(name: str) -> str:
    return _NAME_NORMALIZE_RE.sub("-", name).lower()


def _is_spdx_allowed(expr: str) -> bool:
    """Strictly evaluate an SPDX license expression against ALLOWED_LICENSES."""
    tokens = _SPDX_TOKEN_RE.findall(expr.strip())
    if not tokens:
        return False
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = str(tokens[pos])
        pos += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while peek() == "OR":
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_atom()
        while peek() == "AND":
            consume()
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        tok = peek()
        if tok is None:
            raise ValueError("Unexpected end of SPDX expression")
        if tok == "(":
            consume()
            val = parse_or()
            if peek() != ")":
                raise ValueError("Unmatched '(' in SPDX expression")
            consume()
            return val
        if tok in (")", "AND", "OR"):
            raise ValueError(f"Unexpected token {tok!r} in SPDX expression")
        consume()
        return tok in ALLOWED_LICENSES

    try:
        result = parse_or()
        return result and pos == len(tokens)
    except ValueError:
        return False


def _marker_allows_extras(marker: str, active_extras: frozenset[str]) -> bool:
    """Evaluate whether a PEP 508 marker string is satisfied for active_extras."""
    matches = _EXTRA_MARKER_RE.findall(marker)
    if not matches:
        return True
    for op, extra_name in matches:
        norm_extra = _normalize_name(extra_name)
        if op == "==" and norm_extra in active_extras:
            return True
        if op == "!=" and norm_extra not in active_extras:
            return True
    return False


def _extract_license_status(dist: importlib_metadata.Distribution) -> tuple[bool, str]:
    """Return (is_allowed, label) for a distribution."""
    meta = dist.metadata
    expr: str | None = meta.get("License-Expression")  # type: ignore[attr-defined]
    if expr and expr.strip():
        cleaned = expr.strip()
        return _is_spdx_allowed(cleaned), cleaned

    classifiers = [c for c in (meta.get_all("Classifier") or []) if c.startswith("License ::")]
    specific_classifiers = [c for c in classifiers if c != "License :: OSI Approved"]
    if specific_classifiers:
        mapped: list[str] = []
        for classifier in specific_classifiers:
            lic = _CLASSIFIER_MAP.get(classifier)
            if lic is None or lic not in ALLOWED_LICENSES:
                return False, classifier
            mapped.append(lic)
        return True, ", ".join(sorted(set(mapped)))

    raw_license = (meta.get("License") or "").strip()  # type: ignore[attr-defined]
    if raw_license and raw_license.upper() != "UNKNOWN":
        first_line = raw_license.splitlines()[0].strip()
        if first_line in ALLOWED_LICENSES:
            return True, first_line
        if _is_spdx_allowed(first_line):
            return True, first_line
        return False, first_line

    return False, "UNKNOWN"


def _runtime_distribution_names(root_pkg: str = "mcp-agy-link") -> set[str]:
    by_name = {_normalize_name(d.metadata["Name"]): d for d in importlib_metadata.distributions()}
    norm_root = _normalize_name(root_pkg)
    if norm_root not in by_name:
        raise RuntimeError(f"Root distribution metadata missing: {root_pkg}")

    seen_extras: dict[str, set[str]] = {}
    queue: deque[tuple[str, frozenset[str]]] = deque([(norm_root, frozenset())])
    while queue:
        current, active_extras = queue.popleft()
        prev_extras = seen_extras.get(current)
        if prev_extras is not None and active_extras.issubset(prev_extras):
            continue
        seen_extras.setdefault(current, set()).update(active_extras)

        dist = by_name.get(current)
        if dist is None:
            continue
        for req in dist.requires or []:
            req_part, _, marker_part = req.partition(";")
            if marker_part and not _marker_allows_extras(marker_part, active_extras):
                continue
            match = _REQ_SPEC_RE.match(req_part)
            if match:
                dep_name = _normalize_name(match.group(1))
                extras_raw = match.group(2) or ""
                dep_extras = frozenset(
                    _normalize_name(e.strip()) for e in extras_raw.split(",") if e.strip()
                )
                queue.append((dep_name, dep_extras))

    result = set(seen_extras.keys())
    result.discard(norm_root)
    return result


def check_licenses(include_dev: bool = False) -> list[str]:
    """Return a list of violation messages for disallowed or unknown licenses."""
    target_names: set[str] | None = None
    if not include_dev:
        try:
            target_names = _runtime_distribution_names()
        except RuntimeError as exc:
            return [str(exc)]

    violations: list[str] = []
    for dist in importlib_metadata.distributions():
        name = _normalize_name(dist.metadata["Name"])
        if name == "mcp-agy-link":
            continue
        if target_names is not None and name not in target_names:
            continue
        allowed, label = _extract_license_status(dist)
        if not allowed:
            violations.append(f"{dist.metadata['Name']} ({dist.version}): {label}")
    return sorted(set(violations))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify dependency licenses.")
    parser.add_argument(
        "--include-dev",
        action="store_true",
        help="Check all installed distributions instead of only runtime dependencies.",
    )
    args = parser.parse_args(argv)
    violations = check_licenses(include_dev=args.include_dev)
    if violations:
        print("Disallowed or unknown dependency licenses found:", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("All checked dependency licenses are in the permissive allowlist.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
