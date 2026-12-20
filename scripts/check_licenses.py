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
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Apache-2.0",
        "ISC",
        "PSF-2.0",
        "Python-2.0",
        "MPL-2.0",
        "0BSD",
        "Unlicense",
        "CC0-1.0",
    }
)

_CLASSIFIER_MAP: dict[str, str] = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
    "License :: Public Domain": "Unlicense",
}

_NAME_NORMALIZE_RE = re.compile(r"[-_.]+")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _normalize_name(name: str) -> str:
    return _NAME_NORMALIZE_RE.sub("-", name).lower()


def _extract_license(dist: importlib_metadata.Distribution) -> str | None:
    meta = dist.metadata
    expr: str | None = meta.get("License-Expression")  # type: ignore[attr-defined]
    if expr:
        tokens = [t.strip() for t in re.split(r"\s+(?:OR|AND)\s+", expr) if t.strip()]
        for token in tokens:
            if token in ALLOWED_LICENSES:
                return token
        return str(expr).strip()

    classifiers = meta.get_all("Classifier") or []
    for classifier in classifiers:
        if classifier in _CLASSIFIER_MAP:
            return _CLASSIFIER_MAP[classifier]

    raw_license = (meta.get("License") or "").strip()  # type: ignore[attr-defined]
    if raw_license and raw_license.upper() != "UNKNOWN":
        first_line = raw_license.splitlines()[0].strip()
        if first_line in ALLOWED_LICENSES:
            return first_line
        upper = first_line.upper()
        if "MIT" in upper:
            return "MIT"
        if "APACHE" in upper:
            return "Apache-2.0"
        if "BSD" in upper:
            return "BSD-3-Clause"
        if "ISC" in upper:
            return "ISC"
        if "MPL" in upper:
            return "MPL-2.0"
        return first_line
    return None


def _runtime_distribution_names(root_pkg: str = "mcp-agy-link") -> set[str]:
    by_name = {_normalize_name(d.metadata["Name"]): d for d in importlib_metadata.distributions()}
    visited: set[str] = set()
    queue: deque[str] = deque([_normalize_name(root_pkg)])
    while queue:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        dist = by_name.get(current)
        if dist is None:
            continue
        for req in dist.requires or []:
            if "extra ==" in req or "extra==" in req:
                continue
            match = _REQ_NAME_RE.match(req)
            if match:
                dep_name = _normalize_name(match.group(1))
                if dep_name not in visited:
                    queue.append(dep_name)
    visited.discard(_normalize_name(root_pkg))
    return visited


def check_licenses(include_dev: bool = False) -> list[str]:
    """Return a list of violation messages for disallowed or unknown licenses."""
    target_names = None if include_dev else _runtime_distribution_names()
    violations: list[str] = []
    for dist in importlib_metadata.distributions():
        name = _normalize_name(dist.metadata["Name"])
        if name == "mcp-agy-link":
            continue
        if target_names is not None and name not in target_names:
            continue
        lic = _extract_license(dist)
        if lic is None or lic not in ALLOWED_LICENSES:
            violations.append(f"{dist.metadata['Name']} ({dist.version}): {lic or 'UNKNOWN'}")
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
