"""Unit tests for scripts/check_licenses.py."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from scripts import check_licenses as cl


def _fake_dist(
    name: str,
    version: str = "1.0.0",
    *,
    requires: list[str] | None = None,
    license_expr: str | None = None,
    classifiers: list[str] | None = None,
    license_header: str | None = None,
) -> SimpleNamespace:
    class _FakeMeta:
        def __init__(self) -> None:
            self._single: dict[str, str] = {"Name": name}
            if license_expr is not None:
                self._single["License-Expression"] = license_expr
            if license_header is not None:
                self._single["License"] = license_header
            self._classifiers = classifiers or []

        def __getitem__(self, key: str) -> str:
            return self._single[key]

        def get(self, key: str, default: str | None = None) -> str | None:
            return self._single.get(key, default)

        def get_all(self, key: str) -> list[str] | None:
            if key == "Classifier":
                return self._classifiers
            return None

    return SimpleNamespace(
        metadata=_FakeMeta(),
        version=version,
        requires=requires or [],
    )


def test_spdx_expressions_strict() -> None:
    assert cl._is_spdx_allowed("MIT") is True
    assert cl._is_spdx_allowed("MIT AND Apache-2.0") is True
    assert cl._is_spdx_allowed("MIT AND GPL-3.0-only") is False
    assert cl._is_spdx_allowed("MIT OR GPL-3.0-only") is True
    assert cl._is_spdx_allowed("(MIT OR GPL-3.0-only) AND BSD-3-Clause") is True
    assert cl._is_spdx_allowed("(MIT OR GPL-3.0-only) AND GPL-2.0-only") is False
    assert cl._is_spdx_allowed("BSD-4-Clause") is False
    assert cl._is_spdx_allowed("") is False
    assert cl._is_spdx_allowed("(MIT") is False
    assert cl._is_spdx_allowed("AND MIT") is False


def test_missing_root_metadata_fails_closed() -> None:
    with patch.object(importlib_metadata, "distributions", return_value=[]):
        violations = cl.check_licenses(include_dev=False)
        assert violations == ["Root distribution metadata missing: mcp-agy-link"]
        assert cl.main([]) == 1


def test_pyjwt_crypto_extra_resolves_cryptography() -> None:
    fake_dists = [
        _fake_dist("mcp-agy-link", requires=["pyjwt[crypto]>=2.10.1"]),
        _fake_dist(
            "pyjwt",
            requires=['cryptography>=3.4.0; extra == "crypto"', 'other; extra == "dev"'],
            license_expr="MIT",
        ),
        _fake_dist(
            "cryptography",
            requires=["cffi>=1.12"],
            license_expr="Apache-2.0 OR BSD-3-Clause",
        ),
        _fake_dist("cffi", requires=["pycparser"], license_expr="MIT-0"),
        _fake_dist("pycparser", license_expr="BSD-3-Clause"),
        _fake_dist("other", license_expr="GPL-3.0-only"),
    ]
    with patch.object(importlib_metadata, "distributions", return_value=fake_dists):
        names = cl._runtime_distribution_names()
        assert {"pyjwt", "cryptography", "cffi", "pycparser"}.issubset(names)
        assert "other" not in names
        assert cl.check_licenses(include_dev=False) == []


def test_disallowed_classifier_and_license_header_rejected() -> None:
    fake_dists = [
        _fake_dist("mcp-agy-link", requires=["bad-cls", "bad-hdr", "unknown-pkg"]),
        _fake_dist(
            "bad-cls",
            classifiers=[
                "License :: OSI Approved :: MIT License",
                "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
            ],
        ),
        _fake_dist("bad-hdr", license_header="BSD-4-Clause"),
        _fake_dist("unknown-pkg"),
    ]
    with patch.object(importlib_metadata, "distributions", return_value=fake_dists):
        violations = cl.check_licenses(include_dev=False)
        assert len(violations) == 3
        assert any("bad-cls" in v for v in violations)
        assert any("bad-hdr" in v for v in violations)
        assert any("unknown-pkg" in v and "UNKNOWN" in v for v in violations)


def test_main_include_dev_and_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert cl.main(["--include-dev"]) == 0
    captured = capsys.readouterr()
    assert "permissive allowlist" in captured.out


def test_spdx_and_marker_and_missing_transitive_edge_cases() -> None:
    assert cl._is_spdx_allowed(")MIT") is False
    assert cl._marker_allows_extras('extra != "dev"', frozenset()) is True
    assert cl._marker_allows_extras('extra == "dev"', frozenset()) is False

    fake_dists = [
        _fake_dist("mcp-agy-link", requires=["spdx-hdr", "missing-dep"]),
        _fake_dist("spdx-hdr", license_header="MIT OR Apache-2.0"),
    ]
    with patch.object(importlib_metadata, "distributions", return_value=fake_dists):
        assert cl.check_licenses(include_dev=False) == []
