#!/usr/bin/env python3
"""Tests for release_package.py and release_smoke.py: archive names, content and reproducibility
(packing twice = bit-identical), refusal of foreign targets, and the smoke test dry run.

Usage: python3 tests/test_release_scripts.py
"""

import script_path  # noqa: F401  (makes scripts/ importable)
import hashlib
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

import release_package as rp  # noqa: E402
import release_smoke as rs  # noqa: E402
import release_sbom as rb  # noqa: E402


def digest(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def pack(binary: str, target: str, out: str) -> str:
    assert rp.main([binary, "1.2.3-beta.1", target, out]) == 0
    return os.path.join(out, rp.archive_name("1.2.3-beta.1", target))


def test_names() -> None:
    assert rp.archive_name("0.1.0", "x86_64-unknown-linux-gnu") == "pqkeep-0.1.0-x86_64-unknown-linux-gnu.tar.gz"
    assert rp.archive_name("0.1.0", "aarch64-unknown-linux-gnu") == "pqkeep-0.1.0-aarch64-unknown-linux-gnu.tar.gz"
    for foreign in ("x86_64-pc-windows-msvc", "x86_64-apple-darwin"):
        try:
            rp.archive_name("0.1.0", foreign)
            raise AssertionError(f"foreign target accepted: {foreign}")
        except ValueError:
            pass
        assert rp.main(["pqkeep", "0.1.0", foreign, "out", "--dry-run"]) == 2


def test_reproducible_and_content() -> None:
    os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
    with tempfile.TemporaryDirectory() as tmp:
        for target, exe in [("x86_64-unknown-linux-gnu", "pqkeep"),
                            ("aarch64-unknown-linux-gnu", "pqkeep")]:
            binary = os.path.join(tmp, exe)
            with open(binary, "wb") as f:
                f.write(b"\x7fELF fake binary")
            a = pack(binary, target, os.path.join(tmp, "a"))
            b = pack(binary, target, os.path.join(tmp, "b"))
            assert digest(a) == digest(b), f"not reproducible: {target}"
            prefix = f"pqkeep-1.2.3-beta.1-{target}/"
            with tarfile.open(a) as t:
                names = t.getnames()
                assert all(m.uid == 0 and m.mtime == 1700000000 for m in t.getmembers())
                assert t.extractfile(prefix + exe).read() == Path(binary).read_bytes()
            expected = [exe, "LICENSE", "NOTICE", "README.md", "LICENSES-wordlists.md",
                        "memlock-limits.conf", "memlock-systemd.conf"]
            assert sorted(names) == sorted(prefix + n for n in expected), names


def test_sbom_completion() -> None:
    import json
    os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "x.cdx.json")
        for _ in range(2):
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"timestamp": "now"}}))
            assert rb.main([str(path), "1.0.0", "t", "abc123"]) == 0
            d = json.loads(path.read_text())
            assert d["serialNumber"].startswith("urn:uuid:") and d["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"
        assert rb.serial("1.0.0", "t", "abc123") == d["serialNumber"]
        assert rb.serial("1.0.0", "t", "abc124") != d["serialNumber"]
        assert rb.serial("1.0.0", "aarch64-unknown-linux-gnu", "abc123") != rb.serial(
            "1.0.0", "x86_64-unknown-linux-gnu", "abc123")
        path.write_text(json.dumps({"spdxVersion": "SPDX-2.3"}))
        try:
            rb.main([str(path), "1.0.0", "t", "abc123"])
            raise AssertionError("SPDX should be rejected")
        except ValueError:
            pass


def test_smoke_dry_run() -> None:
    assert rs.main(["pqkeep", "--dry-run"]) == 0
    assert rs.main([]) == 2


def load_tests(_loader, _tests, _pattern) -> unittest.TestSuite:
    """`unittest discover` finds only classes; without this it skips the functions here."""
    tests = [test for name, test in globals().items() if name.startswith("test_")]
    return unittest.TestSuite(map(unittest.FunctionTestCase, tests))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("all tests passed")
