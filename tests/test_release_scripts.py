#!/usr/bin/env python3
"""Tests für release_package.py und release_smoke.py / tests for the release scripts.

DE: Prüft Archivnamen, Inhalt und Reproduzierbarkeit (zweimal packen = bitgleich) für tar.gz und
    zip sowie die Trockenlauf-Ausgabe des Rauchtests. Aufruf: python3 tests/test_release_scripts.py
EN: Checks archive names, content and reproducibility (packing twice = bit-identical) for tar.gz
    and zip, and the smoke test dry run. Usage: python3 tests/test_release_scripts.py
"""

import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import hashlib
import os
import sys
import tarfile
import tempfile
import zipfile

import release_package as rp  # noqa: E402
import release_smoke as rs  # noqa: E402
import release_sbom as rb  # noqa: E402
import release_sandbox as rsb  # noqa: E402


def digest(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def pack(binary: str, target: str, out: str) -> str:
    assert rp.main([binary, "1.2.3-beta.1", target, out]) == 0
    return os.path.join(out, rp.archive_name("1.2.3-beta.1", target))


def test_names() -> None:
    assert rp.archive_name("0.1.0", "x86_64-unknown-linux-gnu") == "pqkeep-0.1.0-x86_64-unknown-linux-gnu.tar.gz"
    assert rp.archive_name("0.1.0", "aarch64-unknown-linux-gnu") == "pqkeep-0.1.0-aarch64-unknown-linux-gnu.tar.gz"
    assert rp.archive_name("0.1.0", "x86_64-pc-windows-msvc") == "pqkeep-0.1.0-x86_64-pc-windows-msvc.zip"


def test_reproducible_and_content() -> None:
    os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
    with tempfile.TemporaryDirectory() as tmp:
        for target, exe in [("x86_64-unknown-linux-gnu", "pqkeep"),
                            ("aarch64-unknown-linux-gnu", "pqkeep"),
                            ("x86_64-pc-windows-msvc", "pqkeep.exe")]:
            binary = os.path.join(tmp, exe)
            with open(binary, "wb") as f:
                f.write(b"\x7fELF fake binary")
            extra = ["pqkeepw.exe"] if "windows" in target else []
            for name in extra:
                with open(os.path.join(tmp, name), "wb") as f:
                    f.write(b"MZ fake launcher")
            a = pack(binary, target, os.path.join(tmp, "a"))
            b = pack(binary, target, os.path.join(tmp, "b"))
            assert digest(a) == digest(b), f"nicht reproduzierbar / not reproducible: {target}"
            prefix = f"pqkeep-1.2.3-beta.1-{target}/"
            if a.endswith(".zip"):
                names = zipfile.ZipFile(a).namelist()
            else:
                with tarfile.open(a) as t:
                    names = t.getnames()
                    assert all(m.uid == 0 and m.mtime == 1700000000 for m in t.getmembers())
                    assert t.extractfile(prefix + exe).read() == open(binary, "rb").read()
            expected = [exe, *extra, "LICENSE", "NOTICE", "README.md", "LICENSES-wordlists.md"]
            assert sorted(names) == sorted(prefix + n for n in expected), names


def test_sbom_completion() -> None:
    import json
    os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "x.cdx.json")
        for _ in range(2):
            json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"timestamp": "now"}}, open(path, "w"))
            assert rb.main([path, "1.0.0", "t", "abc123"]) == 0
            d = json.load(open(path))
            assert d["serialNumber"].startswith("urn:uuid:") and d["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"
        assert rb.serial("1.0.0", "t", "abc123") == d["serialNumber"]
        assert rb.serial("1.0.0", "t", "abc124") != d["serialNumber"]
        assert rb.serial("1.0.0", "aarch64-unknown-linux-gnu", "abc123") != rb.serial(
            "1.0.0", "x86_64-unknown-linux-gnu", "abc123")
        json.dump({"spdxVersion": "SPDX-2.3"}, open(path, "w"))
        try:
            rb.main([path, "1.0.0", "t", "abc123"])
            raise AssertionError("SPDX hätte abgelehnt werden müssen / should be rejected")
        except ValueError:
            pass


def test_windows_package_requires_launcher() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        binary = os.path.join(tmp, "pqkeep.exe")
        with open(binary, "wb") as f:
            f.write(b"MZ fake")
        assert rp.main([binary, "1.0.0", "x86_64-pc-windows-msvc", os.path.join(tmp, "out")]) == 2
        assert not os.path.exists(os.path.join(tmp, "out"))


def test_smoke_dry_run() -> None:
    assert rs.main(["pqkeep", "--dry-run"]) == 0
    assert rs.main([]) == 2



def _probe(results: dict):
    """DE/EN: Gefälschter pqkeep-Aufruf: Zusatzargumente → (Exit, stderr) / fake pqkeep call."""
    calls = []

    def call(extra):
        calls.append(tuple(extra))
        return results[tuple(extra)]
    return call, calls


def test_sandbox_full_kernel_runs_with_sandbox() -> None:
    if not sys.platform.startswith("linux"):
        return
    call, calls = _probe({(): (0, "")})
    assert rsb.extra_args(call, "6.12.0") == [] and calls == [()]


def test_sandbox_old_kernel_needs_refusal_then_no_sandbox() -> None:
    if not sys.platform.startswith("linux"):
        return
    refused = (1, "Error: sandbox could not be enabled (diagnosis: --no-sandbox)")
    call, calls = _probe({(): refused, ("--no-sandbox",): (0, "")})
    assert rsb.extra_args(call, "6.8.0-1073-azure") == ["--no-sandbox"]
    assert calls == [(), ("--no-sandbox",)]


def test_sandbox_refusal_on_full_kernel_fails() -> None:
    if not sys.platform.startswith("linux"):
        return
    call, _ = _probe({(): (1, "Error: sandbox could not be enabled")})
    try:
        rsb.extra_args(call, "6.12.3")
    except RuntimeError:
        return
    raise AssertionError("Ablehnung auf 6.12 akzeptiert / refusal on 6.12 accepted")


def test_sandbox_other_error_on_old_kernel_fails() -> None:
    if not sys.platform.startswith("linux"):
        return
    call, _ = _probe({(): (1, "Error: something else")})
    try:
        rsb.extra_args(call, "6.8.0")
    except RuntimeError:
        return
    raise AssertionError("fremder Fehler akzeptiert / foreign error accepted")


def test_sandbox_success_on_old_kernel_fails() -> None:
    if not sys.platform.startswith("linux"):
        return
    call, _ = _probe({(): (0, "")})
    try:
        rsb.extra_args(call, "6.8.0")
    except RuntimeError:
        return
    raise AssertionError("Lauf ohne volles Landlock akzeptiert / run without full Landlock accepted")


def test_full_landlock_threshold() -> None:
    if not sys.platform.startswith("linux"):
        return
    assert rsb.full_landlock("6.12.0") and rsb.full_landlock("7.0.1")
    assert not rsb.full_landlock("6.11.9") and not rsb.full_landlock("5.15.0-1")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("alle Tests bestanden / all tests passed")
