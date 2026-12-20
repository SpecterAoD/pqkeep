#!/usr/bin/env python3
"""DE: Vollständige Upstream-Tests der vendorten age-Pakete gegen unsere Patches (#478, Regel 12).
EN: Full upstream test suites of the vendored age packages against our patches (#478, rule 12).

DE: Lädt die crates.io-Archive aus `vendor/upstream-archives.json` (SHA-256 fest), spielt den
    Funktionspatch aus `vendor/patches/issue-478/` ein, prüft, dass dieser Stand nach dem
    Entfernen der Testmodule (`age_strip_tests.py`) Datei für Datei der Vendor-Kopie entspricht, und führt auf dem
    Funktionsstand alle Upstream-Tests samt C2SP-Testkit aus. Testvektoren und Testschlüssel der
    Upstream-Tests gelangen so nie ins Repository.
EN: Downloads the crates.io archives listed in `vendor/upstream-archives.json` (pinned SHA-256),
    applies the functional patch, checks that stripping the test modules (`age_strip_tests.py`) turns it into the vendored copy
    file by file, and runs all upstream tests including the C2SP test kit on the functional tree.
    Upstream test vectors and keys never enter the repository.

Aufruf / usage: python3 scripts/vendor_age_tests.py [--dry-run]
    --dry-run  DE: nur laden, prüfen, patchen und vergleichen / EN: no cargo test run
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

import age_strip_tests

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"
PATCHES = VENDOR / "patches" / "issue-478"
# DE/EN: Upstream-Features für die Testkit-/Vektor-Tests; das Produkt nutzt keines davon.
FEATURES = "armor,async,legacy,scrypt,p256-tag,ssh"
WORKSPACE = """[workspace]
members = ["age-0.13.0", "age-core-0.13.0"]
resolver = "3"

[patch.crates-io]
age-core = { path = "age-core-0.13.0" }
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verified_archive(name: str, entry: dict, fetch=None) -> bytes:
    """DE/EN: Archiv laden und gegen die feste Prüfsumme prüfen / download and verify."""
    if not entry["url"].startswith("https://static.crates.io/crates/"):
        raise ValueError(f"Unerwartete Quelle / unexpected source: {name}")
    data = (fetch or (lambda url: urllib.request.urlopen(url, timeout=60).read()))(entry["url"])
    if sha256(data) != entry["sha256"]:
        raise ValueError(f"Prüfsumme weicht ab / checksum mismatch: {name}")
    return data


def unpack(data: bytes, target: Path) -> None:
    with tempfile.NamedTemporaryFile() as tmp:
        tmp.write(data)
        tmp.flush()
        with tarfile.open(tmp.name, mode="r:gz") as archive:
            archive.extractall(target, filter="data")


def differences(package: Path, vendored: Path) -> list:
    """DE/EN: Vendor-Dateien, die nicht exakt dem gepatchten Original entsprechen / mismatches."""
    wrong = []
    for path in sorted(p for p in vendored.rglob("*") if p.is_file()):
        rel = path.relative_to(vendored)
        other = package / rel
        if not other.is_file() or sha256(other.read_bytes()) != sha256(path.read_bytes()):
            wrong.append(rel.as_posix())
    return wrong


def patch(directory: Path, patch_file: Path) -> None:
    subprocess.run(["patch", "-p1", "-s", "-i", str(patch_file)], cwd=directory, check=True)


def prepare(work: Path, fetch=None) -> None:
    """DE/EN: Laden, prüfen, patchen, vergleichen / download, verify, patch, compare."""
    archives = json.loads((VENDOR / "upstream-archives.json").read_text())
    stripped = work / "stripped"
    stripped.mkdir()
    for name, entry in archives.items():
        unpack(verified_archive(name, entry, fetch), work)
        patch(work, PATCHES / f"{name}.patch")
        # DE: Vendor-Kopie = Funktionsstand ohne Testmodule; getestet wird der Funktionsstand.
        # EN: Vendored copy = functional tree without test modules; the functional tree is tested.
        shutil.copytree(work / name, stripped / name)
        if name.startswith("age-0."):
            age_strip_tests.strip_package(stripped / name)
        wrong = differences(stripped / name, VENDOR / name)
        if wrong:
            raise ValueError(f"{name}: Vendor-Kopie weicht ab / vendored copy differs: {wrong}")
        (work / name / "Cargo.lock").unlink(missing_ok=True)
    for name in archives:
        manifest = work / name / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace("\n[workspace]\n", "\n"))
    (work / "Cargo.toml").write_text(WORKSPACE)


def main(argv: list) -> int:
    dry = "--dry-run" in argv
    with tempfile.TemporaryDirectory(prefix="pqkeep-age-upstream-") as tmp:
        work = Path(tmp)
        prepare(work)
        print("OK: Original + Patch = Vendor-Kopie / original + patch = vendored copy")
        if dry:
            return 0
        runs = [["cargo", "test", "-p", "age", "--features", FEATURES],
                # DE/EN: Doku-Beispiele nutzen scrypt; sie laufen im ersten Lauf mit / doctests need scrypt.
                ["cargo", "test", "-p", "age", "--no-default-features", "--lib", "--tests"],
                ["cargo", "test", "-p", "age-core"]]
        for command in runs:
            subprocess.run(command, cwd=work, check=True)
    print("OK: Upstream-Tests / upstream tests")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
