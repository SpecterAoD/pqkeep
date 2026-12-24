#!/usr/bin/env python3
"""Verify pinned provider origin and exactly the reviewed patches."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "vendor"


def verify():
    """No unknown or missing provider files."""
    original = json.loads((ROOT / "upstream-sha256.json").read_text())
    patched = json.loads((ROOT / "patches-sha256.json").read_text())
    for package, files in original.items():
        expected = {row["path"]: row["sha256"] for row in files}
        expected.update({row["path"]: row["sha256"] for row in patched.get(package, [])})
        actual = {p.relative_to(ROOT / package).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in (ROOT / package).rglob("*") if p.is_file()}
        if actual != expected:
            raise ValueError(f"Providerdateien abweichend / provider files differ: {package}")
    if set(patched) - set(original):
        raise ValueError("Unbekannte Provider / unknown providers")


if __name__ == "__main__":
    verify()
    print("OK: Provider-Herkunft und Patches / provider provenance and patches")
