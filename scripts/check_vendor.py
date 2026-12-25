#!/usr/bin/env python3
"""Verify pinned provider origin and exactly the reviewed patches."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "vendor"


def verify(root=ROOT):
    """No unknown or missing provider files."""
    original = json.loads((root / "upstream-sha256.json").read_text())
    patched = json.loads((root / "patches-sha256.json").read_text())
    links = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_symlink()]
    if links:
        raise ValueError(f"symbolic link: {links}")
    for package, files in original.items():
        expected = {row["path"]: row["sha256"] for row in files}
        expected.update({row["path"]: row["sha256"] for row in patched.get(package, [])})
        actual = {p.relative_to(root / package).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in (root / package).rglob("*") if p.is_file()}
        if actual != expected:
            raise ValueError(f"provider files differ: {package}")
    present = {p.name for p in root.iterdir() if p.is_dir()} - {"patches"}
    if (set(patched) | present) - set(original):
        raise ValueError("unknown providers")


if __name__ == "__main__":
    verify()
    print("OK: provider provenance and patches")
