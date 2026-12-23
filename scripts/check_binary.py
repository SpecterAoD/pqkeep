#!/usr/bin/env python3
"""Checks hardening features of a built Linux binary (ELF, via `readelf`): PIE, full RELRO
(GNU_RELRO + BIND_NOW), non-executable stack. Exit 1 if a feature is missing or the file is no ELF.

Usage:  python3 scripts/check_binary.py <binary> [--dry-run]
    --dry-run  only show features, always exit 0 for an ELF file
"""

import os
import subprocess
import sys

def elf_features(dynamic: str, headers: str, file_header: str) -> dict:
    """DE/EN: Merkmale aus `readelf -d`, `-lW` und `-h` / features from readelf output."""
    stack = [line for line in headers.splitlines() if "GNU_STACK" in line]
    return {
        "PIE": "DYN" in file_header and "PIE" in dynamic,
        "RELRO": "GNU_RELRO" in headers,
        "BIND_NOW (Full RELRO)": "BIND_NOW" in dynamic or " NOW" in dynamic,
        "NX stack": bool(stack) and "RWE" not in stack[0],
    }


def readelf(path: str, flag: str) -> str:
    env = dict(os.environ, LC_ALL="C")
    return subprocess.run(["readelf", flag, path], capture_output=True, text=True,
                          check=True, env=env).stdout


def main(argv: list) -> int:
    args = [a for a in argv if a != "--dry-run"]
    dry_run = len(args) != len(argv)
    if len(args) != 1:
        print(__doc__)
        return 2
    path = args[0]
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic != b"\x7fELF":
        print(f"ERROR: {path}: not an ELF file", file=sys.stderr)
        return 1
    features = elf_features(readelf(path, "-d"), readelf(path, "-lW"), readelf(path, "-h"))
    missing = [name for name, ok in features.items() if not ok]
    for name, ok in features.items():
        print(f"{'OK  ' if ok else 'FEHLT/MISSING'} {name}")
    if missing and not dry_run:
        print(f"FEHLER / ERROR: {path}: {', '.join(missing)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
