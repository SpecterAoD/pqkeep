#!/usr/bin/env python3
"""Builds and tests `secretrun` without the rest of the repository.

Copies the committed crate into an empty directory outside the workspace, together with `Cargo.lock` so that the
    dependency versions stay the same, and runs all its tests there. Fails if the crate needs anything from PQKeep.

Usage: python3 scripts/secretrun_standalone.py [--dry-run]
    --dry-run  only copy and resolve the dependencies, no tests
"""
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CRATE = "crates/secretrun"


def export(target: Path, root: Path = ROOT) -> None:
    """Only the committed files of the crate, plus the lock file."""
    data = subprocess.run(["git", "archive", "HEAD:" + CRATE], cwd=root, check=True, stdout=subprocess.PIPE).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(target, filter="data")
    shutil.copy(root / "Cargo.lock", target)


def command(dry_run: bool) -> list[str]:
    """No `--locked`: cargo has to drop the packages of the other crates from the lock file."""
    if dry_run:
        return ["cargo", "metadata", "--format-version=1", "--quiet"]
    # One thread: the tests scan the memory of the whole process.
    return ["cargo", "test", "--all-features", "--", "--test-threads=1"]


def main(arguments: list[str]) -> int:
    if arguments not in ([], ["--dry-run"]):
        raise SystemExit("Usage: secretrun_standalone.py [--dry-run]")
    dry_run = bool(arguments)
    with tempfile.TemporaryDirectory(prefix="secretrun-") as directory:
        target = Path(directory)
        export(target)
        output = subprocess.DEVNULL if dry_run else None
        return subprocess.run(command(dry_run), cwd=target, check=False, stdout=output).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
