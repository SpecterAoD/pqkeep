#!/usr/bin/env python3
"""Create faulty test packages for the lifecycle check; installs nothing.

Derives deliberately unusable packages from a checked candidate (truncated, corrupted,
    unsatisfiable dependency) and builds a foreign package owning `/usr/bin/pqkeep`. All results
    carry test names and are created in a work directory only.
"""

from pathlib import Path
import io
import os
import subprocess
import tarfile

MISSING = "pqkeep-test-missing-dependency"
CONFLICT = "pqkeep-test-conflict"
STUB = b"#!/bin/sh\nexit 97\n"


def root_mtime(package: Path) -> int:
    """Timestamp of the root directory `./` in the data part.

    `dpkg-deb --raw-extract` creates `DEBIAN/` in the root and sets its mtime to "now";
        without restoring it the content differs as soon as a second passes.
    """
    data = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(package)])
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return int(tar.getmember("./").mtime)


def field(package: Path, name: str) -> str:
    """Read one control field without unpacking the package."""
    return subprocess.check_output(["dpkg-deb", "-f", str(package), name], text=True).strip()


def build(tree: Path, package: Path) -> Path:
    """Pack the tree as root:root; the output must not exist yet."""
    if package.exists():
        raise FileExistsError(package)
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(package)],
                   check=True, stdout=subprocess.DEVNULL)
    return package


def damaged(package: Path, work: Path) -> dict[str, Path]:
    """A truncated copy and a copy with one altered byte in the data part."""
    data = package.read_bytes()
    position = len(data) * 3 // 4
    flipped = bytearray(data)
    flipped[position] ^= 0xFF
    result = {"abgeschnitten": work / "pqkeep-test-truncated.deb",
              "verfälscht": work / "pqkeep-test-corrupted.deb"}
    result["abgeschnitten"].write_bytes(data[:len(data) // 2])
    result["verfälscht"].write_bytes(bytes(flipped))
    return result


def missing_dependency(package: Path, work: Path) -> Path:
    """Same content, plus a dependency no archive can satisfy."""
    tree = work / "missing-dependency"
    subprocess.run(["dpkg-deb", "--raw-extract", str(package), str(tree)], check=True)
    control = tree / "DEBIAN/control"
    lines = control.read_text().splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("Depends: "))
    lines[index] += f", {MISSING} (>= 1)"
    control.write_text("\n".join(lines) + "\n")
    mtime = root_mtime(package)
    os.utime(tree, (mtime, mtime))
    return build(tree, work / "pqkeep-test-missing-dependency.deb")


def conflicting(work: Path) -> Path:
    """Foreign package that already owns `/usr/bin/pqkeep`."""
    tree = work / "conflict"
    binary = tree / "usr/bin/pqkeep"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(STUB)
    (tree / "DEBIAN").mkdir()
    (tree / "DEBIAN/control").write_text(
        f"Package: {CONFLICT}\nVersion: 1\nArchitecture: all\n"
        "Maintainer: PQKeep test fixture <fixture@pqkeep.invalid>\n"
        "Description: PQKeep lifecycle test fixture, never published\n")
    for path in (tree, *tree.rglob("*")):
        path.chmod(0o755 if path.is_dir() or path == binary else 0o644)
    return build(tree, work / "pqkeep-test-conflict.deb")
