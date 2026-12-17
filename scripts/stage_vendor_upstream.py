#!/usr/bin/env python3
"""Stage pinned upstream crates with pqkeep's patches and their original tests."""

import hashlib
import json
import re
import sys
import tarfile
import tomllib
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"
PINS = Path(__file__).with_name("vendor_upstream_archives.json")
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_UNPACKED = 64 * 1024 * 1024


def safe_path(root: Path, relative: str) -> Path:
    parsed = PurePosixPath(relative)
    parts = parsed.parts
    if parsed.is_absolute() or "\\" in relative or not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Unsafe vendor path: {relative}")
    return root.joinpath(*parts)


def archive_bytes(name: str, expected: str) -> bytes:
    cache = Path.home() / ".cargo" / "registry" / "cache"
    paths = sorted(cache.glob(f"*/{name}.crate"))
    if paths:
        data = paths[0].read_bytes()
    else:
        crate, version = name.rsplit("-", 1)
        url = f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate"
        with urllib.request.urlopen(url, timeout=30) as response:
            data = response.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Upstream archive size/hash mismatch: {name}")
    return data


def unpack(data: bytes, name: str, destination: Path) -> None:
    import io

    seen = set()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if not parts or parts[0] != name or ".." in parts or "\\" in member.name or member.name in seen:
                raise ValueError(f"Unsafe upstream archive entry: {member.name}")
            seen.add(member.name)
            path = destination.joinpath(*parts)
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                total += member.size
                if total > MAX_UNPACKED:
                    raise ValueError(f"Upstream archive too large: {name}")
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, path.open("xb") as target:
                    target.write(source.read())
            else:
                raise ValueError(f"Unsupported upstream archive entry: {member.name}")


def verify_and_overlay(name: str, original: list, patched: list, destination: Path) -> str:
    package_dir = destination / name
    for row in original:
        path = safe_path(package_dir, row["path"])
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError(f"Upstream source differs: {name}/{row['path']}")
    for row in patched:
        source = safe_path(VENDOR / name, row["path"])
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError(f"Unreviewed patch differs: {name}/{row['path']}")
        target = safe_path(package_dir, row["path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    manifest = tomllib.loads((package_dir / "Cargo.toml").read_text())
    return manifest["package"]["name"]


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: stage_vendor_upstream.py NEW_DIRECTORY")
    destination = Path(sys.argv[1]).resolve()
    if destination.exists() or not destination.parent.is_dir():
        raise SystemExit("Stage directory must be new with an existing parent")
    pins = json.loads(PINS.read_text())
    original = json.loads((VENDOR / "upstream-sha256.json").read_text())
    patched = json.loads((VENDOR / "patches-sha256.json").read_text())
    if set(pins) != set(original) or set(patched) != set(original):
        raise SystemExit("Vendor package lists differ")
    destination.mkdir()
    packages = []
    for name in original:
        if not re.fullmatch(r"[a-zA-Z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+", name):
            raise ValueError(f"Invalid package name: {name}")
        unpack(archive_bytes(name, pins[name]), name, destination)
        packages.append((verify_and_overlay(name, original[name], patched[name], destination), name))
        print(f"Staged {name}", flush=True)
    lines = ['[workspace]', 'resolver = "3"', 'members = [']
    lines.extend(f'  "{directory}",' for _, directory in packages)
    lines.extend([']', '', '[patch.crates-io]'])
    lines.extend(f'{name} = {{ path = "{directory}" }}' for name, directory in packages)
    (destination / "Cargo.toml").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
