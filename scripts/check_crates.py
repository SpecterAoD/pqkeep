#!/usr/bin/env python3
"""Checks the boundaries between the crates: dependencies only point downwards, own `unsafe` code lives only in
`secretrun`, and `secretrun` does not mention PQKeep. Usage: `python3 scripts/check_crates.py`."""
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNSAFE = "secretrun"
# Every crate and the crates below it. A new crate needs an entry here.
BELOW = {
    "secretrun": set(),
    "pqkeep-container": {"secretrun"},
    "pqkeep-age": {"pqkeep-container", "secretrun"},
    "pqkeep-openpgp": {"pqkeep-container", "secretrun"},
    "pqkeep": {"pqkeep-openpgp", "pqkeep-container", "secretrun"},
    "pqkeep-cli": {"pqkeep-age", "pqkeep-openpgp", "pqkeep-container", "secretrun"},
}
KINDS = ("dependencies", "dev-dependencies", "build-dependencies")


def dependencies(manifest, shared):
    """Package names of all dependencies, including tests, build scripts, targets, renamed packages and those
    inherited from the table `shared` of the workspace."""
    for table in (manifest, *manifest.get("target", {}).values()):
        for kind in KINDS:
            for name, spec in table.get(kind, {}).items():
                if isinstance(spec, dict) and spec.get("workspace"):
                    spec = shared.get(name, {})
                yield spec.get("package", name) if isinstance(spec, dict) else name


def check_manifest(manifest, shared=None):
    """Violations in one parsed `Cargo.toml`; `shared` is `[workspace.dependencies]`."""
    name = manifest["package"]["name"]
    if name not in BELOW:
        return [f"{name}: unknown crate, add it to BELOW"]
    # A crate may name itself to switch on its own test features.
    wrong = sorted((set(dependencies(manifest, shared or {})) & set(BELOW)) - BELOW[name] - {name})
    errors = [f"{name}: must not depend on {other}" for other in wrong]
    level = manifest.get("lints", {}).get("rust", {}).get("unsafe_code")
    if name != UNSAFE and (level["level"] if isinstance(level, dict) else level) != "forbid":
        errors.append(f'{name}: [lints.rust] needs unsafe_code = "forbid"')
    return errors


def check(root):
    """All violations in the repository at `root`."""
    errors, seen = [], set()
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    for path in sorted((root / "crates").glob("*/Cargo.toml")):
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        seen.add(manifest["package"]["name"])
        errors += check_manifest(manifest, workspace.get("dependencies"))
    errors += [f"{name}: crate not found" for name in sorted(set(BELOW) - seen)]
    for path in sorted((root / "crates" / UNSAFE).rglob("*.rs")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search("pqkeep", line, re.IGNORECASE):
                errors.append(f"{path.relative_to(root)}:{number}: {UNSAFE} must not mention PQKeep")
    return errors


if __name__ == "__main__":
    found = check(ROOT)
    for error in found:
        print(f"ERROR: {error}")
    if found:
        sys.exit(1)
    print("OK: crate boundaries")
