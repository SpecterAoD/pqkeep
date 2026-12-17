#!/usr/bin/env python3
"""Run one patched crate against the complete, pinned upstream test tree."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"
REVISIONS = Path(__file__).with_name("vendor_upstream_revisions.json")


def run(*args: str, cwd: Path) -> None:
    subprocess.run(args, cwd=cwd, check=True)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def toml_value(value: object) -> str:
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{json.dumps(k)} = {toml_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"Unsupported TOML value: {type(value)}")


def manifest_with_upstream_tests(vendored: str, upstream: str, workspace: str) -> str:
    patched = tomllib.loads(vendored)
    original = tomllib.loads(upstream)
    workspace_deps = tomllib.loads(workspace).get("workspace", {}).get("dependencies", {})
    result = vendored
    for flag in ("autolib", "autobins", "autotests", "autobenches", "autoexamples"):
        result = re.sub(rf"(?m)^{flag} = false$", f"{flag} = true", result)
    result = re.sub(r"(?m)^build = false\n", "", result)
    for name, value in original.get("dev-dependencies", {}).items():
        if name not in patched.get("dev-dependencies", {}):
            if isinstance(value, dict) and value.get("workspace"):
                base = workspace_deps[name]
                value = {"version": base} if isinstance(base, str) else dict(base)
                value.update(
                    {key: item for key, item in original["dev-dependencies"][name].items() if key != "workspace"}
                )
            if isinstance(value, dict) and "path" in value and name in patched.get("dependencies", {}):
                regular = patched["dependencies"][name]
                if isinstance(regular, dict) and "path" not in regular:
                    # Cargo requires the test and regular dependency to use one source.
                    value = {**value, "version": regular["version"]}
                    del value["path"]
            result += f"\n[dev-dependencies.{json.dumps(name)}]\n"
            if isinstance(value, str):
                result += f"version = {toml_value(value)}\n"
            else:
                for key, item in value.items():
                    result += f"{key} = {toml_value(item)}\n"
    for target in ("test", "bench", "example"):
        existing = {item["name"] for item in patched.get(target, [])}
        for item in original.get(target, []):
            if item["name"] not in existing:
                result += f"\n[[{target}]]\n"
                for key, value in item.items():
                    result += f"{key} = {toml_value(value)}\n"
    if "workspace" not in patched:
        result += "\n[workspace]\n"
    tomllib.loads(result)
    return result


def prepare(stage: Path, name: str, revisions: dict, original: dict, patched: dict) -> Path:
    info = revisions[name]
    checkout = stage / "upstream" / name
    repository = checkout / "repository"
    marker = checkout / "prepared"
    if not checkout.exists():
        checkout.mkdir(parents=True)
        repository.mkdir()
        run("git", "init", "-q", cwd=repository)
        run("git", "remote", "add", "origin", info["repository"], cwd=repository)
        run("git", "fetch", "--depth", "1", "origin", info["commit"], cwd=repository)
        run("git", "switch", "--detach", "FETCH_HEAD", cwd=repository)
    elif marker.exists():
        raise ValueError(f"Upstream test directory already prepared: {checkout}")
    commit = subprocess.check_output(("git", "rev-parse", "HEAD"), cwd=repository, text=True).strip()
    if commit != info["commit"]:
        raise ValueError(f"Unexpected upstream commit: {name}: {commit}")
    run("git", "submodule", "update", "--init", "--recursive", "--depth", "1", cwd=repository)

    source = repository / info["path"]
    upstream_manifest = (source / "Cargo.toml").read_text()
    workspace_manifest = (repository / "Cargo.toml").read_text()
    for row in original[name]:
        # Cargo generates these files or rewrites manifests when publishing.
        if row["path"] in ("Cargo.toml", "Cargo.toml.orig", ".cargo_vcs_info.json"):
            continue
        file = source / row["path"]
        if not file.is_file() or digest(file) != row["sha256"]:
            raise ValueError(f"Upstream source differs: {name}/{row['path']}")

    # Keep upstream's original directory layout for path dependencies and fixtures.
    for package in stage.iterdir():
        if package.is_dir() and (package / "Cargo.toml").is_file() and package.name != name:
            (source.parent / package.name).symlink_to(package, target_is_directory=True)

    for row in patched[name]:
        if row["path"] == "Cargo.toml":
            continue
        data = (VENDOR / name / row["path"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError(f"Unreviewed patch differs: {name}/{row['path']}")
        destination = source / row["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
    manifest = manifest_with_upstream_tests(
        (stage / name / "Cargo.toml").read_text(),
        upstream_manifest,
        workspace_manifest,
    )
    (source / "Cargo.toml").write_text(manifest)
    if source != repository and (repository / "Cargo.lock").is_file():
        shutil.copy2(repository / "Cargo.lock", source / "Cargo.lock")
    marker.write_text(info["commit"] + "\n")
    return source


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path, help="directory made by stage_vendor_upstream.py")
    parser.add_argument("package", help="vendored crate name with version")
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    stage = args.stage.resolve()
    revisions = json.loads(REVISIONS.read_text())
    original = json.loads((VENDOR / "upstream-sha256.json").read_text())
    patched = json.loads((VENDOR / "patches-sha256.json").read_text())
    if set(revisions) != set(original):
        raise ValueError("Pinned upstream revisions do not cover every vendor package")
    if set(patched) != set(original):
        raise ValueError("Pinned upstream patches do not cover every vendor package")
    if args.package not in original:
        parser.error(f"Unknown vendor package: {args.package}")
    target = prepare(stage, args.package, revisions, original, patched)
    print(f"Prepared full upstream tests at {target}", flush=True)
    if not args.prepare_only:
        features = revisions[args.package].get("test_args", ["--all-features"])
        run("cargo", "test", "--manifest-path", str(target / "Cargo.toml"), *features, "--no-fail-fast", cwd=target)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Upstream test failed: {error}", file=sys.stderr)
        sys.exit(1)
