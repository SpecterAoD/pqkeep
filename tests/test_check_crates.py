"""Rule tests for scripts/check_crates.py, including the real crates."""
import script_path  # noqa: F401  (makes scripts/ importable)
import shutil
import tempfile
import unittest
from pathlib import Path

from check_crates import ROOT, check, check_manifest

FORBID = {"rust": {"unsafe_code": "forbid"}}


def manifest(name, lints=None, **tables):
    return {"package": {"name": name}, "lints": FORBID if lints is None else lints, **tables}


class CrateBoundaryTests(unittest.TestCase):
    def test_real_crates_pass(self):
        self.assertEqual([], check(ROOT))

    def test_downward_and_own_dependencies_pass(self):
        deps = {"pqkeep-age": {"path": "x"}, "secretrun": "0.1.0", "serde": "1"}
        self.assertEqual([], check_manifest(manifest("pqkeep-cli", dependencies=deps)))
        own = {"pqkeep-container": {"path": ".", "features": ["test-support"]}}
        self.assertEqual([], check_manifest(manifest("pqkeep-container", **{"dev-dependencies": own})))

    def test_upward_and_sideways_dependencies_fail_in_every_table(self):
        wrong = {"pqkeep-openpgp": {"path": "x"}}
        expected = ["pqkeep-age: must not depend on pqkeep-openpgp"]
        for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
            self.assertEqual(expected, check_manifest(manifest("pqkeep-age", **{kind: wrong})))
            target = {'cfg(target_os = "linux")': {kind: wrong}}
            self.assertEqual(expected, check_manifest(manifest("pqkeep-age", target=target)))
        self.assertEqual(["secretrun: must not depend on pqkeep-container"],
                         check_manifest(manifest("secretrun", dependencies={"pqkeep-container": "0.1.0"})))

    def test_renamed_dependency_fails(self):
        deps = {"harmless": {"package": "pqkeep-cli", "path": "x"}}
        self.assertEqual(["pqkeep-container: must not depend on pqkeep-cli"],
                         check_manifest(manifest("pqkeep-container", dependencies=deps)))

    def test_inherited_renamed_dependency_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in (ROOT / "crates").glob("*/Cargo.toml"):
                (root / "crates" / path.parent.name).mkdir(parents=True)
                shutil.copy(path, root / "crates" / path.parent.name / "Cargo.toml")
            (root / "Cargo.toml").write_text(
                '[workspace.dependencies]\nformats = { package = "pqkeep-openpgp", path = "x" }\n', encoding="utf-8")
            with (root / "crates/pqkeep-age/Cargo.toml").open("a", encoding="utf-8") as file:
                file.write("\n[build-dependencies]\nformats = { workspace = true }\n")
            self.assertEqual(["pqkeep-age: must not depend on pqkeep-openpgp"], check(root))

    def test_unsafe_must_be_forbidden_outside_secretrun(self):
        self.assertEqual([], check_manifest(manifest("secretrun", lints={})))
        self.assertEqual([], check_manifest(
            manifest("pqkeep-cli", lints={"rust": {"unsafe_code": {"level": "forbid", "priority": 1}}})))
        for lints in ({}, {"rust": {"unsafe_code": "deny"}}, {"rust": {"unsafe_code": {"level": "warn"}}}):
            self.assertEqual(1, len(check_manifest(manifest("pqkeep-cli", lints=lints))))

    def test_unknown_crate_fails(self):
        self.assertEqual(["other: unknown crate, add it to BELOW"], check_manifest(manifest("other")))

    def test_missing_crate_and_mention_of_pqkeep_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            for path in (ROOT / "crates").glob("*/Cargo.toml"):
                if path.parent.name != "pqkeep-age":
                    (root / "crates" / path.parent.name).mkdir(parents=True)
                    shutil.copy(path, root / "crates" / path.parent.name / "Cargo.toml")
            (root / "crates/secretrun/src").mkdir()
            (root / "crates/secretrun/src/lib.rs").write_text("//! ok\n// For PQKeep.\n", encoding="utf-8")
            self.assertEqual(["pqkeep-age: crate not found",
                              "crates/secretrun/src/lib.rs:2: secretrun must not mention PQKeep"], check(root))


if __name__ == "__main__":
    unittest.main()
