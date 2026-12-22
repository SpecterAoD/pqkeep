#!/usr/bin/env python3
"""DE: Tests der Paketauswahl für die Lizenzdatei des Debian-Pakets (gleiche Crate-Version aus
zwei Quellen, z. B. Vendor-Kopie und crates.io). EN: Tests of the package selection for the
Debian license file (same crate version from two sources, e.g. vendored copy and crates.io).
Aufruf / usage: python3 -m unittest discover -s tests -p 'test_release_deb*.py'"""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release_deb_licenses as licenses
from release_deb_licenses import select_packages


def package(root: Path, name: str, version: str, source: str, license_text: str,
            expression: str = "MIT OR Apache-2.0") -> dict:
    directory = root / f"{name}-{version}-{source}"
    directory.mkdir()
    (directory / "LICENSE-MIT").write_text(license_text, encoding="utf-8")
    return {"name": name, "version": version, "license": expression, "source": source,
            "manifest_path": str(directory / "Cargo.toml"), "id": f"{name} {version} {source}"}


class SelectPackagesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.selected = {("pqkeep", "v0.1.0"), ("base64ct", "v1.8.3"), ("zeroize", "v1.9.2")}

    def tearDown(self):
        self.tmp.cleanup()

    def test_same_version_from_two_sources_is_listed_once(self):
        packages = [
            package(self.root, "base64ct", "1.8.3", "vendor", "MIT terms"),
            package(self.root, "base64ct", "1.8.3", "registry", "MIT terms"),
            package(self.root, "zeroize", "1.9.2", "registry", "MIT terms"),
        ]
        chosen = select_packages(packages, self.selected)
        self.assertEqual(sorted(p["name"] for p in chosen), ["base64ct", "zeroize"])
        self.assertEqual(chosen[0]["source"], "vendor")

    def test_same_version_with_other_license_fails_closed(self):
        packages = [
            package(self.root, "base64ct", "1.8.3", "vendor", "MIT terms"),
            package(self.root, "base64ct", "1.8.3", "registry", "changed terms"),
            package(self.root, "zeroize", "1.9.2", "registry", "MIT terms"),
        ]
        with self.assertRaises(ValueError):
            select_packages(packages, self.selected)
        packages[1] = package(self.root, "base64ct", "1.8.3", "other", "MIT terms", "MIT")
        with self.assertRaises(ValueError):
            select_packages(packages, self.selected)

    def test_missing_package_still_fails(self):
        packages = [package(self.root, "base64ct", "1.8.3", "vendor", "MIT terms")]
        with self.assertRaises(ValueError):
            select_packages(packages, self.selected)


class MissingLicenseTextTest(unittest.TestCase):
    """DE: Lizenztexte in `LICENSES/` (REUSE) und Ersatztexte für Crates ohne Lizenzdatei.
    EN: License texts in `LICENSES/` (REUSE) and supplied texts for crates without a license file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.crate = self.root / "crate"
        self.crate.mkdir()
        self.supplied = self.root / "supplied"
        patcher = patch.object(licenses, "SUPPLIED", self.supplied)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.package = {"name": "example", "version": "1.0.0", "license": "MIT",
                        "source": "registry", "manifest_path": str(self.crate / "Cargo.toml")}

    def write(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_reuse_directory_counts_as_license_files(self):
        self.write(self.crate / "LICENSES/MIT.txt", "Copyright 2026 Reuse")
        stanza, record = licenses.crate_notice(self.package)
        self.assertEqual(list(record["license_files"]), ["LICENSES/MIT.txt"])
        self.assertIn("Copyright 2026 Reuse", stanza)

    def test_supplied_text_only_for_the_exact_version(self):
        self.write(self.supplied / "example-1.0.1/LICENSE", "Copyright 2026 Other")
        with self.assertRaises(ValueError):
            licenses.crate_notice(self.package)
        self.write(self.supplied / "example-1.0.0/LICENSE", "Copyright 2026 Supplied")
        stanza, record = licenses.crate_notice(self.package)
        self.assertEqual(list(record["license_files"]), ["LICENSE"])
        self.assertIn("Copyright 2026 Supplied", stanza)

    def test_own_license_files_take_precedence(self):
        self.write(self.supplied / "example-1.0.0/LICENSE", "Copyright 2026 Supplied")
        self.write(self.crate / "LICENSE", "Copyright 2026 Own")
        self.assertIn("Copyright 2026 Own", licenses.crate_notice(self.package)[0])

    def test_a_symlinked_license_is_not_hidden_by_the_supplied_text(self):
        self.write(self.supplied / "example-1.0.0/LICENSE", "Copyright 2026 Supplied")
        (self.crate / "LICENSE").symlink_to("missing")
        with self.assertRaises(ValueError):
            licenses.crate_notice(self.package)

    def test_every_supplied_crate_is_in_the_lockfile(self):
        root = Path(licenses.__file__).resolve().parents[1]
        lock = (root / "Cargo.lock").read_text(encoding="utf-8")
        supplied = [p for p in (root / "packaging/licenses").iterdir() if p.is_dir()]
        self.assertTrue(supplied)
        for directory in supplied:
            name, version = directory.name.rsplit("-", 1)
            self.assertIn(f'name = "{name}"\nversion = "{version}"\n', lock)


if __name__ == "__main__":
    unittest.main()
