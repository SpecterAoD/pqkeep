#!/usr/bin/env python3
"""DE: Tests der Paketauswahl für die Lizenzdatei des Debian-Pakets (gleiche Crate-Version aus
zwei Quellen, z. B. Vendor-Kopie und crates.io). EN: Tests of the package selection for the
Debian license file (same crate version from two sources, e.g. vendored copy and crates.io).
Aufruf / usage: python3 -m unittest discover -s tests -p 'test_release_deb*.py'"""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
from pathlib import Path
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
