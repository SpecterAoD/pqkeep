"""The vendor check refuses everything that is not listed."""
import script_path  # noqa: F401  (makes scripts/ importable)
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import check_vendor


class CheckVendorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "patches").mkdir()
        (self.root / "demo-1.0.0").mkdir()
        (self.root / "demo-1.0.0" / "lib.rs").write_bytes(b"x")
        row = {"path": "lib.rs", "sha256": hashlib.sha256(b"x").hexdigest()}
        (self.root / "upstream-sha256.json").write_text(json.dumps({"demo-1.0.0": [row]}))
        (self.root / "patches-sha256.json").write_text("{}")

    def test_listed_files_pass(self):
        check_vendor.verify(self.root)

    def test_changed_file_is_refused(self):
        (self.root / "demo-1.0.0" / "lib.rs").write_bytes(b"y")
        with self.assertRaisesRegex(ValueError, "provider files differ"):
            check_vendor.verify(self.root)

    def test_unlisted_package_is_refused(self):
        (self.root / "other-1.0.0").mkdir()
        with self.assertRaisesRegex(ValueError, "unknown providers"):
            check_vendor.verify(self.root)

    def test_symlink_is_refused(self):
        file = self.root / "demo-1.0.0" / "lib.rs"
        file.rename(self.root / "elsewhere.rs")
        file.symlink_to(self.root / "elsewhere.rs")
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            check_vendor.verify(self.root)


if __name__ == "__main__":
    unittest.main()
