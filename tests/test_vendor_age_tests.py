"""DE: Prüfschritte vor den age-Upstream-Tests (#478). EN: Checks before the age upstream tests."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import hashlib
from pathlib import Path
import tempfile
import unittest

import vendor_age_tests as runner

URL = "https://static.crates.io/crates/age/age-0.13.0.crate"


class VendorAgeTests(unittest.TestCase):
    def test_pinned_archive_is_accepted_and_any_other_refused(self):
        data = b"archive"
        entry = {"url": URL, "sha256": hashlib.sha256(data).hexdigest()}
        self.assertEqual(runner.verified_archive("age", entry, lambda _: data), data)
        with self.assertRaises(ValueError):
            runner.verified_archive("age", entry, lambda _: data + b"!")

    def test_only_crates_io_archives_are_fetched(self):
        calls = []
        entry = {"url": "https://example.org/age.crate", "sha256": "0" * 64}
        with self.assertRaises(ValueError):
            runner.verified_archive("age", entry, calls.append)
        self.assertEqual(calls, [])

    def test_any_vendored_difference_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            original, vendored = Path(tmp, "o"), Path(tmp, "v")
            for root in (original, vendored):
                (root / "src").mkdir(parents=True)
                (root / "src" / "lib.rs").write_text("fn a() {}\n")
            self.assertEqual(runner.differences(original, vendored), [])
            (vendored / "src" / "lib.rs").write_text("fn a() {} // changed\n")
            (vendored / "extra.rs").write_text("\n")
            self.assertEqual(runner.differences(original, vendored), ["extra.rs", "src/lib.rs"])

    def test_strip_removes_only_test_modules(self):
        import age_strip_tests
        source = (
            'pub fn keep() -> &\'static str { "}{" }\n\n'
            '#[cfg(test)]\n#[allow(deprecated)]\nmod tests {\n    const K: &str = "}";\n'
            '    #[test]\n    fn t() { let _ = r#"{"#; let _ = \'}\'; }\n}\n'
            '#[cfg(test)]\nmod tagged_tests;\n'
            'pub fn also_kept() {}\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "lib.rs")
            path.write_text(source)
            self.assertEqual(age_strip_tests.strip(path), ["tests", "tagged_tests"])
            stripped = path.read_text()
        self.assertIn('pub fn keep() -> &\'static str { "}{" }', stripped)
        self.assertIn("pub fn also_kept() {}", stripped)
        self.assertNotIn("cfg(test)", stripped)
        self.assertNotIn("const K", stripped)

    def test_every_archive_has_a_patch(self):
        import json
        archives = json.loads((runner.VENDOR / "upstream-archives.json").read_text())
        for name in archives:
            with self.subTest(name=name):
                self.assertTrue((runner.PATCHES / f"{name}.patch").is_file())
                self.assertTrue((runner.VENDOR / name).is_dir())


if __name__ == "__main__":
    unittest.main()
