"""Rule tests for scripts/check_test_secrets.py, including the real repository."""
import script_path  # noqa: F401  (makes scripts/ importable)
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from check_test_secrets import KINDS, ROOT, check, check_file

VALUE = "hard-coded passphrase or key"
RED = (
    'const PASS_152: &str = "abc";',
    'let password = String::from("abc");',
    'let seed = [9u8; 32];',
    'let key: [u8; 4] = [1, 2, 3, 4];',
    "static MASTER_SECRET: &[u8] = b\"abc\";",
    f'let api_key = "{"0123" * 8}";',
    'let x: Passphrase = "abc";',
    'let p = Options { length: 3, passphrase: "abc" };',
    'let p = common::passphrase("abc");',
    'let p = Passphrase::new(\n    "abc",\n);',
    'let k = SecretBytes::from_slice(&[7; age_key::SEED_LEN]);',
    'let k = SigningKey::from_bytes(&[7; 32]);',
    'file.unlock(&common::passphrase("abc"));',
    'let r = common::pqkeep(&["encrypt", "a,b"], "abc\\n", dir.path());',
    'let r = run(&args, "abc\\n");',
)
GREEN = (
    'let pass = generator::generate(&options).unwrap();',
    'let key = rng::array::<32>().unwrap();',
    'let mut key = [0u8; 32];',
    'let key = "recipient";',
    'let salt = [1u8; 16];',
    'let r = run(&["validate", "--passphrase-stdin"], &input);',
    'let r = run(&args, &format!("{pass}\\n"));',
    '// let pass = "abc";',
    '/* passphrase("abc") */',
    'let text = "passphrase(\\"abc\\")";',
    'assert!(password == "abc");',
    'let compass = "north";',
)


class RuleTests(unittest.TestCase):
    def check_one(self, source, expected, line=1):
        errors = check_file("a.rs", source)
        self.assertEqual(1, len(errors), (source, errors))
        self.assertTrue(errors[0].startswith(f"a.rs:{line}: {expected}"), errors)

    def test_fixed_values_fail(self):
        for source in RED:
            with self.subTest(source):
                errors = check_file("a.rs", source)
                self.assertEqual(1, len(errors), errors)
                self.assertIn(VALUE, errors[0])

    def test_generated_values_and_other_texts_pass(self):
        for source in GREEN:
            with self.subTest(source):
                self.assertEqual([], check_file("a.rs", source))

    def test_buffers_of_secretrun_pass_only_there(self):
        source = "let bytes = SecretBytes::from_slice(&[1, 2]);"
        self.assertEqual([], check_file("a.rs", source, in_secretrun=True))
        self.check_one(source, VALUE)

    def test_multi_line_texts_keep_the_line_numbers(self):
        for text in ('"first\nsecond"', '"first\\\n  second"', 'r#"first\n"second"\n"#', 'b"\n\n"'):
            source = f'let message = {text};\n// test-secret: kat: a reason that explains it\nlet pass = "abc";'
            with self.subTest(text):
                self.assertEqual([], check_file("a.rs", source))
                self.check_one(f'let message = {text};\nlet pass = "abc";', VALUE, text.count("\n") + 2)
                self.check_one(f"let pass = {text};", VALUE)

    def test_marker_with_reason_passes(self):
        for kind in KINDS:
            marker = f"// test-secret: {kind}: a reason that explains it"
            self.assertEqual([], check_file("a.rs", f'{marker}\nlet pass = "abc";'))
            self.assertEqual([], check_file("a.rs", f'let pass = "abc"; {marker}'))
            self.assertEqual([], check_file("a.rs", f'{marker}\n// More text.\nlet pass = "abc";'))

    def test_marker_without_reason_or_known_kind_fails(self):
        for marker in ("", ":", ": kat", ": kat:", ": kat: short", ": other: a reason that explains it"):
            with self.subTest(marker):
                self.check_one(f'// test-secret{marker}\nlet pass = "abc";', "marker needs a kind")

    def test_marker_covers_one_line_only(self):
        marker = "// test-secret: kat: a reason that explains it\n"
        self.check_one(f'{marker}let pass = "abc";\nlet seed = [1; 32];', VALUE, line=3)

    def test_marker_without_value_fails(self):
        self.check_one("// test-secret: kat: a reason that explains it\nlet a = 1;", "marker without")

    def test_marker_in_a_text_does_not_count(self):
        self.check_one('let pass = "// test-secret: kat: a reason that explains it";', VALUE)


class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        for name in ("crates/one/Cargo.toml", "crates/one/src/lib.rs", "crates/one/src/a_tests.rs",
                     "crates/one/tests/b.rs", "examples/demo/tests/c.rs", "fuzz/fuzz_targets/d.rs"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fn main() {}\n")

    def test_every_test_folder_is_checked(self):
        self.assertEqual([], check(self.root))
        for name in ("crates/one/src/a_tests.rs", "crates/one/tests/b.rs", "examples/demo/tests/c.rs",
                     "fuzz/fuzz_targets/d.rs"):
            path = self.root / name
            path.write_text('let pass = "abc";\n')
            errors = check(self.root)
            self.assertEqual(1, len(errors), errors)
            self.assertTrue(errors[0].startswith(f"{name}:1: {VALUE}"), errors)
            path.write_text("")

    def test_missing_files_fail(self):
        shutil.rmtree(self.root / "crates/one/tests")
        (self.root / "crates/one/src/a_tests.rs").unlink()
        self.assertEqual(["crates/one: no test files found"], check(self.root))
        for folder in ("crates", "examples", "fuzz"):
            shutil.rmtree(self.root / folder)
        self.assertEqual(["crates: no crate found", "examples: no test files found", "fuzz: no test files found"],
                         check(self.root))

    def test_crate_without_tests_must_be_listed(self):
        shutil.copytree(self.root / "crates/one", self.root / "crates/pqkeep")
        self.assertEqual(["crates/pqkeep: has test files; remove it from WITHOUT_TESTS"], check(self.root))
        (self.root / "crates/pqkeep/tests/b.rs").write_text('let pass = "abc";')
        self.assertEqual(2, len(check(self.root)))
        shutil.rmtree(self.root / "crates/pqkeep/tests")
        (self.root / "crates/pqkeep/src/a_tests.rs").unlink()
        self.assertEqual([], check(self.root))

    def test_real_repository_passes_and_a_fixed_value_fails(self):
        for folder in ("crates", "examples", "fuzz"):
            shutil.rmtree(self.root / folder)
            shutil.copytree(ROOT / folder, self.root / folder, ignore=shutil.ignore_patterns("target"))
        shutil.copytree(ROOT / "scripts", self.root / "scripts")
        script = [sys.executable, str(self.root / "scripts/check_test_secrets.py")]
        clean = subprocess.run(script, capture_output=True, text=True, timeout=60)
        self.assertEqual((0, ""), (clean.returncode, clean.stderr), clean.stdout)
        path = self.root / "crates/pqkeep-cli/tests/cli_keys.rs"
        path.write_text(path.read_text() + 'const PASS: &str = "abc";\n')
        broken = subprocess.run(script, capture_output=True, text=True, timeout=60)
        self.assertEqual(1, broken.returncode)
        self.assertIn(f"crates/pqkeep-cli/tests/cli_keys.rs:{len(path.read_text().splitlines())}: {VALUE}", broken.stdout)


if __name__ == "__main__":
    unittest.main()
