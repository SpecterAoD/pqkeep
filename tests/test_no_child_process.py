"""PQKeep starts no other programs (#147): a child process could inherit secrets. Checks the source text of all crates."""
import re
import unittest
from pathlib import Path

CRATES = Path(__file__).resolve().parents[1] / "crates"
START = re.compile(r"process::(?:\{[^}]*\b)?Command\b|\b(?:v?fork|execv\w*|posix_spawnp?|popen)\(|\blibc::(?:exec\w*|system)\(")


def is_test(path):
    return path.name.endswith("_tests.rs") or "test_support" in path.parts or path.name == "test_support.rs"


class NoChildProcess(unittest.TestCase):
    def test_production_code_starts_no_process(self):
        files = [path for path in CRATES.glob("*/src/**/*.rs") if not is_test(path)]
        self.assertGreater(len(files), 50)
        self.assertEqual([str(path) for path in files if START.search(path.read_text(encoding="utf-8"))], [])

    def test_control_the_pattern_finds_the_calls_in_tests(self):
        found = {path.name for path in CRATES.glob("*/tests/*.rs") if START.search(path.read_text(encoding="utf-8"))}
        self.assertLessEqual({"process_boundaries.rs", "hardening_cli_gate.rs", "process_capability.rs"}, found)


if __name__ == "__main__":
    unittest.main()
