"""Standalone check of `secretrun`: the copy holds the crate only, and a dependency on the workspace fails."""
import script_path  # noqa: F401  (makes scripts/ importable)
from pathlib import Path
import subprocess
import tempfile
import unittest

import secretrun_standalone as standalone


def resolve(target: Path) -> int:
    return subprocess.run(standalone.command(True), cwd=target, check=False,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


class StandaloneTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.target = Path(directory.name)
        standalone.export(self.target)

    def test_copy_holds_the_crate_and_the_lock_file_only(self):
        names = {path.name for path in self.target.iterdir()}
        self.assertLessEqual({"Cargo.toml", "Cargo.lock", "src", "tests"}, names)
        self.assertFalse({"crates", "vendor", "scripts"} & names)

    def test_workspace_inheritance_is_rejected(self):
        self.assertEqual(resolve(self.target), 0)
        manifest = self.target / "Cargo.toml"
        text = manifest.read_text()
        changed = text.replace('trybuild = "=1.0.128"', "trybuild.workspace = true")
        self.assertNotEqual(changed, text)
        manifest.write_text(changed)
        self.assertNotEqual(resolve(self.target), 0)

    def test_unknown_arguments_are_refused(self):
        with self.assertRaises(SystemExit):
            standalone.main(["--other"])


if __name__ == "__main__":
    unittest.main()
