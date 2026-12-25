"""Tests for scripts/ci_changes.py: when in doubt, the Rust jobs run."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import script_path  # noqa: F401
import ci_changes


class NeedsRustTests(unittest.TestCase):
    def test_text_and_release_files_skip(self):
        paths = ['README.md', 'docs/SPEC.md', '.github/workflows/fuzz.yml', 'packaging/debian/metadata.json',
                 'scripts/release_deb.py', 'tests/test_release_deb.py']
        self.assertFalse(ci_changes.needs_rust('pull_request', paths))

    def test_one_relevant_file_is_enough(self):
        for path in ('crates/secretrun/src/lib.rs', 'crates/secretrun/README.md', 'vendor/x/README.md',
                     'Cargo.lock', 'rust-toolchain.toml', 'deny.toml', 'docs/attack-matrix.json',
                     '.github/workflows/ci.yml', 'scripts/ci_changes.py', 'scripts/ci_locked_exec.py',
                     'tests/test_terminal_secret.py', 'new-file'):
            with self.subTest(path=path):
                self.assertTrue(ci_changes.needs_rust('pull_request', ['README.md', path]))

    def test_other_events_and_empty_lists_run(self):
        self.assertTrue(ci_changes.needs_rust('push', ['README.md']))
        self.assertTrue(ci_changes.needs_rust('', ['README.md']))
        self.assertTrue(ci_changes.needs_rust('pull_request', []))


class RepositoryTests(unittest.TestCase):
    def run_after(self, change):
        """Commits a base, applies `change` and returns the script's output."""
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            env = {'PATH': os.environ['PATH'], 'HOME': name, 'GIT_CONFIG_NOSYSTEM': '1'}

            def git(*args):
                subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', *args],
                               cwd=root, env=env, check=True, capture_output=True)

            git('init', '-q')
            (root / 'code.rs').write_text('fn main() {}\n')
            (root / 'README.md').write_text('text\n')
            git('add', '.')
            git('commit', '-qm', 'base')
            change(root)
            git('add', '-A')
            git('commit', '-qm', 'change')
            return subprocess.run([sys.executable, ci_changes.__file__, 'pull_request'], cwd=root, env=env,
                                  check=True, capture_output=True, text=True).stdout

    def test_text_change_skips(self):
        self.assertEqual(self.run_after(lambda root: (root / 'README.md').write_text('new\n')), 'rust=false\n')

    def test_code_renamed_to_text_runs(self):
        self.assertEqual(self.run_after(lambda root: (root / 'code.rs').rename(root / 'code.md')), 'rust=true\n')


if __name__ == '__main__':
    unittest.main()
