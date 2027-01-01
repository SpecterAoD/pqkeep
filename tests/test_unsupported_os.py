"""Unsupported operating systems and architectures must refuse to build (SPEC 8a rule 1, #404): library,
binary and platform crate. If a rustup target is missing, the test fails instead of being skipped."""

import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOREIGN_OS = 'x86_64-unknown-freebsd'
FOREIGN_ARCH = 'riscv64gc-unknown-linux-gnu'
WINDOWS = 'x86_64-pc-windows-msvc'
# Nothing was tested there, so `secretrun` refuses them too.
OTHER_WINDOWS = ('x86_64-pc-windows-gnu', 'aarch64-pc-windows-msvc')
OS_MESSAGE = 'unsupported target OS'
ARCH_MESSAGE = 'unsupported target architecture'


def check(target, *args):
    env = dict(os.environ, CARGO_TERM_COLOR='never')
    return subprocess.run(['cargo', 'check', '--locked', '--target', target, *args], cwd=ROOT,
                          capture_output=True, text=True, check=False, env=env)


class UnsupportedTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        installed = subprocess.run(['rustup', 'target', 'list', '--installed'],
                                   capture_output=True, text=True, check=True).stdout.split()
        for target in (FOREIGN_OS, WINDOWS, *OTHER_WINDOWS, FOREIGN_ARCH):
            if target not in installed:
                raise AssertionError(f'rustup target add {target}')

    def assert_refused(self, result, message, what):
        self.assertNotEqual(result.returncode, 0, f'{what} built for an unsupported target')
        self.assertIn(message, result.stderr, result.stderr[-2000:])

    def test_library_and_binaries_refuse_a_foreign_os(self):
        for target in (FOREIGN_OS, WINDOWS):
            for args in (['-p', 'pqkeep-cli', '--lib'], ['-p', 'pqkeep-cli', '--bin', 'pqkeep']):
                with self.subTest(target=target, args=args):
                    self.assert_refused(check(target, *args), OS_MESSAGE, f'{target} {" ".join(args)}')

    def test_library_crates_refuse_a_foreign_os(self):
        for target in (FOREIGN_OS, WINDOWS):
            for args in (['-p', 'pqkeep-container'], ['-p', 'pqkeep-age'],
                         ['-p', 'pqkeep-openpgp'], ['-p', 'pqkeep']):
                with self.subTest(target=target, args=args):
                    self.assert_refused(check(target, *args), OS_MESSAGE, f'{target} {" ".join(args)}')

    def test_platform_crate_builds_only_on_tested_systems(self):
        for args in (['-p', 'secretrun'], ['-p', 'secretrun', '--all-features']):
            for target in (FOREIGN_OS, *OTHER_WINDOWS):
                with self.subTest(target=target, args=args):
                    self.assert_refused(check(target, *args), OS_MESSAGE, f'{target} {" ".join(args)}')
            with self.subTest(target=WINDOWS, args=args):
                result = check(WINDOWS, *args)
                self.assertEqual(result.returncode, 0, result.stderr[-2000:])

    def test_platform_crate_refuses_a_foreign_architecture(self):
        # The C part (psm) is a dependency of the supported targets only, so it cannot fail before the refusal.
        self.assert_refused(check(FOREIGN_ARCH, '-p', 'secretrun'), ARCH_MESSAGE, FOREIGN_ARCH)

    def test_injected_faults_refuse_a_release_build(self):
        for package in ('pqkeep-container', 'pqkeep-age'):
            result = subprocess.run(['cargo', 'check', '--locked', '--release', '-p', package,
                                     '--features', 'test-support'], cwd=ROOT, capture_output=True, text=True,
                                    check=False, env=dict(os.environ, CARGO_TERM_COLOR='never'))
            with self.subTest(package=package):
                self.assert_refused(result, 'not for release builds', 'test-support in a release build')


if __name__ == '__main__':
    unittest.main()
