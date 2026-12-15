"""DE: Nicht unterstützte Betriebssysteme und Architekturen müssen den Bau verweigern (SPEC 8a Regel 1, #404):
Bibliothek, beide Binärdateien und die Plattform-Crate. Fehlt ein rustup-Ziel, scheitert der Test, statt
übersprungen zu werden.
EN: Unsupported operating systems and architectures must refuse to build (SPEC 8a rule 1, #404): the library,
both binaries and the platform crate. If a rustup target is missing, the test fails instead of being skipped."""

import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FOREIGN_OS = 'x86_64-unknown-freebsd'
FOREIGN_ARCH = 'riscv64gc-unknown-linux-gnu'
# DE: Windows nur auf x86_64 (SPEC 8a Regel 1). EN: Windows on x86_64 only (SPEC 8a rule 1).
WINDOWS_ARM = 'aarch64-pc-windows-msvc'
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
        for target in (FOREIGN_OS, FOREIGN_ARCH, WINDOWS_ARM):
            if target not in installed:
                raise AssertionError(f'rustup target add {target}')

    def assert_refused(self, result, message, what):
        self.assertNotEqual(result.returncode, 0, f'{what} built for an unsupported target')
        self.assertIn(message, result.stderr, result.stderr[-2000:])

    def test_library_and_binaries_refuse_a_foreign_os(self):
        for args in (['-p', 'pqkeep', '--lib'], ['-p', 'pqkeep', '--bin', 'pqkeep'],
                     ['-p', 'pqkeep', '--bin', 'pqkeepw']):
            with self.subTest(args=args):
                self.assert_refused(check(FOREIGN_OS, *args), OS_MESSAGE, ' '.join(args))

    def test_platform_crate_refuses_a_foreign_os(self):
        for args in (['-p', 'pqkeep-platform'], ['-p', 'pqkeep-platform', '--all-features']):
            with self.subTest(args=args):
                self.assert_refused(check(FOREIGN_OS, *args), OS_MESSAGE, ' '.join(args))

    def test_platform_crate_refuses_a_foreign_architecture(self):
        # DE: Ohne Features, damit kein C-Teil (psm) vor der Sperre scheitert.
        # EN: Without features so that no C part (psm) fails before the refusal.
        for target in (FOREIGN_ARCH, WINDOWS_ARM):
            with self.subTest(target=target):
                self.assert_refused(check(target, '-p', 'pqkeep-platform'), ARCH_MESSAGE, target)


if __name__ == '__main__':
    unittest.main()
