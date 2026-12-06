"""DE: Nicht unterstützte Architekturen müssen den Bau der Registerlöschung verweigern (SPEC 8a Regel 1, #404).
Fehlt das rustup-Ziel, scheitert der Test, statt übersprungen zu werden.
EN: Unsupported architectures must refuse to build register clearing (SPEC 8a rule 1, #404).
If the rustup target is missing, the test fails instead of being skipped."""

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLEAR_REGS = ROOT / 'platform/pqkeep-platform/src/clear_regs.rs'
TARGET = 'riscv64gc-unknown-linux-gnu'
MESSAGE = 'unsupported target architecture'


class UnsupportedArchTests(unittest.TestCase):
    def test_clear_regs_refuses_riscv64(self):
        installed = subprocess.run(['rustup', 'target', 'list', '--installed'],
                                   capture_output=True, text=True, check=True).stdout.split()
        self.assertIn(TARGET, installed, f'rustup target add {TARGET}')
        with tempfile.TemporaryDirectory() as out:
            result = subprocess.run(['rustc', '--edition', '2024', '--crate-type', 'lib', '--target', TARGET,
                                     str(CLEAR_REGS), '-o', str(Path(out) / 'probe.rlib')],
                                    capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0, 'clear_regs.rs built for an unsupported architecture')
        self.assertIn(MESSAGE, result.stderr, result.stderr)


if __name__ == '__main__':
    unittest.main()
