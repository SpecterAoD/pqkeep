"""DE: sq-Interop nur mit gepinnter Version, Größen und großer Fall (#479). EN: sq interop pinned, sizes and large case."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import os
from pathlib import Path
import stat
import tempfile
import unittest

import pgp_interop_sq as interop


class PgpInteropSqTests(unittest.TestCase):
    def test_only_the_pinned_sq_version_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "sq"
            fake.write_text("#!/bin/sh\necho 'sq 1.4.0 (sequoia-openpgp 2.0.0)'\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            with self.assertRaises(ValueError):
                interop.sq_binary(str(fake))
            fake.write_text(f"#!/bin/sh\necho 'sq {interop.SQ_VERSION} (sequoia-openpgp 2.5.0)'\n")
            self.assertEqual(interop.sq_binary(str(fake)), str(fake.resolve()))

    def test_sizes_cover_empty_chunk_boundary_and_partial_lengths(self):
        for size in (0, 1, 2 * 1024 * 1024, 8 * 1024 * 1024):
            self.assertIn(size, interop.SIZES)
        self.assertGreater(interop.LARGE, max(interop.SIZES))


if __name__ == "__main__":
    unittest.main()
