"""DE: Go-age wird nur mit fester Prüfsumme genutzt (#478). EN: Go age only with a pinned checksum."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import hashlib
import unittest

import age_interop_go as interop


class AgeInteropGoTests(unittest.TestCase):
    def test_only_the_pinned_archive_is_accepted(self):
        data = b"age archive"
        self.assertEqual(interop.verified(data, hashlib.sha256(data).hexdigest()), data)
        with self.assertRaises(ValueError):
            interop.verified(data + b"!", hashlib.sha256(data).hexdigest())

    def test_download_is_checked_before_unpacking(self):
        with self.assertRaises(ValueError):
            interop.fetch_age(None, lambda _: b"not the release")

    def test_release_url_and_sizes_cover_chunk_boundaries(self):
        self.assertTrue(interop.AGE_URL.startswith("https://github.com/FiloSottile/age/releases/download/v1.4.0/"))
        for size in (0, 65_535, 65_536, 65_537):
            self.assertIn(size, interop.SIZES)


if __name__ == "__main__":
    unittest.main()
