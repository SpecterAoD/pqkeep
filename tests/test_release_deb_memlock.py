#!/usr/bin/env python3
"""DE: Memlock-Vorlagen (#480): ausreichender Wert, in Archiv und Debian-Paket, nie automatisch aktiv.
EN: Memlock templates (#480): sufficient value, in archive and Debian package, never activated automatically."""

import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
from pathlib import Path
import re
import unittest

import release_deb_check as check
from release_package import EXTRA_FILES

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024
# DE: Profil hardened (1 GiB Argon2id) plus Reserve für memfd_secret mehrerer Vorgänge.
# EN: Profile hardened (1 GiB Argon2id) plus headroom for memfd_secret of several operations.
NEEDED = (1024 + 128) * MIB
NAMES = ("memlock-limits.conf", "memlock-systemd.conf")


def settings(name: str) -> list[str]:
    """DE: Wirksame Zeilen ohne Kommentare. EN: Effective lines without comments."""
    lines = (ROOT / "packaging/linux" / name).read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.strip() and not line.startswith("#")]


class MemlockTemplates(unittest.TestCase):
    def test_limits_template_covers_the_largest_profile_for_one_group_only(self):
        (line,) = settings(NAMES[0])
        domain, kind, item, kib = line.split()
        self.assertEqual((domain, kind, item), ("@pqkeep", "-", "memlock"))
        self.assertGreaterEqual(int(kib) * 1024, NEEDED)

    def test_systemd_template_only_raises_the_memlock_limit(self):
        section, value = settings(NAMES[1])
        self.assertEqual(section, "[Service]")
        mib = re.fullmatch(r"LimitMEMLOCK=(\d+)M", value)
        self.assertIsNotNone(mib, value)
        self.assertGreaterEqual(int(mib[1]) * MIB, NEEDED)

    def test_templates_ship_as_documentation_and_are_never_active(self):
        shipped = dict(EXTRA_FILES)
        for name in NAMES:
            self.assertEqual(shipped.get(name), f"packaging/linux/{name}")
            self.assertIn(check.DOC + name, check.REQUIRED)
        self.assertFalse([n for n in check.REQUIRED if n.startswith(("etc/", "usr/lib/systemd"))])


if __name__ == "__main__":
    unittest.main()
