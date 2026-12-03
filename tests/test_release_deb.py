#!/usr/bin/env python3
"""Negative Paket-/Versions-/Pfadtests; keine Systeminstallation."""

import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import io
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import release_deb as deb
import release_deb_check as check
from release_deb_licenses import apache_reference, crate_notice, license_files
from release_deb_smoke import include_options


def fixture_tar(files: dict) -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.mode = 0o755 if name in ("usr/bin/pqkeep", "postinst") else 0o644
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))
    return data.getvalue()


def fixture_data(binary: bytes, target: str) -> dict:
    data = {name: b"documentation" for name in check.REQUIRED}
    data["usr/bin/pqkeep"] = binary
    license_text = b"MIT terms for a synthetic test fixture"
    inventory = {"target": target, "crates": [
        {"name": "example", "version": "1.0.0", "license_files": {
            "LICENSE": hashlib.sha256(license_text).hexdigest()}}],
        "rust_license_files": {"COPYRIGHT-library.html": hashlib.sha256(b"documentation").hexdigest()}}
    data[check.DOC + "license-inventory.json"] = json.dumps(inventory).encode()
    data[check.DOC + "licenses.tar.gz"] = gzip.compress(fixture_tar({"cargo-licenses/example-1.0.0/LICENSE": license_text}), mtime=0)
    return data


POSTINST = Path(__file__).resolve().parents[1] / "packaging/debian/postinst"


class DebianTests(unittest.TestCase):
    def test_postinst_digest_matches_file(self):
        self.assertEqual(hashlib.sha256(POSTINST.read_bytes()).hexdigest(), check.POSTINST_SHA256)

    def test_container_includes_filtered_parent_directories(self):
        options = include_options({"usr/share/man/de/man1/pqkeep.1.gz": b"manual"})
        self.assertEqual(options[::2], ["-o"] * 6)
        self.assertEqual(options[1::2], ["Dpkg::Options::=--path-include=/" + path for path in
                         ("usr", "usr/share", "usr/share/man", "usr/share/man/de",
                          "usr/share/man/de/man1", "usr/share/man/de/man1/pqkeep.1.gz")])

    def test_apache_reference_preserves_exceptions_and_rejects_changes(self):
        license_text = (Path(__file__).resolve().parents[1] / "LICENSE").read_text()
        result = apache_reference(license_text + "\nAdditional exception retained.\n")
        self.assertIn("/usr/share/common-licenses/Apache-2.0", result)
        self.assertIn("Additional exception retained.", result)
        self.assertNotIn("TERMS AND CONDITIONS FOR USE", result)
        with self.assertRaises(ValueError):
            apache_reference(license_text.replace("perpetual", "temporary", 1))

    def test_package_content_architecture_and_checksums(self):
        for target, arch, machine, other in (("x86_64-unknown-linux-gnu", "amd64", 62, 183),
                                             ("aarch64-unknown-linux-gnu", "arm64", 183, 62)):
            with self.subTest(target=target):
                self.check_package_cases(target, arch, machine, other)

    def check_package_cases(self, target, arch, machine, other):
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", elf, 16, 3, machine)
        for case in ("valid", "missing", "extra", "script", "no-script", "no-libcap", "wrong-elf", "wrong-arch", "bad-md5", "bad-sha", "license", "rust-license", "wrong-inventory"):
            data = fixture_data(bytes(elf), target)
            if case == "wrong-inventory":
                data = fixture_data(bytes(elf), "aarch64-unknown-linux-gnu" if arch == "amd64" else "x86_64-unknown-linux-gnu")
            if case == "license":
                data[check.DOC + "licenses.tar.gz"] = gzip.compress(fixture_tar({}), mtime=0)
            if case == "rust-license":
                data[check.DOC + "rust-licenses/COPYRIGHT-library.html"] = b"changed"
            if case == "missing":
                del data[check.DOC + "copyright"]
            if case == "extra":
                data["etc/cron.d/pqkeep"] = b"unexpected"
            if case == "wrong-elf":
                wrong = bytearray(elf)
                struct.pack_into("<H", wrong, 18, other)
                data["usr/bin/pqkeep"] = bytes(wrong)
            control_arch = ("arm64" if arch == "amd64" else "amd64") if case == "wrong-arch" else arch
            sums = "".join(hashlib.md5(data[n], usedforsecurity=False).hexdigest() + "  " + n + "\n"
                           for n in sorted(data))
            depends = "libc6 (>= 2.34)" + ("" if case == "no-libcap" else ", libcap2-bin")
            controls = {"control": f"Package: pqkeep\nArchitecture: {control_arch}\nDepends: {depends}\n".encode(),
                        "md5sums": b"broken" if case == "bad-md5" else sums.encode(),
                        "postinst": POSTINST.read_bytes()}
            if case == "script":
                controls["postinst"] = b"#!/bin/sh\nexit 0\n"
            if case == "no-script":
                del controls["postinst"]
            expected_sha = "0" * 64 if case == "bad-sha" else hashlib.sha256(elf).hexdigest()
            with self.subTest(arch=arch, case=case), patch.object(check.subprocess, "check_output",
                                                       side_effect=[fixture_tar(controls), fixture_tar(data)]):
                if case == "valid":
                    self.assertEqual(check.check_package(Path("test.deb"), arch, expected_sha), data)
                else:
                    with self.assertRaises(ValueError):
                        check.check_package(Path("test.deb"), arch, expected_sha)

    def test_versions_and_order(self):
        candidate = deb.deb_version("0.1.0-beta.1", "1", 1700000000, "abcdef0")
        self.assertEqual(candidate, "0.1.0~beta.1-1~ci.20231114221320.abcdef0")
        self.assertEqual(deb.deb_version("1.2.3", "2", 1700000000, "abcdef0"),
                         "1.2.3-2~ci.20231114221320.abcdef0")
        for older, newer in [(candidate, "0.1.0~beta.1-1"), ("0.1.0~beta.1-1", "0.1.0-1"),
                             (candidate, deb.deb_version("0.1.0-beta.1", "1", 1700000001, "0000000"))]:
            subprocess.run(["dpkg", "--compare-versions", older, "lt", newer], check=True)

    def test_release_and_successor_versions(self):
        args = ("0.1.0-beta.2", "1", 1700000000, "abcdef0")
        candidate, release = deb.deb_version(*args), deb.deb_version(*args, release=True)
        self.assertEqual(release, "0.1.0~beta.2-1")
        self.assertEqual(deb.deb_version("1.2.3", "2", 0, "abcdef0", release=True), "1.2.3-2")
        successor = deb.deb_version(*args, release=True, successor=True)
        self.assertEqual(successor, "0.1.0~beta.2-1+test1")
        self.assertEqual(deb.deb_version(*args, successor=True), candidate + "+test1")
        for older, newer in [(candidate, release), (release, successor), (successor, "0.1.0-1"),
                             (candidate, candidate + "+test1"), (candidate + "+test1", release),
                             ("0.1.0~beta.1-1", release)]:
            subprocess.run(["dpkg", "--compare-versions", older, "lt", newer], check=True)

    def test_binary_version_output(self):
        base = "0.1.0-beta.3"
        self.assertTrue(deb.binary_version_ok(f"pqkeep {base}", base))
        self.assertTrue(deb.binary_version_ok(f"pqkeep {base}", base, True))
        preview = f"pqkeep {base}+preview.20261123.a1b2c3d"
        self.assertTrue(deb.binary_version_ok(preview, base, True))
        self.assertTrue(deb.binary_version_ok(f"pqkeep {base}+preview", base, True))
        # Ohne ausdrückliche Erlaubnis (Release-Läufe) wird ein Vorschau-Binary abgewiesen.
        self.assertFalse(deb.binary_version_ok(preview, base))
        self.assertFalse(deb.binary_version_ok(preview, base, False))
        for bad in (f"pqkeep {base}+other", f"pqkeep {base}+preview.", f"pqkeep {base}+preview.a b",
                    f"pqkeep 0.1.0+preview.x", f"pqkeep {base}+preview.{'a' * 41}"):
            self.assertFalse(deb.binary_version_ok(bad, base, True), bad)

    def test_invalid_versions(self):
        for version in ("../1", "01.2.3", "1.2", "1.2.3+meta", "1.2.3-beta..1",
                        "1.2.3-01", "1.2.3-", "1.2.3\nPackage: evil", "1:2.3.4"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                deb.deb_version(version, "1", 1700000000, "abcdef0")
        for revision, stamp, sha in [("0", 0, "abcdef0"), ("1", -1, "abcdef0"),
                                      ("1", 0, "../evil"), ("1\n", 0, "abcdef0")]:
            with self.assertRaises(ValueError):
                deb.deb_version("1.2.3", revision, stamp, sha)

    def test_regular_rejects_missing_symlink_and_writable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "binary"
            with self.assertRaises(ValueError):
                deb.regular(p)
            p.write_bytes(b"test")
            p.chmod(0o755)
            self.assertEqual(deb.regular(p), p)
            link = p.with_name("link")
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                deb.regular(link)
            p.chmod(0o777)
            with self.assertRaises(ValueError):
                deb.regular(p)

    def test_dependencies_fail_closed(self):
        for output in ("", "shlibs:Depends=\n", "shlibs:Depends=libc6\n",
                       "shlibs:Depends=libc6 (>= 2.34)\nPackage: evil\n",
                       "shlibs:Depends=libc6 (>= 2.34), evil; echo\n"):
            with tempfile.TemporaryDirectory() as tmp, self.subTest(output=output):
                with patch.object(deb.subprocess, "check_output", return_value=output):
                    with self.assertRaises(ValueError):
                        deb.dependencies(Path(tmp), Path(tmp))
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(deb.subprocess, "check_output", return_value="shlibs:Depends=libc6 (>= 2.34), libgcc-s1 (>= 4.2)\n"):
                self.assertEqual(deb.dependencies(Path(tmp), Path(tmp)),
                                 "libc6 (>= 2.34), libgcc-s1 (>= 4.2), libcap2-bin")

    def test_tar_rejects_unsafe_members(self):
        for name, mode, kind, uid in [("../escape", 0o644, tarfile.REGTYPE, 0),
                                     ("/absolute", 0o644, tarfile.REGTYPE, 0),
                                     ("usr/bin/pqkeep", 0o4755, tarfile.REGTYPE, 0),
                                     ("usr/bin/pqkeep", 0o755, tarfile.SYMTYPE, 0),
                                     ("usr/bin/pqkeep", 0o755, tarfile.REGTYPE, 1000)]:
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w") as tar:
                member = tarfile.TarInfo(name)
                member.mode, member.type, member.uid = mode, kind, uid
                tar.addfile(member)
            with self.subTest(name=name, mode=mode), self.assertRaises(ValueError):
                check.read_tar(data.getvalue())

    def test_tar_rejects_duplicates(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as tar:
            for _ in range(2):
                tar.addfile(tarfile.TarInfo("file"))
        with self.assertRaises(ValueError):
            check.read_tar(data.getvalue())

    def test_tar_rejects_extra_directories_and_attributes(self):
        for name, kind, attributes in [("home", tarfile.DIRTYPE, {}),
                                       ("usr/bin/pqkeep", tarfile.REGTYPE,
                                        {"SCHILY.xattr.security.capability": "unexpected"})]:
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w", format=tarfile.PAX_FORMAT) as tar:
                member = tarfile.TarInfo(name)
                member.mode, member.type, member.pax_headers = 0o755, kind, attributes
                tar.addfile(member)
            with self.subTest(name=name), self.assertRaises(ValueError):
                check.read_tar(data.getvalue())

    def test_missing_and_symlinked_license(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                license_files(root)
            (root / "LICENSE").symlink_to("missing")
            with self.assertRaises(ValueError):
                license_files(root)

    def test_verbatim_license_and_copyright(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            text = "Copyright 2026 Example authors\n\nPermission to use.\n"
            (root / "LICENSE").write_text(text)
            stanza, record = crate_notice({"name": "example", "version": "1.0.0", "license": "MIT",
                                           "source": "registry+example", "manifest_path": str(root / "Cargo.toml")})
            self.assertIn("Copyright: Copyright 2026 Example authors", stanza)
            self.assertIn(" Permission to use.", stanza)
            self.assertEqual(set(record["license_files"]), {"LICENSE"})


if __name__ == "__main__":
    unittest.main()
