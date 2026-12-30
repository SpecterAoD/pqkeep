#!/usr/bin/env python3
"""Interop of `pqkeep pgp` with Sequoia `sq` (#479), RFC 9980, both directions.

For each level (3: ML-DSA-65+Ed25519/ML-KEM-768+X25519, 5: ML-DSA-87+Ed448/ML-KEM-1024+X448, #501)
    `sq` creates its own key (RFC 9580 profile), PQKeep one in its key container.
    Checked: PQKeep -> sq and sq -> PQKeep for encryption (several sizes) and
    detached signatures (also several in one file, with classic ones) and signatures inside messages, plus tampering (exit 3) and expiry and revocation made by `sq` (#499),
    expiry made by PQKeep (#649) and revocation made by PQKeep (`pgp_interop_revocation.py`, #650).
    `sq` is an external test tool only (not linked).

Usage: python3 scripts/pgp_interop_sq.py PQKEEP_BINARY SQ_BINARY
"""
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import pgp_interop_revocation

SQ_VERSION = "1.5.1"
# NIST security level -> cipher suite of `sq` and the names it shows for the keys.
LEVELS = {"3": ("mldsa65-ed25519", {"ML-DSA-65+Ed25519", "ML-KEM-768+X25519"}),
          "5": ("mldsa87-ed448", {"ML-DSA-87+Ed448", "ML-KEM-1024+X448"})}
SIZES = [0, 1, 70_000, 2 * 1024 * 1024, 8 * 1024 * 1024]
# Large sq message: byte-identical or (documented limit, PGP.md) "out of memory" stop without output.
LARGE = 64 * 1024 * 1024


def run(command, stdin=None, check=True):
    # Messages in English on every machine.
    env = {**os.environ, "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8"}
    result = subprocess.run([str(c) for c in command], input=stdin, capture_output=True, check=False, env=env)
    if check and result.returncode != 0:
        raise AssertionError(f"{command[0]} {command[1:4]} failed: {result.stderr.decode()[-400:]}")
    return result


class Tools:
    def __init__(self, pqkeep: str, sq: str, work: Path, level: str = "3"):
        self.level = level
        self.pqkeep, self.work, self.binary, self.homes = pqkeep, work, sq, 0
        self.sq = self.fresh_sq()

    def fresh_sq(self):
        """`sq` with its own empty store."""
        home = self.work / f"sq-home-{self.homes}"
        self.homes += 1
        home.mkdir()
        return [self.binary, "--home", str(home), "--batch"]

    def sq_key(self, name="sq", time=(), suite=None, profile="rfc9580"):
        key, cert = self.work / f"{name}.key", self.work / f"{name}.cert"
        run([*self.sq, *time, "key", "generate", "--own-key", "--name", "SQ", "--email", "sq@example.org",
             "--cipher-suite", suite or LEVELS[self.level][0], "--profile", profile, "--without-password",
             "--output", key, "--rev-cert", self.work / f"{name}.rev"])
        # Public certificate = copy without secret material.
        self.public(key, cert)
        return key, cert

    def public(self, key, cert):
        run([*self.sq, "key", "delete", "--cert-file", key, "--output", cert])

    def binary_signature(self, path) -> bytes:
        """Signature file without its armor."""
        return run([*self.sq, "packet", "dearmor", path]).stdout

    def with_encryption_key_of(self, cert):
        """Another certificate that also has the encryption subkey of `cert`: whoever has that key can read its messages."""
        key, _ = self.sq_key("other")
        info = run([*self.sq, "inspect", "--cert-file", cert]).stdout.decode()
        subkeys = [b.split()[0] for b in info.split("Subkey: ")[1:] if "Key flags: transport encryption" in b]
        assert len(subkeys) == 1, info
        run([*self.sq, "cert", "import", cert])
        both, public = self.work / "both.key", self.work / "both.cert"
        run([*self.sq, "key", "subkey", "bind", "--key", subkeys[0], "--cert-file", key, "--output", both])
        self.public(both, public)
        return public

    def merged(self, key, parts, target):
        """Merge certificate parts in a fresh store so that no earlier revocations get in."""
        info = run([*self.sq, "inspect", "--cert-file", key]).stdout.decode()
        sq = self.fresh_sq()
        for part in parts:
            run([*sq, "cert", "import", part])
        target.write_bytes(run([*sq, "cert", "export", "--cert", info.split("Fingerprint: ")[1].split()[0]]).stdout)
        return target

    def revoked_primary(self, key, cert, reason):
        """Revoke the whole certificate."""
        revocation = self.work / f"sq-primary-{reason}.rev"
        run([*self.sq, "key", "revoke", "--cert-file", cert, "--revoker-file", key, "--reason", reason,
             "--message", "test", "--output", revocation])
        return self.merged(key, [cert, revocation], self.work / f"sq-primary-{reason}.cert")

    def revoked_cert(self, key, cert, flags):
        """Certificate with a revoked subkey (`flags` as shown by sq inspect)."""
        info = run([*self.sq, "inspect", "--cert-file", key]).stdout.decode()
        blocks = info.split("Subkey: ")[1:]
        signing = [b.split()[0] for b in blocks if f"Key flags: {flags}" in b]
        assert len(signing) == 1, info
        revocation, revoked = self.work / f"sq-revocation-{flags[:4]}.cert", self.work / f"sq-revoked-{flags[:4]}.cert"
        run([*self.sq, "key", "subkey", "revoke", "--cert-file", cert, "--revoker-file", key, "--key", signing[0],
             "--reason", "retired", "--message", "test", "--output", revocation])
        return self.merged(key, [cert, revocation], revoked)

    def pq_key(self):
        key, cert = self.work / "pq.key.json", self.work / "pq.asc"
        passphrase = run([self.pqkeep, "passphrase"]).stdout.strip()
        twice = passphrase + b"\n" + passphrase + b"\n"
        run([self.pqkeep, "pgp", "keygen", "-n", "PQ <pq@example.org>", "-o", key, "--level", self.level,
             "--passphrase-stdin"], twice)
        run([self.pqkeep, "pgp", "export", "-k", key, "-o", cert, "--passphrase-stdin"], passphrase + b"\n")
        return key, cert, passphrase


def check_encryption(t: Tools, sq_key, sq_cert, pq_key, pq_cert, passphrase):
    for size in SIZES:
        plain = t.work / f"plain-{size}"
        plain.write_bytes(os.urandom(size))
        to_sq, from_sq = t.work / f"to-sq-{size}.pgp", t.work / f"from-sq-{size}.pgp"
        run([t.pqkeep, "pgp", "encrypt", plain, "-r", sq_cert, "-o", to_sq])
        out = t.work / f"sq-out-{size}"
        run([*t.sq, "decrypt", "--recipient-file", sq_key, "--output", out, to_sq])
        assert out.read_bytes() == plain.read_bytes(), f"PQKeep -> sq {size}"
        run([*t.sq, "encrypt", "--binary", "--without-signature", "--for-file", pq_cert, "--output", from_sq, plain])
        restored = t.work / f"pq-out-{size}"
        run([t.pqkeep, "pgp", "decrypt", from_sq, "-k", pq_key, "-o", restored, "--passphrase-stdin"],
            passphrase + b"\n")
        assert restored.read_bytes() == plain.read_bytes(), f"sq -> PQKeep {size}"
        if size:
            data = bytearray(from_sq.read_bytes())
            data[-1] ^= 1
            damaged = t.work / f"damaged-{size}.pgp"
            damaged.write_bytes(bytes(data))
            refused = t.work / f"refused-{size}"
            result = run([t.pqkeep, "pgp", "decrypt", damaged, "-k", pq_key, "-o", refused,
                          "--passphrase-stdin"], passphrase + b"\n", check=False)
            assert result.returncode == 3 and not refused.exists(), f"tampering accepted {size}"


def check_signed_by_pqkeep(t: Tools, sq_key, sq_cert, pq_key, pq_cert, passphrase):
    """`sq` accepts a message signed with `--sign-with` only with the certificate of the signer."""
    for size in SIZES:
        plain, message = t.work / f"plain-{size}", t.work / f"to-sq-signed-{size}.pgp"
        run([t.pqkeep, "pgp", "encrypt", plain, "-r", pq_cert, "-r", sq_cert, "-o", message, "--sign-with", pq_key,
             "--passphrase-stdin"], passphrase + b"\n")
        for cert, accepted in ((pq_cert, True), (sq_cert, False)):
            out = t.work / f"sq-signed-{size}-{accepted}"
            result = run([*t.sq, "decrypt", "--recipient-file", sq_key, "--signer-file", cert, "--output", out, message],
                         check=False)
            assert (result.returncode == 0) == accepted, f"PQKeep -> sq signed {size} {cert.name}: {result.stderr}"
            assert out.exists() == accepted, f"output {size} {cert.name}"
        assert (t.work / f"sq-signed-{size}-True").read_bytes() == plain.read_bytes(), f"PQKeep -> sq signed {size}"


def check_signed_message(t: Tools, sq_key, sq_cert, pq_key, pq_cert, passphrase):
    """A signature inside is verified with `--verify-with` (exit 7 without output if not) and otherwise reported."""
    plain = t.work / "plain-1"

    def verified(message, name, cert):
        out = t.work / f"pq-out-{name}"
        result = run([t.pqkeep, "pgp", "decrypt", message, "-k", pq_key, "-o", out, "--verify-with", cert,
                      "--passphrase-stdin"], passphrase + b"\n", check=False)
        assert out.exists() == (result.returncode == 0), name
        return result, out

    for name, option, warned in (("signed", ["--signer-file", sq_key], True), ("unsigned", ["--without-signature"], False)):
        message, out = t.work / f"from-sq-{name}.pgp", t.work / f"pq-out-{name}"
        run([*t.sq, "encrypt", "--binary", *option, "--for-file", pq_cert, "--output", message, plain])
        result = run([t.pqkeep, "pgp", "decrypt", message, "-k", pq_key, "-o", out, "--passphrase-stdin"],
                     passphrase + b"\n")
        assert out.read_bytes() == plain.read_bytes(), name
        assert (b"did not verify" in result.stderr) == warned, f"{name}: {result.stderr}"
        result, _ = verified(message, f"{name}-other", pq_cert)
        assert result.returncode == 7, f"{name}, other certificate: exit {result.returncode}"
        result, _ = verified(message, f"{name}-verified", sq_cert)
        assert result.returncode == (0 if warned else 7), f"{name}: exit {result.returncode} {result.stderr}"
        assert (b"[VERIFIED]" in result.stdout) == warned, name
        assert warned or b"contains no signature" in result.stderr, result.stderr
    # Readable, but `sq` signed it for another certificate; control: also for the own one.
    other = t.with_encryption_key_of(pq_cert)
    for name, certs, code in (("for-other", [other], 7), ("for-both", [other, pq_cert], 0)):
        message = t.work / f"from-sq-{name}.pgp"
        recipients = [part for cert in certs for part in ("--for-file", cert)]
        run([*t.sq, "encrypt", "--binary", "--signer-file", sq_key, *recipients, "--output", message, plain])
        result, _ = verified(message, name, sq_cert)
        assert result.returncode == code, f"{name}: exit {result.returncode} {result.stderr}"
        assert (b"intended for other recipients" in result.stderr) == (code == 7), result.stderr
        run([t.pqkeep, "pgp", "decrypt", message, "-k", pq_key, "-o", t.work / f"unverified-{name}",
             "--passphrase-stdin"], passphrase + b"\n")
    check_signed_by_pqkeep(t, sq_key, sq_cert, pq_key, pq_cert, passphrase)
    # Several chunks.
    plain, message = t.work / "plain-signed", t.work / "from-sq-large-signed.pgp"
    plain.write_bytes(os.urandom(SIZES[-1]))
    run([*t.sq, "encrypt", "--binary", "--signer-file", sq_key, "--for-file", pq_cert, "--output", message, plain])
    result, out = verified(message, "large-signed", sq_cert)
    assert result.returncode == 0 and out.read_bytes() == plain.read_bytes(), f"large signed: {result.stderr}"


def check_recipient(t: Tools, cert, reason: bytes):
    """Invalid recipient: exit 1, reason, no output."""
    plain, out = t.work / "plain-1", t.work / "to-invalid.pgp"
    result = run([t.pqkeep, "pgp", "encrypt", plain, "-r", cert, "-o", out], check=False)
    assert result.returncode == 1 and reason in result.stderr and not out.exists(), (
        f"{cert.name}: exit {result.returncode} {result.stderr[-300:]}")


def check_verdict(t: Tools, data, sig, cert, codes, reason: bytes):
    """Expected exit codes without and with `--strict`."""
    for code, extra in zip(codes, ([], ["--strict"])):
        result = run([t.pqkeep, "pgp", "verify", data, "-s", sig, "-c", cert, *extra], check=False)
        assert result.returncode == code and (code == 0 or reason in result.stderr), (
            f"{cert.name} {extra}: exit {result.returncode} {result.stderr[-300:]}")


def check_validity(t: Tools, sq_key, sq_cert):
    """Expiry and revocation made by `sq` (#499)."""
    data, sig = t.work / "validity", t.work / "validity.sig"
    data.write_bytes(b"signed before\n")
    run([*t.sq, "sign", "--signer-file", sq_key, "--signature-file", sig, data])
    check_verdict(t, data, sig, sq_cert, (0, 0), b"")
    # The revocation must be later than the signature (resolution of seconds).
    time.sleep(2)
    check_verdict(t, data, sig, t.revoked_cert(sq_key, sq_cert, "signing"), (0, 7), b"revoked")
    check_recipient(t, t.revoked_cert(sq_key, sq_cert, "transport encryption"), b"revoked")
    for reason, codes in (("retired", (0, 7)), ("superseded", (0, 7)), ("compromised", (7, 7))):
        cert = t.revoked_primary(sq_key, sq_cert, reason)
        check_verdict(t, data, sig, cert, codes, b"revoked")
        check_recipient(t, cert, b"revoked")
    # Key from January, signature in February, expiry in March.
    key, _ = t.sq_key("old", ("--time", "2026-01-01"))
    early, late, short, cert = (t.work / f"old-{n}" for n in ("early.sig", "late.sig", "short.key", "short.cert"))
    run([*t.sq, "--time", "2026-02-01", "sign", "--signer-file", key, "--signature-file", early, data])
    run([*t.sq, "--time", "2026-04-01", "sign", "--signer-file", key, "--signature-file", late, data])
    run([*t.sq, "--time", "2026-03-01", "key", "expire", "--cert-file", key, "--expiration", "1d", "--output", short])
    t.public(short, cert)
    check_verdict(t, data, early, cert, (0, 7), b"expired")
    check_verdict(t, data, late, cert, (7, 7), b"expired")
    check_recipient(t, cert, b"expired")


def check_own_expiry(t: Tools, pq_key, passphrase):
    """`sq` honours the end set by `pgp export` and a later export that moves it (#649)."""
    data, sig = t.work / "expiry", t.work / "expiry.sig"
    data.write_bytes(b"signed today\n")
    run([t.pqkeep, "pgp", "sign", data, "-k", pq_key, "-o", sig, "--passphrase-stdin"], passphrase + b"\n")
    certs = {}
    for days in (30, 60):
        certs[days] = t.work / f"pq-{days}.asc"
        run([t.pqkeep, "pgp", "export", "-k", pq_key, "-o", certs[days], "--valid-days", str(days),
             "--passphrase-stdin"], passphrase + b"\n")
    for days, later, valid in ((30, 29, True), (30, 31, False), (60, 31, True), (60, 61, False)):
        at = ["--time", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + later * 86_400))]
        out = t.work / f"own-expiry-{days}-{later}"
        result = run([*t.sq, *at, "encrypt", "--binary", "--without-signature", "--for-file", certs[days],
                      "--output", out, data], check=False)
        assert (result.returncode == 0) == valid, f"{days} days, encrypted after {later}: {result.stderr}"
        # Signatures from before the end stay valid, although both exports are newer than the signature.
        run([*t.sq, *at, "verify", "--signer-file", certs[days], "--signature-file", sig, data])


def check_large(t: Tools, sq_key, sq_cert, pq_key, pq_cert, passphrase):
    """Messages far larger than the locked memory, both ways (#500)."""
    plain, message, out = t.work / "plain-large", t.work / "from-sq-large.pgp", t.work / "pq-out-large"
    plain.write_bytes(os.urandom(LARGE))
    run([*t.sq, "encrypt", "--binary", "--without-signature", "--for-file", pq_cert, "--output", message, plain])
    run([t.pqkeep, "pgp", "decrypt", message, "-k", pq_key, "-o", out, "--passphrase-stdin"], passphrase + b"\n")
    assert out.read_bytes() == plain.read_bytes(), "sq -> PQKeep large"
    signing = ["--sign-with", pq_key, "--passphrase-stdin"]
    for name, sign, secret, signer in (("plain", [], None, []),
                                       ("signed", signing, passphrase + b"\n", ["--signer-file", pq_cert])):
        message, out = t.work / f"to-sq-large-{name}.pgp", t.work / f"sq-out-large-{name}"
        run([t.pqkeep, "pgp", "encrypt", plain, "-r", sq_cert, "-o", message, *sign], secret)
        run([*t.sq, "decrypt", "--recipient-file", sq_key, *signer, "--output", out, message])
        assert out.read_bytes() == plain.read_bytes(), f"PQKeep -> sq large {name}"


def check_signatures(t: Tools, sq_key, sq_cert, pq_key, pq_cert, passphrase):
    data = t.work / "document"
    data.write_bytes(b"signed by both\n")
    pq_sig, sq_sig = t.work / "document.pq.asc", t.work / "document.sq.sig"
    run([t.pqkeep, "pgp", "sign", data, "-k", pq_key, "-o", pq_sig, "--passphrase-stdin"], passphrase + b"\n")
    run([*t.sq, "verify", "--signer-file", pq_cert, "--signature-file", pq_sig, data])
    run([*t.sq, "sign", "--signer-file", sq_key, "--signature-file", sq_sig, data])
    out = run([t.pqkeep, "pgp", "verify", data, "-s", sq_sig, "-c", sq_cert]).stdout
    assert b"[VERIFIED]" in out, "sq signature not verified"
    data.write_bytes(b"changed\n")
    result = run([t.pqkeep, "pgp", "verify", data, "-s", sq_sig, "-c", sq_cert], check=False)
    assert result.returncode == 7, "changed data accepted"
    data.write_bytes(b"signed by both\n")
    check_several_signatures(t, data, (sq_sig, sq_cert), (pq_sig, pq_cert))


def check_several_signatures(t: Tools, data, by_sq, by_pqkeep):
    """One signature file for old and new receivers: classic signatures of `sq` next to post-quantum ones (#648)."""
    pq = [(t.binary_signature(sig), cert) for sig, cert in (by_sq, by_pqkeep)]
    changed = t.work / "document.changed"
    changed.write_bytes(b"changed\n")
    for profile in ("rfc4880", "rfc9580"):
        key, cert = t.sq_key(f"classic-{profile}", suite="cv25519", profile=profile)
        path = t.work / f"classic-{profile}.sig"
        run([*t.sq, "sign", "--signer-file", key, "--signature-file", path, data])
        classic, both = t.binary_signature(path), t.work / f"both-{profile}.sig"
        both.write_bytes(classic)
        check_verdict(t, data, both, by_sq[1], (1, 1), b"")
        for parts in ([classic, pq[0][0], pq[1][0]], [pq[1][0], pq[0][0], classic]):
            both.write_bytes(b"".join(parts))
            for signer in (by_sq[1], by_pqkeep[1]):
                check_verdict(t, data, both, signer, (0, 0), b"")
                check_verdict(t, changed, both, signer, (7, 7), b"")
            for signer in (cert, by_pqkeep[1]):
                run([*t.sq, "verify", "--signer-file", signer, "--signature-file", both, data])
            # A certificate of another algorithm is refused as before.
            check_verdict(t, data, both, cert, (1, 1), b"")


def sq_binary(name: str) -> str:
    """`sq` from PATH or a file, pinned version only."""
    found = shutil.which(name) or str(Path(name).resolve())
    version = run([found, "version"]).stdout + run([found, "version"]).stderr
    if f"sq {SQ_VERSION}".encode() not in version:
        raise ValueError(f"sq {SQ_VERSION} required")
    return found


def check_level(t: Tools):
    sq_key, sq_cert = t.sq_key()
    pq_key, pq_cert, passphrase = t.pq_key()
    # Both certificates have the level under test.
    for cert in (sq_cert, pq_cert):
        info = run([*t.sq, "inspect", "--cert-file", cert]).stdout.decode()
        found = {line.split(":")[1].strip() for line in info.splitlines() if "Public-key algo:" in line}
        assert found == LEVELS[t.level][1], f"{cert.name}: {found}"
    check_encryption(t, sq_key, sq_cert, pq_key, pq_cert, passphrase)
    check_signed_message(t, sq_key, sq_cert, pq_key, pq_cert, passphrase)
    check_signatures(t, sq_key, sq_cert, pq_key, pq_cert, passphrase)
    check_validity(t, sq_key, sq_cert)
    check_own_expiry(t, pq_key, passphrase)
    pgp_interop_revocation.check(sys.modules[__name__], t, pq_key, pq_cert, passphrase)
    check_large(t, sq_key, sq_cert, pq_key, pq_cert, passphrase)


def main(argv: list) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    pqkeep, sq = str(Path(argv[0]).resolve()), sq_binary(argv[1])
    for level in LEVELS:
        with tempfile.TemporaryDirectory(prefix="pqkeep-pgp-interop-") as tmp:
            check_level(Tools(pqkeep, sq, Path(tmp), level))
    print(f"OK: Interop sq <-> PQKeep (RFC 9980), levels {' and '.join(LEVELS)}, {len(SIZES)} sizes, signatures, expiry/revocation, {LARGE >> 20} MiB")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
