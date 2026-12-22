#!/usr/bin/env python3
"""DE: Interop von `pqkeep pgp` mit Sequoia `sq` (#479), RFC 9980, beide Richtungen.
EN: Interop of `pqkeep pgp` with Sequoia `sq` (#479), RFC 9980, both directions.

DE: `sq` erzeugt einen eigenen ML-DSA-65+Ed25519/ML-KEM-768+X25519-Schlüssel (Profil RFC 9580),
    PQKeep einen im Schlüsselcontainer. Geprüft werden: PQKeep -> sq und sq -> PQKeep für
    Verschlüsselung (mehrere Größen) und abgetrennte Signaturen, dazu Manipulation (Exit 3).
    `sq` ist nur ein externes Testwerkzeug (nicht gelinkt). Passphrasen entstehen zur Laufzeit.
EN: `sq` creates its own ML-DSA-65+Ed25519/ML-KEM-768+X25519 key (RFC 9580 profile), PQKeep one
    in its key container. Checked: PQKeep -> sq and sq -> PQKeep for encryption (several sizes) and
    detached signatures, plus tampering (exit 3). `sq` is an external test tool only (not linked).

Aufruf / usage: python3 scripts/pgp_interop_sq.py PQKEEP_BINARY SQ_BINARY
"""
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

SQ_VERSION = "1.5.1"
SIZES = [0, 1, 70_000, 2 * 1024 * 1024, 8 * 1024 * 1024]
# DE: Große sq-Nachricht: bytegleich oder (dokumentierte Grenze, PGP.md) Abbruch „out of memory“ ohne Ausgabe.
# EN: Large sq message: byte-identical or (documented limit, PGP.md) "out of memory" stop without output.
LARGE = 64 * 1024 * 1024


def run(command, stdin=None, check=True):
    result = subprocess.run([str(c) for c in command], input=stdin, capture_output=True, check=False)
    if check and result.returncode != 0:
        raise AssertionError(f"{command[0]} {command[1:4]} failed: {result.stderr.decode()[-400:]}")
    return result


class Tools:
    def __init__(self, pqkeep: str, sq: str, work: Path):
        self.pqkeep, self.work = pqkeep, work
        self.sq = [sq, "--home", str(work / "sq-home"), "--batch"]
        (work / "sq-home").mkdir()

    def sq_key(self):
        key, cert = self.work / "sq.key", self.work / "sq.cert"
        run([*self.sq, "key", "generate", "--own-key", "--name", "SQ", "--email", "sq@example.org",
             "--cipher-suite", "mldsa65-ed25519", "--profile", "rfc9580", "--without-password",
             "--output", key, "--rev-cert", self.work / "sq.rev"])
        # DE/EN: Öffentliches Zertifikat = Kopie ohne Geheimmaterial / public cert = copy without secrets.
        run([*self.sq, "key", "delete", "--cert-file", key, "--output", cert])
        return key, cert

    def revoked_cert(self, key, cert, flags):
        """DE/EN: Zertifikat mit widerrufenem Unterschlüssel (`flags` laut sq inspect) / cert with a revoked subkey."""
        info = run([*self.sq, "inspect", "--cert-file", key]).stdout.decode()
        blocks = info.split("Subkey: ")[1:]
        signing = [b.split()[0] for b in blocks if f"Key flags: {flags}" in b]
        assert len(signing) == 1, info
        revocation, revoked = self.work / f"sq-revocation-{flags[:4]}.cert", self.work / f"sq-revoked-{flags[:4]}.cert"
        run([*self.sq, "key", "subkey", "revoke", "--cert-file", cert, "--revoker-file", key, "--key", signing[0],
             "--reason", "retired", "--message", "test", "--output", revocation])
        # DE/EN: Widerruf mit dem vollen Zertifikat zusammenführen / merge the revocation with the full cert.
        primary = info.split("Fingerprint: ")[1].split()[0]
        run([*self.sq, "cert", "import", cert])
        run([*self.sq, "cert", "import", revocation])
        revoked.write_bytes(run([*self.sq, "cert", "export", "--cert", primary]).stdout)
        return revoked

    def pq_key(self):
        key, cert = self.work / "pq.key.json", self.work / "pq.asc"
        passphrase = run([self.pqkeep, "passphrase"]).stdout.strip()
        twice = passphrase + b"\n" + passphrase + b"\n"
        run([self.pqkeep, "pgp", "keygen", "-n", "PQ <pq@example.org>", "-o", key, "--passphrase-stdin"], twice)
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


def check_revoked_recipient(t: Tools, sq_key, sq_cert):
    """DE: Widerrufener Verschlüsselungs-Unterschlüssel wird nie Empfänger. EN: A revoked encryption subkey is never used."""
    revoked = t.revoked_cert(sq_key, sq_cert, "transport encryption")
    plain, out = t.work / "plain-1", t.work / "to-revoked.pgp"
    result = run([t.pqkeep, "pgp", "encrypt", plain, "-r", revoked, "-o", out], check=False)
    assert result.returncode == 1 and not out.exists(), f"revoked recipient: exit {result.returncode}"


def check_large(t: Tools, pq_cert, pq_key, passphrase):
    plain, message, out = t.work / "plain-large", t.work / "from-sq-large.pgp", t.work / "pq-out-large"
    plain.write_bytes(os.urandom(LARGE))
    run([*t.sq, "encrypt", "--binary", "--without-signature", "--for-file", pq_cert, "--output", message, plain])
    result = run([t.pqkeep, "pgp", "decrypt", message, "-k", pq_key, "-o", out, "--passphrase-stdin"],
                 passphrase + b"\n", check=False)
    if result.returncode == 0:
        assert out.read_bytes() == plain.read_bytes(), "sq -> PQKeep large"
        return "decrypted"
    assert result.returncode == 1 and b"out of memory" in result.stderr, result.stderr[-300:]
    assert not out.exists(), "output written despite the error"
    return "documented limit"


def check_signatures(t: Tools, sq_key, sq_cert, pq_key, pq_cert, passphrase):
    data = t.work / "document"
    data.write_bytes(b"signed by both\n")
    pq_sig, sq_sig = t.work / "document.pq.asc", t.work / "document.sq.sig"
    run([t.pqkeep, "pgp", "sign", data, "-k", pq_key, "-o", pq_sig, "--passphrase-stdin"], passphrase + b"\n")
    run([*t.sq, "verify", "--signer-file", pq_cert, "--signature-file", pq_sig, data])
    run([*t.sq, "sign", "--signer-file", sq_key, "--signature-file", sq_sig, data])
    out = run([t.pqkeep, "pgp", "verify", data, "-s", sq_sig, "-c", sq_cert]).stdout
    assert b"[VERIFIED]" in out, "sq signature not verified"
    revoked = t.revoked_cert(sq_key, sq_cert, "signing")
    result = run([t.pqkeep, "pgp", "verify", data, "-s", sq_sig, "-c", revoked], check=False)
    assert result.returncode == 7, f"revoked signing subkey: exit {result.returncode} {result.stderr[-200:]}"
    data.write_bytes(b"changed\n")
    result = run([t.pqkeep, "pgp", "verify", data, "-s", sq_sig, "-c", sq_cert], check=False)
    assert result.returncode == 7, "changed data accepted"


def sq_binary(name: str) -> str:
    """DE: `sq` aus dem Pfad oder als Datei, nur in der gepinnten Version. EN: `sq` from PATH or a file, pinned version only."""
    found = shutil.which(name) or str(Path(name).resolve())
    version = run([found, "version"]).stdout + run([found, "version"]).stderr
    if f"sq {SQ_VERSION}".encode() not in version:
        raise ValueError(f"sq {SQ_VERSION} required")
    return found


def main(argv: list) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    with tempfile.TemporaryDirectory(prefix="pqkeep-pgp-interop-") as tmp:
        t = Tools(str(Path(argv[0]).resolve()), sq_binary(argv[1]), Path(tmp))
        sq_key, sq_cert = t.sq_key()
        pq_key, pq_cert, passphrase = t.pq_key()
        check_encryption(t, sq_key, sq_cert, pq_key, pq_cert, passphrase)
        check_signatures(t, sq_key, sq_cert, pq_key, pq_cert, passphrase)
        check_revoked_recipient(t, sq_key, sq_cert)
        large = check_large(t, pq_cert, pq_key, passphrase)
    print(f"OK: Interop sq <-> PQKeep (RFC 9980), {len(SIZES)} Größen / sizes, Signaturen / signatures, groß / large: {large}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
