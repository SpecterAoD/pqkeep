#!/usr/bin/env python3
"""DE: Interop von `pqkeep age` mit dem offiziellen Go-age (#478), beide Richtungen.
EN: Interop of `pqkeep age` with the official Go age (#478), both directions.

DE: Lädt Go-age v1.4.0 (SHA-256 fest), erzeugt eine hybride Identität mit `age-keygen -pq`,
    übernimmt sie per `pqkeep age import` in einen PQKeep-Schlüsselcontainer und prüft für sieben
    Größen (0 bis 8 MiB): Go -> PQKeep und PQKeep -> Go, dazu falschen Schlüssel und Manipulation
    (Exit 3, keine Ausgabe). Passphrasen entstehen zur Laufzeit.
EN: Downloads Go age v1.4.0 (pinned SHA-256), creates a hybrid identity with `age-keygen -pq`,
    imports it with `pqkeep age import` into a PQKeep key container and checks seven sizes
    (0 to 8 MiB): Go -> PQKeep and PQKeep -> Go, plus wrong key and tampering (exit 3, no output).
    Passphrases are generated at runtime.

Aufruf / usage: python3 scripts/age_interop_go.py PQKEEP_BINARY [--dry-run]
    --dry-run  DE: nur Go-age laden und prüfen / EN: only download and verify Go age
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

AGE_URL = "https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz"
AGE_SHA256 = "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"
SIZES = [0, 1, 65_535, 65_536, 65_537, 196_609, 8 * 1024 * 1024]


def verified(data: bytes, expected: str = AGE_SHA256) -> bytes:
    """DE/EN: Nur das gepinnte Archiv / only the pinned archive."""
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Go-age-Prüfsumme weicht ab / Go age checksum mismatch")
    return data


def fetch_age(work: Path, fetch=None) -> Path:
    data = verified((fetch or (lambda url: urllib.request.urlopen(url, timeout=60).read()))(AGE_URL))
    archive = work / "age.tar.gz"
    archive.write_bytes(data)
    with tarfile.open(archive, mode="r:gz") as tar:
        tar.extractall(work, filter="data")
    return work / "age"


def run(command, stdin=None, check=True):
    return subprocess.run(command, input=stdin, capture_output=True, check=check)


def key_container(pqkeep: str, age_dir: Path, work: Path) -> tuple:
    identity = work / "go.key.txt"
    run([str(age_dir / "age-keygen"), "-pq", "-o", str(identity)])
    os.chmod(identity, 0o600)
    passphrase = run([pqkeep, "passphrase"]).stdout.strip()
    container = work / "age.key.json"
    run([pqkeep, "--lang", "en", "age", "import", "--identity", str(identity), "-n", "interop",
         "-o", str(container), "--passphrase-stdin"], stdin=passphrase + b"\n" + passphrase + b"\n")
    recipient = run([str(age_dir / "age-keygen"), "-y", str(identity)]).stdout.decode().strip()
    shown = run([pqkeep, "age", "recipient", str(container)]).stdout.decode().split(": ", 1)[1].strip()
    if shown != recipient:
        raise AssertionError("Import änderte den Empfänger / import changed the recipient")
    return identity, container, passphrase, recipient


def decrypt(pqkeep: str, container: Path, passphrase: bytes, source: Path, target: Path):
    return run([pqkeep, "age", "decrypt", str(source), "-k", str(container), "-o", str(target),
                "--passphrase-stdin"], stdin=passphrase + b"\n", check=False)


def check_size(pqkeep, age_dir, keys, work, size):
    identity, container, passphrase, recipient = keys
    plain = work / f"plain-{size}"
    plain.write_bytes(os.urandom(size))
    go_file, pq_file = work / f"go-{size}.age", work / f"pq-{size}.age"
    run([str(age_dir / "age"), "-r", recipient, "-o", str(go_file), str(plain)])
    restored = work / f"restored-{size}"
    result = decrypt(pqkeep, container, passphrase, go_file, restored)
    if result.returncode != 0 or restored.read_bytes() != plain.read_bytes():
        raise AssertionError(f"Go -> PQKeep {size}: {result.stderr.decode()}")
    run([pqkeep, "age", "encrypt", str(plain), "--recipient", recipient, "-o", str(pq_file)])
    back = run([str(age_dir / "age"), "-d", "-i", str(identity), str(pq_file)]).stdout
    if back != plain.read_bytes():
        raise AssertionError(f"PQKeep -> Go {size}")
    if size:
        damaged = work / f"damaged-{size}.age"
        data = bytearray(go_file.read_bytes())
        data[-1] ^= 1
        damaged.write_bytes(bytes(data))
        refused = work / f"refused-{size}"
        result = decrypt(pqkeep, container, passphrase, damaged, refused)
        if result.returncode != 3 or refused.exists():
            raise AssertionError(f"Manipulation nicht abgelehnt / tampering accepted: {size}")


def main(argv: list) -> int:
    args = [a for a in argv if a != "--dry-run"]
    if len(args) != 1:
        print(__doc__)
        return 2
    pqkeep = str(Path(args[0]).resolve())
    with tempfile.TemporaryDirectory(prefix="pqkeep-age-interop-") as tmp:
        work = Path(tmp)
        age_dir = fetch_age(work)
        print("OK: Go-age v1.4.0 geprüft / verified")
        if "--dry-run" in argv:
            return 0
        keys = key_container(pqkeep, age_dir, work)
        for size in SIZES:
            check_size(pqkeep, age_dir, keys, work, size)
        (work / "other").mkdir()
        other = key_container(pqkeep, age_dir, work / "other")
        refused = work / "wrong-key"
        result = decrypt(pqkeep, other[1], other[2], work / "go-1.age", refused)
        if result.returncode != 3 or refused.exists():
            raise AssertionError("Falscher Schlüssel nicht abgelehnt / wrong key accepted")
    print(f"OK: Interop Go-age <-> PQKeep, {len(SIZES)} Größen / sizes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
