#!/usr/bin/env python3
"""Smoke test of a built release binary.

Runs the main paths with the real binary: version, generate a passphrase, create an age and an
OpenPGP key, encrypt and decrypt a file with each and compare it with the original, sign and verify.
`--verbose` must report an active seccomp sandbox. Passphrases are created at run time. Exit 1 on
failure.

Usage:  python3 scripts/release_smoke.py <binary> [--dry-run]
    --dry-run  only list the steps
"""

import os
import subprocess
import sys
import tempfile

import release_sandbox

STEPS = [
    "--version",
    "passphrase",
    "age keygen + recipient + encrypt/decrypt",
    "pgp keygen + export + encrypt/decrypt",
    "pgp sign + verify",
    "sandbox status (Linux)",
]


EXTRA: list = []


def probe(binary: str, cwd: str) -> list:
    """DE/EN: Sandbox-Modus einmal bestimmen / determine the sandbox mode once (release_sandbox)."""
    def call(extra: list) -> tuple:
        res = subprocess.run([binary, "--lang", "en", *extra, "passphrase"], cwd=cwd,
                             capture_output=True, text=True, encoding="utf-8", errors="replace",
                             timeout=600)
        return res.returncode, res.stderr
    return release_sandbox.extra_args(call)


def run(binary: str, args: list, cwd: str, stdin: str = "") -> subprocess.CompletedProcess:
    """DE/EN: Startet pqkeep, bricht bei Exit ≠ 0 ab / runs pqkeep, aborts on exit ≠ 0."""
    cmd = [binary, "--lang", "en", *EXTRA] + args
    res = subprocess.run(
        cmd, cwd=cwd, input=stdin, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=600,
    )
    if res.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} -> {res.returncode}: {res.stderr.strip()[:300]}")
    return res


def smoke(binary: str, tmp: str) -> None:
    EXTRA[:] = probe(binary, tmp)
    print(run(binary, ["--version"], tmp).stdout.strip())
    pw = run(binary, ["passphrase"], tmp).stdout.strip()
    line = pw + "\n"
    stdin = "--passphrase-stdin"
    original = os.urandom(200_000)
    with open(os.path.join(tmp, "data.bin"), "wb") as f:
        f.write(original)
    run(binary, ["age", "keygen", "--name", "Smoke Test", "--out", "age.json", stdin], tmp, line)
    recipient = run(binary, ["age", "recipient", "age.json"], tmp).stdout.split()[-1]
    run(binary, ["age", "encrypt", "data.bin", "--recipient", recipient, "--out", "data.age"], tmp)
    run(binary, ["age", "decrypt", "data.age", "--key", "age.json", "--out", "age.bin", stdin], tmp, line)
    run(binary, ["pgp", "keygen", "--name", "Smoke Test", "--out", "pgp.json", stdin], tmp, line)
    run(binary, ["pgp", "export", "--key", "pgp.json", "--out", "cert.pgp", stdin], tmp, line)
    run(binary, ["pgp", "encrypt", "data.bin", "--recipient", "cert.pgp", "--out", "data.pgp"], tmp)
    run(binary, ["pgp", "decrypt", "data.pgp", "--key", "pgp.json", "--out", "pgp.bin", stdin], tmp, line)
    run(binary, ["pgp", "sign", "data.bin", "--key", "pgp.json", "--out", "data.sig", stdin], tmp, line)
    run(binary, ["pgp", "verify", "data.bin", "--signature", "data.sig", "--cert", "cert.pgp"], tmp)
    for name in ["age.bin", "pgp.bin"]:
        with open(os.path.join(tmp, name), "rb") as f:
            if f.read() != original:
                raise RuntimeError(f"{name}: content differs")
    if not EXTRA:
        err = run(binary, ["--verbose", "validate", "--passphrase-stdin"], tmp, line).stderr
        if "seccomp=full" not in err:
            raise RuntimeError(f"Sandbox nicht aktiv / sandbox not active: {err.strip()[:300]}")


def main(argv: list) -> int:
    dry = "--dry-run" in argv
    args = [a for a in argv if a != "--dry-run"]
    if len(args) != 1:
        print(__doc__)
        return 2
    if dry:
        print("\n".join(STEPS))
        return 0
    binary = os.path.abspath(args[0])
    with tempfile.TemporaryDirectory() as tmp:
        try:
            smoke(binary, tmp)
        except RuntimeError as e:
            print(f"FEHLER / ERROR: {e}", file=sys.stderr)
            return 1
    print("Rauchtest bestanden / smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
