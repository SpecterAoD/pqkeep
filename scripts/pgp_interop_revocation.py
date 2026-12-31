"""Revocations made by `pqkeep pgp revoke`, added by `sq` and by `pqkeep pgp add-revocation` (#659), judged by both (#650). Part of `pgp_interop_sq.py`."""
import time

# Reason -> what `sq inspect` says about it, and whether a signature made before the revocation stays valid.
REASONS = {"compromised": ("Key material has been compromised", False),
           "superseded": ("Key is superseded", True),
           "retired": ("Key is retired and no longer used", True)}


def check(interop, t, pq_key, pq_cert, passphrase):
    """`interop`: the module `pgp_interop_sq`; `t`: its `Tools`."""
    run = interop.run
    data, old = t.work / "revocation", t.work / "revocation-old.sig"
    data.write_bytes(b"signed before the revocation\n")

    def sign(target):
        run([t.pqkeep, "pgp", "sign", data, "-k", pq_key, "-o", target, "--passphrase-stdin"], passphrase + b"\n")

    def accepted(command):
        return run([*t.sq, *command], check=False).returncode == 0

    def sq_accepts(signature, cert):
        return accepted(["verify", "--signer-file", cert, "--signature-file", signature, data])

    def sq_encrypts(cert, name):
        """Refused only counts if it says "is revoked"; `sq` then leaves an empty file."""
        out = t.work / f"revocation-to-{name}"
        result = run([*t.sq, "encrypt", "--binary", "--without-signature", "--for-file", cert, "--output", out, data],
                     check=False)
        if result.returncode == 0:
            return True
        assert b"is revoked" in result.stderr and out.stat().st_size == 0, f"{name}: {result.stderr}"
        return False

    sign(old)
    # Control: valid before the revocation.
    assert sq_accepts(old, pq_cert) and sq_encrypts(pq_cert, "valid"), "not valid before the revocation"
    # The revocation must be later than the signature (resolution of seconds).
    time.sleep(2)
    for reason, (shown, older_valid) in REASONS.items():
        alone, new = t.work / f"pq-{reason}.rev", t.work / f"revocation-{reason}.sig"
        run([t.pqkeep, "pgp", "revoke", "-k", pq_key, "--reason", reason, "-o", alone, "--passphrase-stdin"],
            passphrase + b"\n")
        sign(new)
        by_sq = t.merged(pq_cert, [pq_cert, alone], t.work / f"pq-{reason}.cert")
        added = t.work / f"pq-{reason}-added.cert"
        run([t.pqkeep, "pgp", "add-revocation", "-c", pq_cert, "--revocation", alone, "-o", added])
        for source, merged in (("sq", by_sq), ("pqkeep", added)):
            name = f"{reason}, added by {source}"
            info = run([*t.sq, "inspect", "--cert-file", merged]).stdout.decode()
            assert "Revoked:" in info and shown in info, f"{name}: {info}"
            assert not sq_encrypts(merged, f"{reason}-{source}"), f"sq encrypts to a revoked key: {name}"
            assert sq_accepts(old, merged) == older_valid, f"sq, older signature, {name}"
            assert not sq_accepts(new, merged), f"sq, later signature, {name}"
            interop.check_verdict(t, data, old, merged, (0 if older_valid else 7, 7), b"revoked")
            interop.check_verdict(t, data, new, merged, (7, 7), b"revoked")
            interop.check_recipient(t, merged, b"revoked")
        # The file from PQKeep alone.
        interop.check_verdict(t, data, old, alone, (7, 7), b"revoked")
        interop.check_recipient(t, alone, b"revoked")
