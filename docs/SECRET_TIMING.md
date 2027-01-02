# Do run time, branches or addresses depend on secrets?

This check (#640) looks for places where PQKeep or a library it uses branches on a secret, uses one as an address, or takes
longer for some secrets. It is run by hand; `timing/` is a separate Cargo project and not part of the program.

A result is "reported", "not reported under these conditions", "inconclusive" or "NOT TESTED". Even a run without reports
does not prove that the code is free of such dependencies.

## Method

```
cd timing && cargo build --locked --release && cd ..
ulimit -l 1048576                                       # locked memory for `run-kdf` and OpenPGP
python3 scripts/secret_timing.py timing/target/release/pqkeep-timing
TMPDIR=/dev/shm timing/target/release/pqkeep-timing time
```

- **Branches and addresses:** `scripts/secret_timing.py` runs each case under Valgrind. The secret is marked as undefined, so
  Memcheck reports every executed branch and address computed from it (as in ctgrind). The build has the release settings.
- **Run time:** `pqkeep-timing time` compares two classes of input in random order (Welch's t-test, as in dudect). It
  subtracts the median of every 100 consecutive samples, drops slow ones, repeats each measurement five times and reports
  only a difference with |t| > 4.5 that comes back. It prints the difference it could have seen.
- **Controls:** functions that leak on purpose must be reported, clean ones must not. Otherwise the result is
  "inconclusive". One leak is hidden in a refused AES-GCM decryption.
- **Expected reports** are listed in `scripts/secret_timing.py` with their place and reason. Anything else is "reported".
- Overflow checks are branches to a panic. In a run that finishes they went the same way every time, so they are listed
  separately.

Software AES: build with `RUSTFLAGS='--cfg aes_backend="soft" --cfg polyval_backend="soft"'` into another target directory.

## Operations

"Promise" is what the README, the crate documentation or the source says; "none found" means no statement there.

| Operation | Promise | Varies by design |
|---|---|---|
| AES-256-GCM (container, OpenPGP) | `aes`: software version constant-time; `ghash`: needs a CPU with constant-time multiplication | accept or refuse |
| AES-256-OCB (OpenPGP) | `ocb3`: not thoroughly assessed | accept or refuse |
| AES key wrap (OpenPGP) | `aes-kw`: none found | accept or refuse |
| HKDF-SHA256 | none found | – |
| X25519, Ed25519 | `curve25519-dalek`, `ed25519-dalek`: constant-time logic | X25519: refuses an all-zero result |
| X448, Ed448 | `x448`, `ed448-goldilocks`: none found | – |
| ML-KEM-768/1024 | `ml-kem`: none found; the source compares and selects with `ctutils` | sampling of the public matrix |
| ML-DSA-65/87 | `ml-dsa`: none found | rejection sampling of matrix, secret vectors, challenge and signature |
| Argon2id | names only Argon2i as resistant | addresses depend on the passphrase from the second half of the first pass on |
| Passphrase (UTF-8, NFKC, rules) | – | everything; only on the own computer |
| Decrypted OpenPGP packets | – | packet types and lengths, after authentication |

## Result

Commit 9eaa160 (rPGP 0.23.1), 2026-12-30.

| Platform | AES | Branches and addresses | Run time |
|---|---|---|---|
| x86_64, Valgrind 3.22.0 | AES-NI | only expected reports | not reported under these conditions |
| x86_64, Valgrind 3.22.0 | software | only expected reports | not reported under these conditions |
| aarch64 (Cortex-A53), Valgrind 3.27.1 | software | only expected reports | not reported under these conditions |
| aarch64 | hardware | NOT TESTED | NOT TESTED |
| x86_64 | VAES, AVX-512 | NOT TESTED | NOT TESTED |

After the update to `ml-kem` 0.3.8 and `keccak` 0.2.4, which bring AVX2, AVX-512 and NEON code, the ML-KEM cases and the
OpenPGP cases were run again on 2027-01-02, run time only for refused ML-KEM ciphertexts:

| Platform | ML-KEM and Keccak | Branches and addresses | Run time |
|---|---|---|---|
| x86_64 (no AVX), Valgrind 3.22.0 | portable | only expected reports | not reported under these conditions |
| aarch64 (Cortex-A53), Valgrind 3.27.1 | NEON (ML-KEM) | only expected reports | not reported under these conditions |
| aarch64 | SHA-3 instructions (Keccak) | NOT TESTED | NOT TESTED |
| x86_64 | AVX2, AVX-512 | NOT TESTED | NOT TESTED |

A tag that is wrong only in its last byte and a random one differ by less than about 1 ns (GCM, x86_64). The container shows
differences only from about 1 µs, whole OpenPGP messages only from one to several milliseconds.

If a control fails, the whole run does not count. Two earlier runs on x86_64 were discarded: in the leak hidden in AES-GCM one
of five repeats had the opposite sign. The likely cause is a change of the CPU's speed within a repeat: of the slower part, the
crop then keeps only the faster class. A test with artificial samples reproduces this, and subtracting the medians prevents it.
All runs in the table use this correction.

## Limits

- Only code that ran is judged, with the compiler version and settings of the build.
- Memcheck does not see instructions whose duration depends on their data. A search of both builds found no division in the
  code of AES, the curves, ML-KEM and ML-DSA; other such instructions were not checked.
- Everything computed from a secret seed counts as secret, also public keys. Memcheck also merges reports with the same
  innermost calls.
- Not covered: the age format, the passphrase rules of the command line, a message with several recipient packets for the same key.
- Speculative execution, power consumption and radiation are out of scope.
