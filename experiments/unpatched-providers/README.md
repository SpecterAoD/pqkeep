# Experiment: unmodified crypto crates inside `hardened::run`

Question: can `hardened::run` execute **unmodified** crates from crates.io so that afterwards no test secret is found
outside the protected memory? Experiment only, never merged into `main`.

- `original/` uses the crates as published, `patched/` the ones from `vendor/`. Each is its own workspace, so the root
  `[patch.crates-io]` does not apply. Evidence: `results/cargo-tree-*.txt`, checksums in `original/Cargo.lock`.
- `.cargo/config.toml` replaces the operating system's random source by `src/random.rs` (known values), nothing else.
- `src/` is shared. The scanner is the existing `tests/common/residue.rs`.
- `needles.py` computes the search patterns in a separate process and passes them on inverted only.
- `measure.py` starts one fresh process per run and holds the pass criteria, fixed before measuring.

| Variant | Meaning |
|---|---|
| A | deliberately leaked copies on the stack and in the heap, in every process; must always be found |
| B | original crate, called directly |
| C | original crate inside `hardened::run` |
| D | patched crate inside `hardened::run` |
| null | the harness without any crypto call; must leave nothing |

## Reproduce

Needs Linux with `memfd_secret`, Python with `cryptography`, and enough `RLIMIT_MEMLOCK`.

```sh
sudo prlimit --pid $$ --memlock=2147483648:2147483648
for v in original patched; do
  (cd $v && cargo build --release --locked)
  (cd $v && cargo build --release --locked --features parallel --target-dir target-parallel)
done
for a in aes-gcm ml-kem-768 argon2id-p1 argon2id-p4 age-pq openpgp-pqc; do
  python3 measure.py $a original/target/release/probe patched/target/release/probe results/$a-$(uname -m).json 100
done
a=argon2id-p4-threads
python3 measure.py $a original/target-parallel/release/probe patched/target-parallel/release/probe results/$a-$(uname -m).json 100
```

| Algorithm | Notes |
|---|---|
| `aes-gcm` | AES-256-GCM, 4 KiB; failure case: one flipped tag bit |
| `ml-kem-768` | key from seed, encapsulation, decapsulation through the general API; failure case: implicit rejection |
| `argon2id-p1`, `argon2id-p4` | 1 MiB, t=3, crate built without `parallel`: all lanes run one after the other in the calling thread |
| `argon2id-p4-threads` | same parameters, crate built with `parallel`: lanes run on `rayon` threads |
| `age-pq` | whole age files (`mlkem768x25519`, 131073 bytes): encrypt, decrypt, damaged last chunk, empty last chunk |
| `openpgp-pqc` | whole rPGP calls (RFC 9980, v6 key): encrypt, decrypt, damaged final tag, detached signature |

`age-pq` and `openpgp-pqc` run in 512 KiB stack and 4 MiB heap (`secret_stack::run` + `secret_heap::scope`), as PQKeep
does today; `hardened::Kind` has no variant for them yet. `needles.py` decrypts the files and verifies the signature
independently of the measured crates. The signature has a fixed creation time, otherwise it could not be recomputed.

The original age keeps state across calls: `rand::rng()` (thread-local, only used for "grease" stanzas) and the
translated messages. If they are first used inside the locked heap, the process aborts. The harness therefore uses both
once outside (`age_file::prepare`); the "cold" runs show what happens without it.

Argon2 has no failure case with a secret in flight: parameter errors are refused before the password is touched.

## Result

Tables: [`results/RESULTS.md`](results/RESULTS.md). AES-256-GCM, ML-KEM-768 and Argon2id without `parallel` passed on
x86_64 and aarch64. Argon2id with `parallel` failed in every run: `rayon` threads are not covered by `hardened::run`,
and each lane's last working block stays on their stacks. Building the crate without `parallel` avoids this.

Whole age and OpenPGP calls passed with unmodified crates on x86_64 with AVX-512 and on aarch64. age also passed on
x86_64 without AVX; OpenPGP was **not measured** there (run stopped) and has to be before its patches are removed.
age needs the preparation described above: without it, `encrypt` and `empty-chunk` aborted in 10 of 10 cold runs.

D uses PQKeep's current path for AES-GCM and Argon2 (caller-owned workspaces); for ML-KEM the general API of the
patched crate, because age and OpenPGP use that one.

## What "not found" does not cover

Only this test found nothing. The scanner reads writable memory of its own process after the call. It does not see
CPU registers, kernel buffers, swap or core dumps of other moments, values that exist only during the computation,
other representations (for example bitsliced keys in the patched AES) or fragments shorter than 8 bytes.
