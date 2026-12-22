# Experiment: unmodified crypto crates inside `hardened::run`

Question: can `hardened::run` execute **unmodified** crates from crates.io so that afterwards no test secret is found
outside the protected memory? Experiment only, never merged into `main`.

- `original/` uses the crates as published, `patched/` the ones from `vendor/`. Each is its own workspace, so the root
  `[patch.crates-io]` does not apply. Evidence: `results/cargo-tree-*.txt`, checksums in `original/Cargo.lock`.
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
(cd original && cargo build --release --locked)
(cd patched && cargo build --release --locked)
sudo prlimit --pid $$ --memlock=2147483648:2147483648
python3 measure.py original/target/release/probe patched/target/release/probe results/aes-gcm-x86_64.json 100
```

## What "not found" does not cover

Only this test found nothing. The scanner reads writable memory of its own process after the call. It does not see
CPU registers, kernel buffers, swap or core dumps of other moments, values that exist only during the computation,
other representations (for example bitsliced keys in the patched AES) or fragments shorter than 8 bytes.
