# secretrun: overview for reviewers

One page for people who know RustCrypto and do not know PQKeep. API and full list of tests:
[`crates/secretrun/README.md`](../crates/secretrun/README.md). As of 2026-12-27, no external review.

## Problem

A cipher leaves copies of keys and plaintext in dead stack frames, freed heap memory and registers. Wiping named
variables does not reach the copies the compiler makes, and patching every crate is not maintainable: PQKeep carried 17
patched RustCrypto and serialization crates for this until December 2026. They are gone.

## Approach

The caller wraps the whole operation; the crates inside stay unmodified.

1. `run` switches to its own stack; the 1 MiB below it is inaccessible. The memory comes from `memfd_secret`, or, only if
   the caller allows it, from `mmap` with `mlock`.
2. The global allocator serves allocations of the calling thread from a second region of the same kind.
3. When the closure returns or unwinds, heap region, registers and stack are wiped, in this order. The registers
   come before leaving the secret stack, so that a signal during the wipe finds nothing in them.

This moves the wipe to the end of the operation, as preferred in
[RustCrypto/meta#38](https://github.com/RustCrypto/meta/issues/38). It works on stable Rust. It is not a replacement for
the [compiler support discussed there](https://internals.rust-lang.org/t/pre-pre-rfc-zeroize-on-return-for-function-boundary-zeroization/24796),
which would also cover `no_std`.

## Minimal example

```rust
use aes_gcm::{Aes256Gcm, aead::{AeadInOut, KeyInit}};
use secretrun::{Error, Limits, Public, SecretAlloc, SecretBytes, run};

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

fn seal(key: &SecretBytes, nonce: [u8; 12], message: &mut SecretBytes) -> Result<Option<Public<[u8; 16]>>, Error> {
    run(Limits::kib(64, 64), (key, message, Public(nonce)), |(key, message, Public(nonce))| {
        let cipher = Aes256Gcm::new_from_slice(key.expose()).ok()?;
        let tag = cipher.encrypt_inout_detached(&nonce.into(), b"", message.expose_mut().into());
        tag.ok().map(|tag| Public(tag.into())) // leaves the call only if marked as public
    })
}
```

Complete program with test: [`examples/aes-gcm`](../examples/aes-gcm).

## Limits

- Linux with `std` on `x86_64` and aarch64. Windows on `x86_64` only with
  [weaker protection](../crates/secretrun/README.md#windows), which the caller must permit. The program must install the
  allocator.
- Secrets go in and out through `SecretBytes`. The function captures nothing, and the compiler rejects every other input,
  and returned numbers and arrays, unless they are marked `Public`. It cannot see whether the mark is true: a secret in
  `Public` lies in ordinary memory and is not wiped.
- Only the calling thread. Argon2 with its `parallel` feature leaves copies in the `rayon` threads.
- Registers of AMX, SME and APX are not cleared; there was no hardware to test it.
- **Signals.** During the call the registers of the interrupted code are saved on a locked stack, also for handlers with
  `SA_ONSTACK`. What a handler copies elsewhere is not wiped, and it must not leave the call with `longjmp`.
- Untested: valgrind, sanitizers other than AddressSanitizer (it runs with the fuzz target `hardened_run`), and hardware
  shadow stacks (CET, GCS). The stack switch comes from `psm`.
- No protection against root with code execution, the kernel, code in the same process, or side channels.
- Killing the process wipes nothing.

## Measurements

**Residue.** Unmodified crates from crates.io, called directly and in `run`, then a search of the readable process memory
for known secret values. In every run the direct call left copies.

| Operation | Runs per case and machine | Runs with a copy found after `run` |
|---|---|---|
| AES-256-GCM, also with a wrong tag | 100 | 0 |
| ML-KEM-768, also with a rejected ciphertext | 100 | 0 |
| ML-DSA-65; HKDF and HMAC; X25519; Ed25519 | 100 | 0 |
| Argon2id, 1 or 4 lanes on one thread | 100 | 0 |
| Argon2id, 4 lanes with `parallel` | 100 | **100** |

Machines: `x86_64` without AVX (Celeron N3350), `x86_64` with AVX2 or AVX-512 and aarch64 (GitHub runners), December 2026.
Code and raw results: branch
[`experiment/unpatched-providers`](https://github.com/SpecterAoD/pqkeep/tree/experiment/unpatched-providers/experiments/unpatched-providers).

"Not found" means: no plain copy of a searched value in readable memory. The search does not see registers, kernel memory,
values during the call, other encodings or fragments below 8 bytes.

**Time.** AES-256-GCM, median of 501 calls, Celeron N3350, rustc 1.100.1:

| Message | Direct | In `run` |
|---|---|---|
| 64 bytes | 1.4 µs | 178 µs |
| 4 KiB | 37 µs | 217 µs |
| 1 MiB | 9.7 ms | 10.4 ms |

The cost is per call to `run`, not per cipher call, and grows with the heap size.

**Repeat it**, in `examples/aes-gcm`: `cargo test` for the memory search, `cargo run --release --bin cost` for the times.
Both need `memfd_secret` and a sufficient memlock limit (`ulimit -l`).

## Open questions

1. Is a global allocator acceptable for a library of this kind, or should the heap part be separate?
2. Should `run` block signals, or give the signal stack the same protection? Blocking delays signals during long calls.
3. Is inline assembly after the call sufficient to clear the registers?
4. Is there a case where the search reports nothing although a copy remains, apart from those listed above?
5. Would a wipe-only mode without `memfd_secret`, usable on more platforms, be more useful to others?
