# Former patches and RustCrypto

Which of the 17 patches PQKeep carried until December 2026 would fit the
[RustCrypto rules](https://github.com/RustCrypto/meta/blob/26190bf28ff4523f2fd8cd3c41c0327ce9a5bd06/AGENTS.md)?
PQKeep no longer needs any of them, because [`secretrun`](SECRETRUN.md) protects the unmodified crates.

State on 2026-12-26: candidate 1 is submitted as [MACs#292](https://github.com/RustCrypto/MACs/pull/292); measurements for candidate 2 are
added to [password-hashes#957](https://github.com/RustCrypto/password-hashes/issues/957).

Read on 2026-12-26 at these commits: MACs `a6aa941`, KDFs `4195fe8`, password-hashes `b26f94f`, KEMs `0efc282`,
signatures `32a8d31`, block-ciphers `f57bf6f`, AEADs `48829f5`, universal-hashes `eeae3f3`, hashes `05a57b2`, XOFs `1e2fcf9`,
sponges `b8020aa`, utils `16f2335`, formats `5c1cd0e`.

## The rules in short

- No blanket wiping of stack temporaries ([meta#38](https://github.com/RustCrypto/meta/issues/38), open).
- Welcome: a missing `zeroize` feature forward, or a fix for secret state that a type owns.
- Zeroization is never a private security report; a small public pull request is preferred.
- Search open and closed issues first. If the problem is known, add to the existing work.
- No new dependencies or tools; keep MSRV, targets and `no_std`.

## Result per patch

| Patch | What it did | Fits? | State upstream |
|---|---|---|---|
| hmac | caller's scratch; wipe `opad` on drop | scratch: no. Owned key block: **yes** | `Hmac` done ([MACs#287](https://github.com/RustCrypto/MACs/pull/287)); `SimpleHmac` submitted, see candidate 1 |
| argon2 | caller's memory; wipe blocks | scratch: no. Owned heap blocks: **yes** | known, open ([password-hashes#957](https://github.com/RustCrypto/password-hashes/issues/957)), see candidate 2 |
| hkdf | first block without own copies | no | declined twice ([KDFs#215](https://github.com/RustCrypto/KDFs/issues/215), [#224](https://github.com/RustCrypto/KDFs/pull/224)) |
| aes | caller's scratch for the portable backend | no | key schedule is wiped on drop; temporaries declined ([block-ciphers#606](https://github.com/RustCrypto/block-ciphers/issues/606)) |
| aes-gcm | fixed workspace | no | feature forward and `ZeroizeOnDrop` done ([AEADs#827](https://github.com/RustCrypto/AEADs/pull/827)) |
| ghash, polyval | caller's scratch | no | owned state is wiped with `zeroize` |
| ml-kem, module-lattice | caller's workspace | no | feature forward done ([KEMs#474](https://github.com/RustCrypto/KEMs/pull/474)); keys are wiped on drop |
| ml-dsa | caller's workspace | no | feature forward done ([signatures#1473](https://github.com/RustCrypto/signatures/pull/1473)) |
| sha3, shake, sponge-cursor | scratch inside the type | no | owned state is wiped with `zeroize` |
| keccak | caller's scratch | no | holds no secret state of its own |
| blake2 | scratch inside the type | no | owned state is wiped with `zeroize` |
| base64ct | caller's scratch for the remainder | no | `Encoder` and `Decoder` hold up to 3 bytes; no `zeroize` feature, so wiping would need a new dependency |
| serde_json | caller's scratch in the parser | not RustCrypto | not examined |

The remaining patches `age` and `age-core` do not concern RustCrypto.

## Candidate 1: `SimpleHmac` keeps the padded key

[`SimpleHmac`](https://github.com/RustCrypto/MACs/blob/a6aa941/hmac/src/simple.rs) stores `opad_key`, and `SimpleHmacReset`
also `ipad_key`: the key block XOR a public constant. With the `zeroize` feature the inner hash is wiped on drop, these
fields are not. All other MACs of that repository wipe their state.

- **Change:** wrap the fields in a private type that wipes on drop, and add `ZeroizeOnDrop` for both types. 4 files,
  +49/−16 lines, no dependency change. A `Drop` on `SimpleHmac` itself does not compile, because `finalize_into` moves the
  digest out.
- **Tested** on `x86_64` Linux: the extended `tests/zeroize.rs` does not compile before (E0277) and passes after. A
  separate check reads the storage after drop: padded key found before, not after, with SHA-256 and BLAKE2b. All
  `hmac` tests pass with Rust 1.85 and 1.100.1 and every feature set; `thumbv7em-none-eabi` builds.
- **Cost:** 1.75 to 1.77 µs per `SimpleHmac<Blake2b512>` of 4 bytes (Celeron N3350), about 1 %.
- **Not covered:** `get_der_key` and the block in `new_from_slice` remain stack temporaries, as the rules intend.
- **Related:** [MACs#289](https://github.com/RustCrypto/MACs/issues/289) (closed) says the hash's `zeroize` feature is
  sufficient; that holds for `Hmac`, not for `SimpleHmac`. KDFs#224 names `SimpleHmac` as not covered.

## Candidate 2: `argon2` frees its memory without wiping

`Argon2::hash_password_into` allocates the blocks itself; `Blocks::drop` frees them unwiped even with `zeroize`.

- **Already reported** on 2026-11-25 as password-hashes#957 by somebody else. Another contributor opened the pull
  request password-hashes#964 on 2026-12-29 (open, no review as of 2026-12-30), so PQKeep submits none of its own.
- **Change:** 6 lines in `Blocks::drop` plus one test, no dependency change.
- **Tested** on `x86_64` Linux: the test inspects the memory right before it is freed. Before: 1,044,503 of 1,048,576
  bytes are not zero; after: 0. All `argon2` tests pass with Rust 1.87 and 1.100.1.
- **Why it matters:** with one lane, the output can be recomputed from the last block alone. Tested: a program
  did so from the freed memory before the change, and could not after it.
- **Cost** (median, Celeron N3350, one lane):

| Memory, passes | Before | After |
|---|---|---|
| 19 MiB, 2 | 83 ms | 87 ms (+5 %) |
| 64 MiB, 3 | 482 ms | 494 ms (+2 %) |
| 256 MiB, 3 | 1,975 ms | 2,010 ms (+2 %) |

- **Related:** [scrypt#961](https://github.com/RustCrypto/password-hashes/pull/961) (open) does the same for scrypt and shows
  how the maintainers see it. [password-hashes#933](https://github.com/RustCrypto/password-hashes/pull/933) wiped stack
  buffers and was declined.

## Search and its limits

GitHub search over the whole organization, all states: `SimpleHmac zeroize`, `SimpleHmac`, `opad_key`, `argon2 zeroize`,
`argon2 dealloc`; in addition `zeroize` in 13 repositories. All open issues and pull requests of MACs, KDFs and
password-hashes were read by title, the matching ones in full. No advisory for either candidate. Not searched: chat (Zulip),
forks, unpushed work.
