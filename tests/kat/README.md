# Known-answer tests

Public synthetic test bytes only; no real keys. The expected values were generated independently of
the Rust code.

- **Argon2id:** RFC 9106 section 5.3 as constants in `crates/pqkeep-container/src/crypto/kdf_tests.rs`. Reference values for
  `derive()` (64 MiB, t=3, p=1/4, passphrase 32×0x01, salt 32×0x02) come from the Argon2 authors' C
  implementation via `argon2-cffi` 25.1.0 / `argon2-cffi-bindings` 26.1.0 (`hash_secret_raw`, `Type.ID`,
  version 19); constants in `tests/crypto_kat.rs`.
- **`hash_workspaces.json`** (SHA3/SHAKE): bytes `(i*29+7)&255`, lengths
  0/1/7/8/71/72/73/135/136/137/167/168/169/511, from Python `hashlib` with the OpenSSL version named in
  the file. The tests cover all rate boundaries, split calls, empty reads and output sentinels.
- **`aead_workspaces.json`** (AES-256-GCM): 72 cases from Python `cryptography` 41.0.7. Key byte
  `(i*13+7)&255`, nonce byte `(i*19+11)&255`, message byte `(i*29+3)&255`, AAD byte `(i*17+5)&255`;
  message lengths 0/1/15/16/17/31/32/33/63/64/65/1024 times AAD lengths 0/1/15/16/17/65. The expected
  ciphertext includes the 16-byte tag.
- **`argon_hash_workspaces.json`** (BLAKE2b): 512 cases from Python `hashlib.blake2b`, digest sizes 1..64,
  message lengths 0/1/127/128/129/255/256/1024, plus seven 32-byte digests for the little-endian `u32`
  framing.
- **`argon_operation_workspaces.json`** (Argon2id 1.3): 76 vectors from the system C library libargon2-1
  0~20190702+dfsg-4build1; binary SHA-256, input formulas and sources are in the file. Lanes
  1/2/4/8/16, passes 1/2/3, outputs 4/16/32/64/65/128/1024, with and without secret and associated data.
