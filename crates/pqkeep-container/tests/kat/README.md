# Known-answer tests

Public synthetic test bytes only; no real keys. The expected values were generated independently of
the Rust code.

- **Argon2id:** RFC 9106 section 5.3 as constants in `src/crypto/kdf_tests.rs`. Reference values for
  `derive()` (64 MiB, t=3, p=1/4, passphrase 32×0x01, salt 32×0x02) come from the Argon2 authors' C
  implementation via `argon2-cffi` 25.1.0 / `argon2-cffi-bindings` 26.1.0 (`hash_secret_raw`, `Type.ID`,
  version 19); constants in `crypto_kat.rs`. The value for the
  profile `hardened` there (1 GiB, t=4, p=1) comes from libargon2 (package as below).
- **`sha3_256.json`:** bytes `(i*29+7)&255`, lengths
  0/1/7/8/71/72/73/135/136/137/167/168/169/511, from Python `hashlib` with the OpenSSL version named in
  the file.
- **`aead_workspaces.json`** (AES-256-GCM): 72 cases from Python `cryptography` 41.0.7. Key byte
  `(i*13+7)&255`, nonce byte `(i*19+11)&255`, message byte `(i*29+3)&255`, AAD byte `(i*17+5)&255`;
  message lengths 0/1/15/16/17/31/32/33/63/64/65/1024 times AAD lengths 0/1/15/16/17/65. The expected
  ciphertext includes the 16-byte tag.
- **`argon2id.json`** (Argon2id 1.3): 76 vectors from the system C library libargon2-1
  0~20190702+dfsg-4build1; binary SHA-256, input formulas and sources are in the file. Lanes
  1/2/4/8/16, passes 1/2/3, outputs 4/16/32/64/65/128/1024, with and without secret and associated data.
- **`keyfile_v1.json`** (key file, format version 1): written by `keyfile_v1.py` from [KEY_CONTAINER.md](../../../../docs/KEY_CONTAINER.md)
  with the system library libargon2 0~20190702+dfsg-4build1 and Python `cryptography` 41.0.7. Valid files, files protected in a
  different way (Argon2i, other domain tag, header not authenticated) and other format versions. The key kind is the one
  of the tests, `TEST-SHA3-256`: the "public key" is the SHA3-256 of the content.
