# Issue #478: hybrid age file profile

`pqkeep age encrypt SOURCE --recipient AGE1... --out FILE` and
`pqkeep age decrypt SOURCE --identity KEYFILE --out FILE` use age's
`mlkem768x25519` recipient. They operate on single regular files. This is a
separate age format: existing `.pqkf` formats and key IDs are unchanged.

The adapter accepts only `age::pq::Recipient` and `age::pq::Identity`, limits
recipients to 64 and key files to 4 KiB, and requires private key-file
permissions. Source files are opened without following final symlinks. The
existing `TempOutput` publishes without overwriting only after the age stream
finishes, the decryptor reaches authenticated EOF, and the output is synced.
Cryptographic work runs on a locked 512 KiB stack and within a locked 4 MiB
`SecretAlloc` heap scope; setup failure refuses the operation.

Dependencies: local source copies of age/age-core 0.13.0 and i18n-config
0.4.8, with the three source diffs in `vendor/patches/issue-478/`
(`age-stream.patch`, `age-core-sysrng.patch`, `i18n-config-toml.patch`).
The age and age-core sources retain the upstream
Apache-2.0/MIT license texts. `i18n-config` retains its MIT license. The
`i18n-config` patch removes unmaintained `basic-toml` in favor of `toml`.
Cargo's patch table unifies the product's ML-KEM/Keccak/SHA3 graph and its
base64ct/HKDF/HMAC instances.

The vendored age test vectors and test-only modules containing fixed vectors
or published example private keys are excluded from the product branch. The
full upstream test suite was checked in the isolated probe before integration;
product tests for
interoperability, I/O failures, and memory residue live in this repository.

This profile does not provide key generation, armored input, directory
archives, async streaming, or a new native `.pqkf` suite. The 4 MiB arena
bound has been measured only for synchronous forward streaming in the
isolated probe; ARM64, product-level process residue, fault/race behavior,
and independent review remain acceptance gates before release.
