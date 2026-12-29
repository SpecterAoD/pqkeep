//! Help topics in English.

/// (name, text).
pub const TOPICS: [(&str, &str); 6] = [
    (
        "passphrase",
        "PASSPHRASE\n\n\
Rules for new passphrases:\n\
  - at least 16, at most 1024 characters (Unicode characters after NFKC, not bytes)\n\
  - lowercase and uppercase letter, digit, special character (space/punctuation count)\n\
  - no repetitions (aaaa), sequences (1234, abcd) or keyboard rows (qwerty)\n\
  - common passwords/words may make up at most one third\n\
  - estimated strength at least 128 bits (fit for post-quantum use; up to 256 with --min-bits)\n\n\
Input only hidden in the terminal or via --passphrase-stdin, never as an argument.\n\
Safest: pqkeep passphrase (32 characters; length selectable: pqkeep passphrase 40).\n\n\
Example:\n  pqkeep passphrase --length 32 --no-ambiguous",
    ),
    (
        "algorithms",
        "ALGORITHMS\n\n\
  age        mlkem768x25519 (ML-KEM-768 with X25519)\n\
  OpenPGP    ML-KEM-768+X25519 and ML-DSA-65+Ed25519 (RFC 9980);\n\
             pqkeep pgp keygen --level 5: ML-KEM-1024+X448 and ML-DSA-87+Ed448\n\
  Container  AES-256-GCM; Argon2id derives the key from the passphrase (256 MiB or\n\
             1 GiB)\n\n\
Private keys are stored as a compact seed. The libraries are not FIPS 140 validated\n\
and not externally audited.\n\n\
Example:\n  pqkeep age keygen --name \"Jane Doe\" --out jane.key.json",
    ),
    (
        "container",
        "CONTAINER (KEY FILE)\n\n\
JSON file with algorithm, fingerprint, creation time, metadata, public key and the\n\
passphrase-encrypted private part.\n\
CAUTION: metadata (name, organisation …) is NOT encrypted, only protected against\n\
modification. Mode 0600.\n\
\n\
Example:\n  pqkeep inspect jane.key.json",
    ),
    (
        "files",
        "FILES\n\n\
pqkeep age and pqkeep pgp encrypt a file for one or more recipients; pqkeep pgp also\n\
signs and verifies (detached signature).\n\
Encryption and decryption never overwrite and publish nothing on errors.\n\
The approximate size stays visible. Timestamps and permissions are not kept.\n\
Originals are not deleted.\n\n\
Example:\n  pqkeep age encrypt report.pdf --recipient age1pq1… -o report.age\n  pqkeep age decrypt report.age --key jane.key.json -o report.pdf",
    ),
    (
        "security",
        "SECURITY AND LIMITS\n\n\
  - Memory pages holding secrets are locked (no swap), core dumps are\n\
    disabled. Incomplete page locking fails; wiping retains compiler/OS limits.\n\
  - Protection covers stolen files, not malware on the computer.\n\
  - Recommended: full-disk encryption, encrypted swap, no hibernation.\n\
  - Get public keys over a way you already trust. Comparing fingerprints\n\
    by eye or by phone is the last resort.\n\
  - Do not run as root.\n\n\
Example:\n  pqkeep --verbose inspect jane.key.json",
    ),
    (
        "verify",
        "VERIFYING RELEASES\n\n\
Every release (including betas) is signed and published with checksums.\n\
  sha256sum -c SHA256SUMS\n\
  gh attestation verify <file> --repo SpecterAoD/pqkeep\n\
  cosign verify-blob … (see README)\n\
\n\
Example:\n  sha256sum -c SHA256SUMS",
    ),
];
