# Key management

**Backup:** both the key file (`*.key.json`) and the passphrase are required – there is **no
recovery** and no backdoor. Keep the key file in at least two separate places; the private key in it is
encrypted with AES-256-GCM, but its **metadata** is plaintext. Store the passphrase separately from the
file (password manager or paper in a safe place). Public data is not secret and can be created again
with `pqkeep age recipient` or `pqkeep pgp export`. Files encrypted for a key can **only** be opened
with the matching key file.

**Changing the passphrase:** `pqkeep rekey FILE --out NEW` changes the protection of a key file
without changing the key or its ID. Replacing the file in place requires a new exact encrypted backup.
Old copies of the key file are not revoked. [Instructions and limits](REKEY.md).

**Rotation and expiry:** keys carry a creation date but no expiry. Replace encryption keys roughly
every 1–2 years or immediately on suspected compromise: create a new key, share the new recipient or
certificate (confirm it over a second channel), re-encrypt data, retire the old key last. A compromised
key affects all files encrypted for it, including old copies.

**Deletion:** secure deletion is **unreliable** on SSDs and modern file systems. The protective
principle is encryption instead of deletion; PQKeep deliberately does not delete originals.

**Checking identity:** before encrypting for someone, compare the age recipient or the OpenPGP
fingerprint over a second channel, for example by phone.
