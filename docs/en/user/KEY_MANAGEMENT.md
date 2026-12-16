# Key management

**English** | [Deutsch](../../de/user/KEY_MANAGEMENT.md)

**Backup:** both the key file (`*.key.json`) and the passphrase are required – there is **no
recovery** and no backdoor. Keep the key file in at least two separate places; the file is encrypted
with AES-256-GCM, but its **metadata** is plaintext. Store the passphrase separately from the file
(password manager or paper in a safe place). Public keys are not secret and can be re-created with
`pqkeep export`. Recipient-mode `.pqkf` files can **only** be opened with the matching key file.

**Factor file** (optional, `pqkeep factor --out <path>`, then `--factor-file <path>`): 32 random
bytes required in addition to the passphrase. Keep it apart from key file and passphrase (e.g. on a
USB stick) and back it up in a second place. If it is lost, **nothing** protected with it can be
opened again – not even with the right passphrase. It must belong to you and be readable by you
only (Linux: `chmod 600`; Windows: access list only for the own account, SYSTEM and
Administrators, #129). On a medium without effective permissions (e.g. a FAT USB stick mounted
with `fmask=022`) creating and using it needs `--allow-unprotected-target` each time; better mount
with `umask=077`. pqkeep never overwrites it and never shows its content. Whoever can copy
it holds the factor – it protects against a guessed or captured passphrase, not against malware on
your own machine. Files and keys with a factor file (format v2) cannot be opened by older pqkeep
versions. The menu ("Create factor file"), the guided flows and the context menu offer it too and
ask for it when decrypting or signing only if the file or the key requires it.

**Changing the passphrase:** `pqkeep rekey FILE --out NEW` changes the protection of a key file
without changing the key or its ID. A confirmed in-place replacement requires a new exact encrypted
backup; the v2 factor and KDF stay the same by default. Old copies of the key file are not revoked.
[Instructions and limits](REKEY.md).

**Rotation and expiry:** keys carry a creation date but no expiry. Replace encryption keys (ML-KEM)
roughly every 1–2 years or immediately on suspected compromise: create a new key, share the new
public key (confirm the fingerprint over a second channel), re-encrypt data, retire the old key last.
A compromised key affects all files encrypted with it, including old copies.

**Deletion:** secure deletion is **unreliable** on SSDs and modern file systems. The protective
principle is encryption instead of deletion; PQKeep deliberately does not delete originals.

**Fingerprints:** confirm a recipient's fingerprint (`pqkeep inspect anna.pub.json`) over a second
channel before encrypting for them.
