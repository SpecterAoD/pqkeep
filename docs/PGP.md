# OpenPGP with post-quantum hybrid algorithms (RFC 9980)

`pqkeep pgp` creates OpenPGP v6 keys and reads and writes OpenPGP files with the
post-quantum hybrid algorithms of [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html):
ML-DSA-65+Ed25519 for signatures and ML-KEM-768+X25519 for encryption (#479), or, as an explicit
choice, ML-DSA-87+Ed448 and ML-KEM-1024+X448 (#501).
The OpenPGP implementation is [rPGP](https://github.com/rpgp/rpgp)
0.23 (MIT/Apache-2.0) on unmodified cryptographic crates.

## Commands

```sh
pqkeep pgp keygen -n "Backup server <backup@example.org>" -o pgp.key.json
pqkeep pgp keygen -n "Archive <archive@example.org>" -o archive.key.json --level 5   # ML-DSA-87+Ed448, ML-KEM-1024+X448
pqkeep pgp export -k pgp.key.json -o backup.asc           # public certificate (ASCII armor), expires in two years
pqkeep pgp export -k pgp.key.json -o backup.asc --valid-days 365   # the same, expires in one year
pqkeep pgp encrypt backup.tar -r backup.asc -o backup.tar.pgp
pqkeep pgp encrypt mail.txt -r anna.asc -o mail.pgp --sign-with pgp.key.json   # signed inside the message
pqkeep pgp decrypt backup.tar.pgp -k pgp.key.json -o backup.tar
pqkeep pgp decrypt mail.pgp -k pgp.key.json -o mail.txt --verify-with anna.asc   # only if signed by anna.asc
pqkeep pgp sign report.pdf -k pgp.key.json -o report.pdf.asc
pqkeep pgp verify report.pdf -s report.pdf.asc -c backup.asc   # [VERIFIED] <fingerprint>
pqkeep pgp verify report.pdf -s report.pdf.asc -c backup.asc --strict   # key must still be valid now
pqkeep pgp revoke -k pgp.key.json --reason compromised -o revocation.asc   # makes the key unusable for whoever gets it
pqkeep pgp add-revocation -c anna.asc --revocation revocation.asc -o anna-revoked.asc   # certificate with the revocation
```

`keygen`, `export`, `decrypt`, `sign`, `revoke` and `encrypt --sign-with` accept `--passphrase-stdin` and the global
`--passphrase-file`. Up to 64 recipients per file (`-r` repeatable). `keygen`, `export`, `revoke` and `add-revocation` print the
OpenPGP v6 fingerprint; `verify` and `decrypt --verify-with` print the fingerprint of the signer's certificate.

### Level 3 or level 5

`keygen` creates a key of NIST level 3 unless `--level 5` is given. The level belongs to the key: every other command
takes it from the key file or certificate, needs no option and accepts both. A message may have recipients of both
levels; it is then only as strong as the weaker one. RFC 9980 requires every implementation to support level 3 and
only recommends level 5, so check that your recipients can read it. A level 5 signature is about 1.4 times as large (4741
instead of 3373 bytes), a certificate about 1.4 times.

## Protection

### Keys only in the PQKeep container

The secret key material (Ed25519 and ML-DSA-65 seeds, X25519 and the ML-KEM-768 seed, 160 bytes; level 5: Ed448 and
ML-DSA-87 seeds, X448 and the ML-KEM-1024 seed, 209 bytes)
lives only in a PQKeep key container: passphrase with Argon2id, AES-256-GCM,
algorithm ID `PGP-MLDSA65ED25519-MLKEM768X25519` or `PGP-MLDSA87ED448-MLKEM1024X448`. The container's creation time is the OpenPGP key
creation time, so the fingerprint is stable. `export` rebuilds the certificate with fresh
self-signatures; only public data leaves the container. There is no import of existing OpenPGP
secret keys.

### Only RFC 9980 algorithms

Before rPGP parses foreign data, PQKeep's own pre-filter reads only the packet headers and admits
nothing but v6 packets with RFC 9980 algorithms, SHA-2/SHA-3 (256/512) and SEIPD v2 with AES-256
in OCB/GCM mode. Legacy packet format, v4, RSA, DSA, NIST curves, password-encrypted data,
compression and trailing data are refused (exit code 1); in a signature file only the signatures concerned are skipped,
see below. Decryption keeps reading the very file handle the pre-filter checked. The pre-filter is fuzzed.

Marker, padding and unknown non-critical packets (types 40 to 63) are ignored wherever they are, as RFC 9580 (4.3,
5.8, 5.14) requires, and never reach rPGP outside the encrypted part (#648). They need a fixed length and count
towards the limits: 4096 packets, 1 MiB for a certificate or signature file and, around the encrypted data of a
message, 1 MiB in front of it and 1 MiB behind it.

### Authenticated output only

Decryption writes into a private temporary file and publishes it without overwriting only after the
encrypted data was authenticated to its end. A wrong key, tampering or truncation leaves no output
(exit code 3); write failures such as a full disk are I/O errors (exit code 1).

### Signature check

`pqkeep pgp verify` accepts a signature only from the key the signature names as issuer: the
primary key if a self-signature gives it the sign flag, or a signing subkey with RFC 9980 algorithm,
sign flag and valid back signature. Certification-only and authentication keys are refused
(exit code 7).

A signature file may contain several signatures (#648). One valid signature of the given certificate is enough, in any
order (RFC 9580, 5.2.5; RFC 9980, 3.3); every rule here applies to that signature. Signatures PQKeep does not allow
(classic, other version, unknown algorithm, damaged) are skipped and never reach rPGP; a post-quantum
signature next to a classic one can thus be verified, a classic one alone is refused as before. A file whose packets
cannot be separated is refused as a whole (exit code 1). More than 16 signatures that name a signing key of the
certificate: exit code 7, even if one of them is valid.

If none is valid, the error is the first in the file that says more than "signature invalid", such as an expired or
revoked key; if every signature was skipped, it is the reason for the first one.

### Signatures inside encrypted messages

`pqkeep pgp encrypt --sign-with KEY` signs with your own key file inside the encrypted part, so only recipients see the
signature (#619). It is made like the one of `pgp sign` and also names the
certificates of all recipients (*intended recipients*, RFC 9580). If signing fails there is no output; the message is
never written unsigned instead. Without the option the message is not signed.

`pqkeep pgp decrypt --verify-with CERT` checks the signature inside the message by the same rules as
`pgp verify` (without `--strict`) and writes the output only if it is valid (#619). One valid signature
of that certificate is enough; others are not reported as verified. No signature, an invalid one, one from
someone else, or more than 16 that may be from the certificate: exit code 7, no output. Signatures
in front of the data (old style) all count towards the 16. A signature packet over 8191 bytes, with more than 128
subpackets or with another signature embedded is invalid. A message that is damaged or announces a signature that is
missing cannot be decrypted (exit code 3).

Without the option nothing is verified: `pgp decrypt` warns on stderr if there is a signature; without a warning the
message is unsigned. In both cases nothing is known about the sender.

A recipient can encrypt the signed content again for someone else. `--verify-with` therefore refuses a signature that
names intended recipients unless your own certificate is one of them (exit code 7, no output); what counts is
the version and fingerprint of the primary key in the signed (hashed) part. If such an entry is damaged or names an
unknown key version, the signature is invalid. A signature without intended recipients is accepted, but does not show for
whom it was made. Without `--verify-with` intended recipients are not evaluated.

`pgp verify` refuses every detached signature that names intended recipients in its signed part (exit code 7): it is only
valid inside a message encrypted to one of them.

### Expiry and revocation

The newest valid self-signature decides on expiry and flags, whatever its position in the file (#499).
Self-signatures from the future, or whose own lifetime is over, do not count as long as there is a
valid one. An expired *key* does not fall back to older self-signatures.

- **Encryption:** the certificate and an encryption subkey with an encryption flag must be valid now.
  Otherwise PQKeep names the reason and writes nothing (exit code 1). Your own old files can still
  be decrypted.
- **`verify` (default):** the key must have been valid when the signature was made. Signatures from
  before the expiry stay valid. A revocation as *superseded* or *retired* keeps older signatures
  valid; one as *compromised*, without a reason or with any other reason invalidates all of them.
- **`verify --strict`:** the key must also be valid now; an expired or revoked key always means
  "invalid".
- An expired signature, or one whose time does not fit the key or lies in the future, is invalid.
  Times may be up to 300 seconds ahead of the system clock.

The signature time is set by the signer. Whoever steals an expired or retired key can backdate
signatures; the default check cannot detect that. Revoke a stolen key as *compromised*, or use
`--strict`. PQKeep only knows revocations contained in the certificate file: it never contacts a key
server, so obtain current certificates.

Only the key itself can revoke a certificate. PQKeep ignores a revocation in the file that the key did not make, and
also a damaged one (#650).

#### Revoking your own key

`pgp revoke` writes a revocation certificate (RFC 9580, 10.1.2): the public primary key and a signed statement with the
reason and the time. `--reason` is required:

| Reason | Use it if | Older signatures |
|---|---|---|
| `compromised` | someone else has or may have the key | all become invalid |
| `superseded` | a new key replaces this one | stay valid |
| `retired` | the key is no longer used | stay valid |

**A revocation cannot be undone.** Creating the file changes nothing yet, not even your key file. It takes effect for
everyone who receives it and adds it to your certificate.

- **Prepare one in advance:** create one as `compromised` right after `keygen` and keep it apart from the key file, for
  example on a USB stick in a safe place. Without the key file or the passphrase you can no longer create one.
  Whoever finds the file can make your key unusable, but cannot sign or decrypt with it.
- **Create `superseded` and `retired` only when you need them:** the time of the revocation is when the file was made.
  Signatures made after that are invalid, also those from before you sent it out.
- **Distribute it** to everyone who has your certificate, by the same ways. PQKeep does not contact a key server. The file
  contains no name; the recipient recognises the key by the fingerprint that `revoke` prints.
- **What recipients do:** `pgp add-revocation -c CERT --revocation FILE -o NEW` writes a new certificate that contains the
  revocation (#659); use it instead of the old one. With `sq`, `sq cert import revocation.asc` adds it to the certificate
  in the store. PQKeep refuses to encrypt to a revoked certificate and to the revocation file itself.
- **Older signatures:** the revocation file alone does not contain the settings of the key, so PQKeep then refuses every
  signature, whatever the reason. The table applies to a certificate that contains the revocation, so do not
  just replace the certificate with the file.
- **Afterwards** you can still decrypt your old files. PQKeep does not remember the revocation: it does not stop you from
  signing or exporting with the key file, and a new export does not contain the revocation; add it with
  `pgp add-revocation`. `rekey` does not replace a
  revocation: a stolen copy keeps its old passphrase.

`pgp add-revocation` needs no passphrase and changes neither input file. It accepts only a revocation of the whole key that
the key itself made. If the file belongs to another key, contains no such revocation or is damaged, nothing is written (exit
code 1); an existing target is not overwritten (exit code 5). The source may also be a revoked certificate of the same key;
only its revocations are added, revocations already in the certificate stay. Marker, padding and unknown packets and
invalid revocations are left out of the new file.

#### Expiry of your own certificate

A certificate from `pgp export` expires after two years (#649); NIST SP 800-57 recommends one to two years for
encryption keys. `--valid-days DAYS` (1 to 730) sets an earlier end. It applies to the signing and the encryption key, counts from
today and is printed. To extend it, export again before the end and send out the new file: the fingerprint stays the
same and the newest export counts, also with an earlier end. Signatures made before the new export stay valid: the
certificate also contains a self-signature dated to the creation of the key, with the same end.

The end is only in the certificate, not in the key file. Afterwards you can still decrypt everything, and signatures
made before stay valid. PQKeep does not stop you from signing after the end, but others will refuse
those signatures until they have a newer certificate. An expiry does not help against a stolen key: whoever has it can
extend it too.

### Locked memory

Key derivation, signing, session keys and decryption run on a locked stack and in a locked heap
scope; if locking fails, nothing runs. A test scans a fresh process for plaintext and seed bytes
outside locked memory after encryption with and without a signature, revocation, decryption and a late authentication failure.
One operation needs about 4.5 MiB of `memfd_secret`, decrypting about 5.5 MiB, counted against the memlock limit together with all
other processes of the user; see [INSTALL.md](INSTALL.md#locked-memory-memlock).

## Limits

- Own keys only with ML-DSA-65+Ed25519 and ML-KEM-768+X25519 or ML-DSA-87+Ed448 and ML-KEM-1024+X448. Classic OpenPGP keys and messages (RSA, ECC) are refused.
- rPGP still compiles its classic algorithms; PQKeep never uses them and refuses such data before
  rPGP parses it. Whether they can be compiled out is being discussed with rPGP
  ([discussion #981](https://github.com/rpgp/rpgp/discussions/981)).
- Encryption, signing and decryption need the same memory for every message size. All AEAD chunk sizes of RFC 9580
  (64 bytes to 4 MiB) are read.
- Compressed messages and encrypted messages inside encrypted ones are refused.
- Revocations of single user IDs are not evaluated; PQKeep identifies keys by fingerprint only.
- Encrypted messages are read and written in binary only; ASCII-armored ones are refused. Certificates
  and signatures are ASCII armor.
- Interoperability with Sequoia (`sq`) is checked in CI (`scripts/pgp_interop_sq.py`): both levels, from empty files to
  64 MiB in both directions, with and without a signature.
- No independent audit.
