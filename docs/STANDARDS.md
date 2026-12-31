# Standards: recommendations compared with PQKeep

What the specifications and authorities recommend, and what PQKeep does (#638). This is a working comparison from
reading code and sources in December 2026, **not a statement of conformity, certification or audit**. A listed test
covers the named behaviour, not the whole recommendation. "None found" means that a search by test name and topic
found nothing.

**Rule:** a recommendation of an RFC, NIST or the BSI is the minimum. PQKeep may be stricter, not weaker. Every gap has
an issue. When a source gets a new version, its rows are checked again.

**Status:** *met*; *stricter* = PQKeep demands more; *gap* = weaker than or different from the source;
*differs* = see [Differences](#differences); *not checked*.

**Sources:** RFC 9580, RFC 9980, RFC 9106, age v1 specification; FIPS 203 and 204 (Aug. 2024); SP 800-38D
(Nov. 2007), 800-56C Rev. 2 (Aug. 2020), 800-57 Part 1 Rev. 5 (May 2020), 800-63B (web edition), 800-90A Rev. 1
(June 2015), 800-90B (Jan. 2018), 800-90C (Sept. 2025), 800-108 Rev. 1 (Aug. 2022, update of Feb. 2024),
800-131A Rev. 2 (March 2019), 800-132 (Dec. 2010), 800-227 (Sept. 2025); BSI TR-02102-1 (2026-01); BSI AIS 20/31.

Paths: `container/` = `crates/pqkeep-container/src/`, `openpgp/` = `crates/pqkeep-openpgp/src/`,
`age/` = `crates/pqkeep-age/src/`, `cli/` = `crates/pqkeep-cli/src/`, `rPGP/` = `pgp-0.23.1/src/`,
`vendor/` = `vendor/` in the repository.

## OpenPGP (RFC 9580)

| Source | Recommendation | Applies | Code | Test | Status |
|---|---|---|---|---|---|
| 6.1 | Armored v6 signatures and v6 certificates "MUST NOT contain a CRC24 footer" | yes, both are written | `openpgp/pgp_io.rs:pgp_export`, `openpgp/pgp_cert.rs:sign_into` | `armor_is_written_without_a_checksum_line_and_read_with_one` | met |
| 6.1 | "MUST NOT reject" an object because of the CRC24 footer | yes | `openpgp/pgp_cert.rs:dearmor` | `armor_with_and_without_headers_decodes_every_body_line` | met |
| 6.2.2.1 | "SHOULD NOT emit" the Version armor header | yes | rPGP `ArmorOptions` without headers | none found | met |
| 5.2.3.7 | SHOULD implement preferences, Features, Reason for Revocation, Intended Recipient Fingerprint | yes | `openpgp/pgp_selfsign.rs:primary_properties`, `openpgp/pgp_revoke.rs`, `openpgp/pgp_verify.rs:intended_for`, `openpgp/pgp_validity.rs` | `tests/pgp_intended_recipient.rs`, `the_strictest_revocation_wins_in_any_order`, `the_certificate_is_the_primary_key_and_one_revocation_with_the_reason` | met |
| 5.2.3.10 | v6: key flags, expiration, features and preferences in a Direct Key signature (RECOMMENDED) | yes | `openpgp/pgp_selfsign.rs:signed` | `self_signatures_mark_creation_time_and_key_flags_as_critical`, `both_keys_end_at_the_chosen_time_and_a_new_export_moves_it` | met |
| 5.2.3.10 | "SHOULD allow the user to rewrite the self-signature", such as preferences and key expiration | yes, for the expiration; the preferences are fixed, because PQKeep supports nothing else | `openpgp/pgp_io.rs:pgp_export` | `an_expired_certificate_keeps_old_signatures_and_messages_and_can_be_renewed` | met for expiration |
| 5.2.3.10 | MUST select the most recent valid self-signature | yes | `openpgp/pgp_validity.rs:of` | `pgp_validity_tests`, `tests/pgp_validity.rs` | met |
| 5.2.3.31 | SHOULD implement Reason for Revocation and "include it in all Revocation Signatures" | yes; the reason is a required option | `openpgp/pgp_revoke.rs:revocation_certificate` | `the_certificate_is_the_primary_key_and_one_revocation_with_the_reason`; reason shown by `sq` (`scripts/pgp_interop_revocation.py`) | met |
| 5.2.4 | Only revocations by the key itself "should be considered valid" | yes; others are ignored | `openpgp/pgp_cert.rs:load_certificate` | `a_revocation_the_key_did_not_make_has_no_effect` | met |
| 10.1.2 | v6 revocation certificate: primary key plus revocation signature | yes, written, read and added to a certificate | `openpgp/pgp_revoke.rs`, `openpgp/pgp_merge.rs`, `openpgp/pgp_validity.rs:only_revoked` | `the_certificate_is_the_primary_key_and_one_revocation_with_the_reason`, `a_revocation_without_a_direct_key_signature_means_revoked_for_every_reason`, `adding_a_revocation_keeps_the_certificate_and_the_input_files` | met |
| 5.2.5; RFC 9980, 3.3 | An unknown or invalid signature "MUST NOT" cause other signatures in the same stream to be rejected; one valid signature SHOULD be enough | yes; at most 16 signatures that name the certificate are checked, more are refused | `openpgp/pgp_verify.rs:verify`, `openpgp/pgp_filter.rs:signatures`, `openpgp/pgp_candidate.rs:one_valid` | `tests/pgp_detached.rs`, `tests/pgp_signed_message.rs` | met |
| 4.3 | An unknown critical packet: "MUST reject" the sequence; an unknown non-critical one (types 40–63) "MUST be ignored" | yes | `openpgp/pgp_filter.rs:Packets`, `openpgp/pgp_literal.rs:copy_literal` | `outer_padding_is_skipped_and_never_handed_on`, `tests/pgp_skipped_packets.rs` | met |
| 5.8, 5.14, 10.3, 10.4 | Marker and Padding packets MUST be ignored; Padding must be processable "anywhere else" | yes, up to 4096 packets and the size limits in [PGP.md](PGP.md#only-rfc-9980-algorithms) | `openpgp/pgp_filter.rs:Packets`, `openpgp/pgp_literal.rs:copy_literal` | `tests/pgp_skipped_packets.rs`, `outer_padding_is_skipped_and_never_handed_on` | met |
| 5.9 | SHOULD set file name empty and timestamp zero | yes | rPGP `LiteralDataHeader::new` | `the_signature_follows_pgp_sign_and_names_the_recipients_in_the_hashed_area` | met |
| 12.2 | MUST NOT use a cipher outside the recipient's preferences | yes, fixed AES-256-OCB; implicit for PQ keys (RFC 9980, 7.1) | `openpgp/pgp_encrypt.rs:encrypt_inner` | `tests/pgp_interop.rs` | met |
| 13.5 | One error for all decryption failures | yes | `Error::Crypto`, exit code 3 | `every_flipped_byte_of_an_openpgp_message_is_refused` | met |
| 13.6 | SHOULD NOT promote manual fingerprint comparison "unless there is no other way" | yes, documentation | [KEYS.md](KEYS.md#looking-after-keys), "Checking identity" | – | met |
| 13.10 | Cryptographically secure random numbers | yes | `container/crypto/rng.rs`, `SysRng` | `nonces_are_unique` | met |
| 13.11 | Padding against traffic analysis ("can") | optional; not written | – | – | differs |
| 13.13 | Do not trust unhashed subpackets | yes | `openpgp/pgp_validity.rs`, rPGP getters read hashed data only | `pgp_validity_tests` | met |
| 3.7.2 | Argon2 RECOMMENDED for passphrases | no S2K is written; own container uses Argon2id | `container/crypto/kdf.rs` | `rfc9106_argon2id_vector` | met |

## OpenPGP with post-quantum hybrids (RFC 9980)

| Source | Recommendation | Applies | Code | Test | Status |
|---|---|---|---|---|---|
| 5.1.2 | Hedged ML-DSA signing | yes | `openpgp/pgp_signer.rs:HedgedSigner::sign` | `signing_the_same_digest_twice_differs_only_in_the_ml_dsa_half` | met |
| 5.3.1 | Hash digest of at least 256 bits | yes; SHA3-512 written, required for level 5 | `openpgp/pgp_filter.rs:HASHES` | `weak_hash_algorithms_are_refused` | stricter |
| 3.2, 3.3 | SHOULD support ML-KEM-1024+X448 and ML-DSA-87+Ed448 | yes, with `--level 5` | `openpgp/pgp_filter.rs`, `openpgp/pgp_key.rs` | `tests/pgp_level5.rs` | met |
| 4.2.1 | Key combiner as specified | yes | `rPGP/crypto/ml_kem768_x25519.rs:multi_key_combine` | `tests/test_pgp_interop_sq.py`, `tests/pgp_interop.rs` | met |
| 7.1 | SHOULD use AES-256 with v2 SEIPD and state AES-256+OCB in the preferences | yes | `openpgp/pgp_encrypt.rs`, `openpgp/pgp_selfsign.rs` | `tests/pgp_interop.rs` | met |
| 8.4 | Fresh secrets for each component | yes | `openpgp/pgp_key.rs:generate` | `pgp_key_tests` | met |

## Argon2 (RFC 9106)

| Source | Recommendation | Applies | Code | Test | Status |
|---|---|---|---|---|---|
| 3.1 | 16-byte salt RECOMMENDED | yes, 32 bytes | `container/crypto/protect.rs:protect` | `salt_length_checked` | stricter |
| 4 | Profiles t=1, p=4, 2 GiB or t=3, p=4, 64 MiB; "Select p=4 lanes" | yes; 256 MiB, t=3, **p=1** (hardened 1 GiB, t=4, p=1) | `container/crypto/kdf.rs` | `boundary_values_accepted` | differs |
| 4 | Memory-wiping option | yes | `container/crypto/kdf.rs:derive` | `no_secret_outside_locked_memory` | met |

## age

| Recommendation | Applies | Code | Test | Status |
|---|---|---|---|---|
| File key: 16 bytes from a CSPRNG, fresh per file (MUST) | yes | `vendor/age-0.13.0/src/keys.rs:new_file_key` | `tests/age_interop.rs` | met; key length: differs |
| SHOULD NOT mix hybrid and non-quantum-resistant recipients | yes, only hybrid recipients exist | `age/age_io.rs` | none found | stricter |
| `mlkem768x25519`: the type and exactly one further argument (the specification counts both: "two arguments"), body of 32 bytes checked before decryption (MUST) | yes | `vendor/age-0.13.0/src/native/pq.rs:unwrap_stanza` | upstream suite with C2SP testkit | met |
| Error if the file ends without a final chunk (MUST) | yes | `vendor/age-0.13.0/src/primitives/stream.rs` | `late_authentication_failure_never_publishes` | met |
| scrypt recipient, X25519 recipient, ASCII armor | no, not offered | – | – | – |

## NIST

| Source | Recommendation | Applies | Code | Test | Status |
|---|---|---|---|---|---|
| FIPS 203, 7.2 | Encapsulation key must be checked (length, modulus) | yes | `EncapsulationKey::new` (ml-kem), used by rPGP and X-Wing | `an_ml_kem_key_that_is_not_reduced_is_refused`, `an_ml_kem_key_that_is_not_reduced_is_no_recipient` | met |
| FIPS 203, 3.3 | Destroy intermediate values | yes | `container/crypto/guarded` | `tests/memory_residue*.rs` | met as far as tested |
| FIPS 203, 8 | ML-KEM-768 as default; strongest set where possible | yes; OpenPGP also 1024, age prescribes 768 | `openpgp/pgp_key.rs` | `the_certificate_holds_only_level5_algorithms` | met |
| FIPS 204, 3.4 | Hedged variant by default | yes | `openpgp/pgp_signer.rs` | `self_signatures_are_hedged`, `detached_signatures_are_hedged` | met |
| SP 800-227, 4.4 | "Key confirmation should be used"; authenticated encryption can provide it | yes | AES key wrap (OpenPGP), HPKE AEAD (age) | integrity tests | met |
| SP 800-38D, 8 | 96-bit IV; IV collision probability at most 2^-32 | yes, each key encrypts once | `container/crypto/protect.rs:protect` | `fresh_salt_nonce_and_ciphertext_each_time` | met |
| SP 800-57, 5.3.6 | Signature key about 1–3 years, encryption key 1–2 years | yes | OpenPGP certificates end after at most 730 days (`openpgp/pgp_io.rs:validity`); age keys have no expiry in the format, [KEYS.md](KEYS.md#looking-after-keys) recommends rotation | `export_sets_an_expiry_only_within_its_range_and_shows_it` | met for OpenPGP |
| SP 800-57, 5.5 | Compromised key "shall be revoked" | yes; for OpenPGP. The user must create and distribute it; age has no revocation in the format | `cli/cli/pgp_revoke.rs` | `the_result_is_refused_as_revoked_and_never_overwritten` | met for OpenPGP |
| SP 800-63B, 3.1.1.2 | At least 15 characters; at least 64 allowed | written for online login, used as orientation | `cli/security/policy.rs` (16 to 1024) | `too_short_reports_length` | stricter |
| SP 800-63B, 3.1.1.2 | "SHALL NOT impose other composition rules" | yes: no mixture of character types; guessable patterns such as `aaaa` are refused, and an unbroken run of letters is rated like words | `cli/security/policy.rs:evaluate` | `no_mixture_of_character_types_is_demanded` | met |
| SP 800-63B, 3.1.1.2 | SHOULD normalize with NFC | orientation only; PQKeep uses NFKC | `container/passphrase/normalize.rs` | `official_unicode18_nfkc_conformance_covers_all_five_columns` | differs |
| SP 800-63B, 3.1.1.2 | Compare with a blocklist; give the reason for rejection | as above; short list plus word-based estimate | `cli/security/blocklist.rs`, `cli/security/dictionary.rs` | `all_reasons_reported_at_once` | differs (list size); reason met |
| SP 800-132, 5 | Salt of at least 128 bits; derived key used with authenticated encryption | yes | `container/crypto/protect.rs` | `weak_parameters_rejected_on_protect` | stricter / met |
| SP 800-132, 5.3 | PBKDF2 | different KDF | `container/crypto/kdf.rs` | – | differs |
| SP 800-56C, 800-108 | Two-step and counter-mode key derivation | indirectly; the formats prescribe the derivation | rPGP, age | – | differs (combiner) |
| SP 800-90A/B/C | Construction of random bit generators | no; PQKeep uses the kernel generator | `container/crypto/rng.rs` | – | not checked for the kernel |
| SP 800-131A Rev. 2 | At least 112 bits of strength | yes | all algorithms offered | `pgp_filter_tests` | stricter |

## BSI

| Source | Recommendation | Applies | Code | Test | Status |
|---|---|---|---|---|---|
| TR 2.4.3 | ML-KEM-768 or ML-KEM-1024, combined with a classical scheme | yes | 768 with X25519, 1024 with X448 | interop tests | met; curve: differs |
| TR 2.2 | Hybrid combination with CatKDF or KeyCombine | formats prescribe their own combiner | rPGP, X-Wing | – | differs |
| TR 5.3.4 | ML-DSA-65 or -87, hedged, in a hybrid signature | yes | `openpgp/pgp_signer.rs` | hedged tests | met; Ed25519 and Ed448: differs |
| TR 3.1, table 3.2 | Modes CBC, CTR, CCM, GCM, GCM-SIV | GCM in the container; OCB in OpenPGP | `openpgp/pgp_encrypt.rs` | – | differs |
| TR 3.2 | No dedicated stream cipher recommended | age prescribes ChaCha20-Poly1305 | age | – | differs |
| TR 3.1.2 | 96-bit GCM IV, tag of at least 96 bits; deterministic IV preferred "if possible" | yes; 128-bit tag, random IV | `container/crypto/aead.rs:seal` | `gcm_matches_72_independent_boundary_vectors` | met; IV: differs |
| TR 3.1.2, remark 3.3 | No distinguishable decryption errors | yes | `container/crypto/aead.rs:open` | `wrong_key_fails` | met |
| TR 6.3.1 | At least 120 bits of entropy against offline attacks | yes; at least 128 bits **estimated** | `cli/security/policy.rs` | `library_minimum_is_128_and_can_be_raised` | stricter for generated passphrases; self-chosen: estimate only |
| TR B.1.2 | Argon2id; parameters to be discussed with experts | yes | `container/crypto/kdf.rs` | `argon2id_matches_76_c_reference_vectors` | algorithm met; expert discussion not checked |
| TR 8.5.1 | `/dev/random` on Linux | equivalent kernel source through `getrandom` | `container/crypto/rng.rs` | – | met |
| AIS 20/31 | Evaluation of random generators | no; addressed to makers and evaluators | – | – | not checked for the kernel |

## Differences

**Prescribed by OpenPGP or age.** Changing these would break the format, so PQKeep cannot follow the BSI or NIST text
here. For the same reason it makes no claim of BSI conformity.

- X25519, Ed25519, X448 and Ed448 as the classical halves; the BSI recommends other curves.
- OCB (OpenPGP, RFC 9980 recommends it) and ChaCha20-Poly1305 (age); the BSI lists neither.
- The way both halves of a hybrid key are combined (OpenPGP, X-Wing), instead of CatKDF or SP 800-56C.
- 128-bit file keys in age.

**Chosen by PQKeep:**

- **Argon2id with one lane** instead of four. PQKeep computes on one thread, because the protection of `run` ends at
  other threads. On one thread, four lanes would not make the owner faster, but an attacker could spread each guess over
  four cores. Memory and passes are above the second RFC profile.
- **Argon2id instead of PBKDF2:** SP 800-132 dates from 2010; RFC 9106 and the BSI recommend Argon2id.
- **Random GCM IV** instead of a counter: every key is derived from a fresh salt and encrypts once.
- **No padding against traffic analysis:** the size of a file is visible in the ciphertext. RFC 9580 leaves this open
  ("can").
- **Passphrases:** SP 800-63B is written for logins that a server can slow down; a key file can be attacked offline.
  PQKeep therefore asks for more length and an estimate of 128 bits. It normalizes with NFKC instead of NFC, so that
  compatibility forms (such as full-width letters) give the same passphrase; SP 800-63B-4 names NFC. It has only a
  short blocklist.
