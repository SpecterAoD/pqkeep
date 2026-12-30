# Fuzz seeds – test data

Valid files from which `scripts/fuzz_corpus.py` builds the start corpus. All keys were created for this purpose and
thrown away: there is no secret `OpenPGP` key here, and the passphrases of the key files were random and never stored.

| Files | Made by |
|---|---|
| `keyfile_parse/*.json` | `pqkeep` |
| `pgp_filter/*-pqkeep.asc` | `pqkeep` |
| `pgp_filter/signature-classic-pqkeep.asc` | a classic signature of `sq` in front of the one of `pqkeep` |
| `pgp_filter/*-sq*.asc` | Sequoia `sq` 1.5.1 |

New files: `python3 scripts/fuzz_corpus.py new PQKEEP_BINARY SQ_BINARY`. `crates/pqkeep-cli/tests/fuzz_seeds.rs` checks
that every seed is still accepted; otherwise the fuzzer would only see the first check of the parser.
