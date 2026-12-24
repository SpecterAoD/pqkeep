# Contributing

Contributions are welcome – code, tests, documentation, reviews and well-described
bug reports alike. By contributing you agree that your work is licensed under the
[Apache License 2.0](LICENSE) – in `crates/secretrun` under `MIT OR Apache-2.0`
([MIT](crates/secretrun/LICENSE-MIT), [Apache 2.0](crates/secretrun/LICENSE-APACHE)) – and contains
**no proprietary code**. This also applies to code you move into `crates/secretrun`. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

### Getting started

1. Pick an issue: [good first issues](https://github.com/SpecterAoD/pqkeep/labels/good%20first%20issue),
   [help wanted](https://github.com/SpecterAoD/pqkeep/labels/help%20wanted) or the
   [milestones](https://github.com/SpecterAoD/pqkeep/milestones) for the bigger picture. Leave a
   short comment before you start so that work is not done twice.
2. Build and test (Rust ≥ 1.89; details, selective tests and all CI checks:
   [`docs/en/development/DEVELOPMENT.md`](docs/en/development/DEVELOPMENT.md); questions: [Discussions](https://github.com/SpecterAoD/pqkeep/discussions)):
   ```
   cargo build --locked
   cargo test --locked
   ```
3. For larger changes, describe your approach in the issue first (files, tests, risks) and wait
   for feedback. The specification ([SPEC](docs/en/reference/SPEC.md)) is binding; its
   [working rules for AI-assisted development](CLAUDE.md) apply to everyone.

Code map: [`ARCHITECTURE.md`](ARCHITECTURE.md).

### Language

Everything is in English: code, comments, documents, issues, pull requests. Only the README also exists in
German (`README.de.md`); change both together, or say in the pull request that you cannot. CLI help texts still
live in `crates/pqkeep-cli/src/cli/text_en.rs` and `crates/pqkeep-cli/src/cli/text_de.rs`; if you only write English, put the English text into both.

### Rules

- One topic per pull request, small commits; please sign them (`git commit -S`). Pull requests are
  squash-merged, so `main` always stays signed.
- File limits: production files ≤ 300 lines, functions ≤ 50 lines, test files ≤ 400 lines;
  tests only in separate files (`tests/` or `*_tests.rs`).
- `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`,
  `cargo test --locked`, `scripts/check_limits.sh`, `scripts/check_crates.py`
  and `cargo deny check` must pass. The CI runs all of them.
- No `unsafe`, no `unwrap()`/`expect()` in production code.
- **Test policy:** new or changed functionality comes with tests in the same pull request – success
  cases plus negative and boundary cases (Definition of Done: [`docs/en/reference/SPEC.md`](docs/en/reference/SPEC.md), section 8).
- Never commit secrets, keys or encrypted container files; tests create them at runtime (only published test vectors and fuzz seeds may be fixed, see SPEC section 8a rule 10).
- Justify new dependencies (maintenance, licence, advisories).
- Security engineering rules (supported platforms, fail-closed,
  findings confirmed by tests, red → green code fixes, mutation testing, review rules, evidence matrix): [`docs/en/reference/SPEC.md`](docs/en/reference/SPEC.md), section 8a.
- Report vulnerabilities privately, see [`SECURITY.md`](SECURITY.md).

### AI assistance

PQKeep itself is developed with an AI coding assistant (Claude by Anthropic) under the
maintainer's direction; such commits carry a `Co-Authored-By` trailer. Contributions created with
AI tools are welcome under the same rules: you are responsible for every line you submit, it must
be reviewed and tested by you, and please mention the assistance in the pull request.
