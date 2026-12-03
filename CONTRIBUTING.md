# Contributing

**English** | [Deutsch](CONTRIBUTING.de.md)

Contributions are welcome – code, tests, documentation, translations, reviews and well-described
bug reports alike. By contributing you agree that your work is licensed under the
[Apache License 2.0](LICENSE) and contains **no proprietary code**. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

### Getting started

1. Pick an issue: [good first issues](https://github.com/SpecterAoD/pqkeep/labels/good%20first%20issue),
   [help wanted](https://github.com/SpecterAoD/pqkeep/labels/help%20wanted) or the
   [milestones](https://github.com/SpecterAoD/pqkeep/milestones) for the bigger picture. Leave a
   short comment before you start so that work is not done twice.
2. Build and test (Rust ≥ 1.88; details, selective tests, sandbox pitfalls and all CI checks:
   [`docs/en/development/DEVELOPMENT.md`](docs/en/development/DEVELOPMENT.md); questions: [Discussions](https://github.com/SpecterAoD/pqkeep/discussions)):
   ```
   cargo build --locked
   cargo test --locked
   ```
3. For larger changes, describe your approach in the issue first (files, tests, risks) and wait
   for feedback. The specification ([English](docs/en/reference/SPEC.md), [German](docs/de/reference/SPEC.md)) is binding; its
   [working rules for AI-assisted development](CLAUDE.md) apply to everyone.

Code map: [`ARCHITECTURE.md`](ARCHITECTURE.md).

### Languages

English is the leading language of the documentation (`README.md`, `docs/en/`). German translations
(`README.de.md`, `docs/de/`) may lag behind, and further languages are welcome (`docs/<language>/`
with the same layout as `docs/en/`, and `X.<language>.md` next to the root files).

- **English alone is enough for your contribution.** You do not have to write German. If you change the
  English documentation substantively and the German version lags behind, a workflow opens an issue
  "Update German translation: …" (label `needs translation`) after the merge; you may update the
  translation in the same pull request instead. For changes without translation impact (typos, links) add
  the line `Translation: not needed` to the commit message.
- **Translations are welcome as contributions of their own** – a new language folder or improvements to
  existing translations (issues labelled `needs translation`; there is an issue template).
- Code comments and CLI help texts stay bilingual. CLI messages live in `src/cli/text_en.rs` and
  `src/cli/text_de.rs`, and the compiler requires both. If you only write English, put the English text
  into both files and say so in the pull request.
- Issue and pull request titles are in English; descriptions may be English, German or both.
- Code identifiers are English.

### Rules

- One topic per pull request, small commits; please sign them (`git commit -S`). Pull requests are
  squash-merged, so `main` always stays signed.
- File limits: production files ≤ 300 lines, functions ≤ 50 lines, test files ≤ 400 lines;
  tests only in separate files (`tests/` or `*_tests.rs`).
- `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` (with and without
  `--no-default-features --features secret-alloc`), `cargo test --locked`, `scripts/check_limits.sh` and `cargo deny check`
  must pass. The CI runs all of them.
- No `unsafe`, no `unwrap()`/`expect()` in production code.
- **Test policy:** new or changed functionality comes with tests in the same pull request – success
  cases plus negative and boundary cases (Definition of Done: [`docs/en/reference/SPEC.md`](docs/en/reference/SPEC.md), section 8).
- Never commit secrets, keys or encrypted container files; tests create them at runtime (only published test vectors and fuzz seeds may be fixed, see SPEC section 8a rule 10).
- Justify new dependencies (maintenance, licence, advisories).
- Security engineering rules (supported platforms, equal protection on Linux and Windows, fail-closed,
  findings confirmed by tests, red → green code fixes, mutation testing, review rules, evidence matrix): [`docs/en/reference/SPEC.md`](docs/en/reference/SPEC.md), section 8a.
- Report vulnerabilities privately, see [`SECURITY.md`](SECURITY.md).

### AI assistance

PQKeep itself is developed with an AI coding assistant (Claude by Anthropic) under the
maintainer's direction; such commits carry a `Co-Authored-By` trailer. Contributions created with
AI tools are welcome under the same rules: you are responsible for every line you submit, it must
be reviewed and tested by you, and please mention the assistance in the pull request.

---
