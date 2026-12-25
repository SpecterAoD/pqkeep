# CLAUDE.md – Rules for Claude Code

Binding basis: [`docs/SPEC.md`](docs/SPEC.md). Direction: [`ADR_FOCUSED_CORE.md`](docs/ADR_FOCUSED_CORE.md). Roadmap: [`docs/ROADMAP.md`](docs/ROADMAP.md). Definition of Done: SPEC, section 8.

1. **Plan before code:** Present a short plan (files, crates, tests) per roadmap step and wait for approval.
2. **One step at a time.** A step is done when `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` and `cargo test --locked` are green and the Definition of Done is met.
3. **File limits:** production files max. 300 lines, functions max. 50, test files max. 400. Tests only in separate files (`tests/` or `*_tests.rs`).
4. **Language:** English only – documents, code comments, issues, pull requests and commits. The only exception is the README (`README.md` and `README.de.md`, changed together). Do not add new German text.
5. **No secrets** in the repository or in workflows. Test passphrases and keys are generated at runtime (exceptions only under rule 15: published KAT vectors and fuzz seeds, marked).
6. **Check crates** (maintenance, advisories) before adding them. `Cargo.lock` is committed, builds use `--locked`.
7. **No proprietary code**, only Apache-2.0-compatible dependencies. The hardening library is `MIT OR Apache-2.0`; its dependencies must fit both.
8. **Ask when unclear**, do not guess. Document limitations (e.g. of `zeroize`) honestly.
9. **Scope and platforms:** Five parts – hardening library, key container, age, OpenPGP, CLI. No compatibility or migration code for removed formats. Any change to the container format needs approval. Supported: Linux x86_64/aarch64 only (needs `memfd_secret`, enabled by default since kernel 6.5; glibc ≥ 2.35); everything else, **Windows included**, refuses to build (`compile_error!`, test `tests/test_unsupported_os.py`). Reasons: [ADR](docs/ADR_LINUX_SERVER_FIRST.md). Use proven implementations instead of inventing; new asymmetric encryption is hybrid.
10. **Fail-closed and handles:** Check every result of a protection call, nothing runs on failure, no weaker fallback. After a check act only through the handle/descriptor; cleanup removes only what is proven to be its own.
11. **Findings by test, not by reading:** A finding is *confirmed* only when a test reproduces it (on Linux); otherwise *unconfirmed*. "False" needs evidence too (test or precise code proof). Code fixes only red → green (docs only: commit + reason): the test fails before and passes after, on x86_64 and – where relevant – aarch64. Reports state openly what was read and what was tested.
12. **Tests must be able to fail:** Measurement error = failure; positive control; search pattern only inverted (plain bytes only in the locked object under test and in separate positive controls); mutation testing (`cargo-mutants`) for protection code, surviving mutant = finding; vendor patches keep upstream tests (both set up in #413).
13. **Review:** No merge without an external review of the latest commit; if unavailable, wait. Answer every thread with evidence (fixed: test + commit; handed over: issue; false: test or code proof; docs only: commit + reason); Claude never resolves review threads (only after a confirming re-review or by the maintainer). "Pre-existing" only with an issue number; check existing issues first.
14. **Evidence matrix:** Every protection claim (docs, closed issues, advisories) has a test that fails if it is false; without one it is *unverified* (#405, #414).
15. **Terms:** "Functions max. 50" = 50 code lines without comments/blank lines (Clippy `too_many_lines`). Test keys at runtime; exceptions only KAT vectors and fuzz seeds, marked.
