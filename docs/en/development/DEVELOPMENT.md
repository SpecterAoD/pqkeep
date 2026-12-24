# Development guide

How to build, test and check a change locally – the same way the CI does. Rules and the way of
working are in [`CONTRIBUTING.md`](../../../CONTRIBUTING.md), the code map in
[`ARCHITECTURE.md`](../../../ARCHITECTURE.md). Questions: [GitHub Discussions (Q&A)](https://github.com/SpecterAoD/pqkeep/discussions/categories/q-a).

### Setup

- Rust stable (the repository pins `stable` with `rustfmt` and `clippy` in `rust-toolchain.toml`);
  minimum supported version 1.89.
- Python 3 (standard library only) for the script tests.
- Linux (x86_64, aarch64) is the only supported platform
  ([ADR Linux server first](ADR_LINUX_SERVER_FIRST.md)).

### Run the checks the CI runs

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --locked -p pqkeep-container -- -D warnings
cargo clippy --all-targets --locked -p pqkeep-age -- -D warnings
cargo clippy --all-targets --locked -p pqkeep-openpgp -- -D warnings
cargo test --locked
cargo test --locked -p pqkeep-container
cargo test --locked -p pqkeep-age
cargo test --locked -p pqkeep-openpgp
bash scripts/check_limits.sh
python3 scripts/check_crates.py         # boundaries between the crates
python3 -m unittest discover -s tests -p 'test_*.py'
cargo deny check                     # needs: cargo install --locked cargo-deny
python3 scripts/check_attack_matrix.py --summary
python3 -m unittest discover -s tests -p 'test_attack_matrix.py' -v
```

Clippy runs with `pedantic` warnings; `unwrap`, `expect`, `panic`, `todo`, `dbg!` are denied in
production code (allowed in tests). Functions over 50 code lines fail via clippy's
`too_many_lines`. The CI additionally checks MSRV, the hardened release binary
(`scripts/check_binary.py`), secrets (gitleaks), CodeQL and the workflow files
(`scripts/check_actions_policy.py`, actionlint, zizmor) – see
[`docs/en/security/CI_SECURITY.md`](../security/CI_SECURITY.md).

### Run tests selectively

The tests for I/O faults and crashes are described in [FAULT_RECOVERY.md](../security/FAULT_RECOVERY.md). The
[attack catalogue](../security/ATTACK_TEST_MATRIX.md) links every protection claim to its tests; update case,
test and CI references together. Its validator is offline and does not execute stored commands.

```
cargo test --locked --test cli_keys             # one integration test file
cargo test --locked --test cli_keys passphrase  # tests whose name contains "passphrase"
cargo test --locked -p pqkeep-container io::    # unit tests of one module
cargo test --locked --lib fault_                # injected I/O faults (#152), also with -p for the library crates
cargo test --locked --lib crash_                # parent tests start isolated children
```

- Integration tests of a library crate live in its `tests/`, all others in `crates/pqkeep-cli/tests/`,
  grouped by prefix (`crypto_*`, `envelope_*`, `cli_*`, …);
  unit tests live next to the module as `<module>_tests.rs`, included with one
  `#[cfg(test)] mod …;` line.
- Tests create keys and passphrases at runtime with small Argon2 parameters
  (`crates/pqkeep-cli/tests/common/mod.rs`); never commit real secrets or encrypted files.
- Slower parts: anything that runs the real Argon2 profile. Dependencies are optimised even in debug builds, so a full `cargo test` takes a few
  minutes, not hours.
- CLI tests start the real binary (`common::pqkeep`) with a temporary directory as working directory.

### Compile-fail snapshots

Compare diagnostics with stable Rust on Ubuntu x86_64, the platform of the
mandatory CI step (`ubuntu-latest`). Ordinary test runs leave the two snapshot
harnesses ignored.

```bash
cargo +stable test --locked --test compile_fail_tests -- --ignored
cargo +stable test --locked -p secretrun --all-features --test compile_fail_tests -- --ignored
```

After a stable Rust upgrade, prefix both commands with `TRYBUILD=overwrite`
on Ubuntu x86_64 to refresh the two sets of snapshots. Explicitly review every changed
`.stderr` file: each fixture must still fail for its intended trait bound, missing method
or type mismatch. Reject unrelated errors. Then run both commands again without
`TRYBUILD=overwrite` and require a successful comparison before accepting
the snapshots.

### Limits and conventions

- Production files ≤ 300 lines, functions ≤ 50 lines, test files ≤ 400 lines
  (`scripts/check_limits.sh`). Split modules early rather than fighting the limit.
- Comments in English only. Existing German comments are removed step by step.
- CLI texts: `crates/pqkeep-cli/src/cli/text_de.rs` and `crates/pqkeep-cli/src/cli/text_en.rs` (both required by the compiler).
- No new dependency without a short justification (maintenance, licence, advisories); `deny.toml`
  allows only Apache-2.0-compatible licences.

### Fuzzing

```
cargo +nightly install --locked cargo-fuzz
cd fuzz && cargo +nightly fuzz run keyfile_parse -- -max_total_time=60
```

Targets in `fuzz/fuzz_targets/`: `keyfile_parse`, `passphrase`, `pgp_filter`. The weekly workflow `fuzz.yml` runs all of them.

### Mutation tests

Mutation tests (`cargo-mutants`, #413) check that the tests of the protection code notice deliberate code
changes (SPEC section 8a rule 7). The areas (package, files, platform, built test targets) are fixed in
`scripts/mutants_run.py`; the workflow `mutants.yml` runs them weekly (night to Tuesday, 01:17 UTC) and on
demand, sharded across parallel jobs on Linux x86_64 and Linux aarch64.
`scripts/mutants_report.py` merges the runs: a mutant counts as missed only if it survives on every platform
where its code was compiled; a mutant that is unviable somewhere and caught nowhere counts as unviable
("missed" elsewhere only means "not compiled" there). A missing or incomplete shard fails the run. The
result is commented on tracking issue #425.

Platform code is exercised mainly by integration tests (residue tests with positive controls,
hardening), also those of the crates above. The area `platform-linux-root` therefore mutates `secretrun` and runs
the listed tests of `pqkeep`, `pqkeep-container` and `secretrun` in one test thread.
`cargo-mutants` would build its baseline with the mutated package only, so the baseline is skipped and
`mutants_run.py` first runs the same tests without a mutant; a red baseline fails the shard (#425).
The areas `main-crypto` and `main-files` mutate files of the library crates and run the tests of all of them
and of `pqkeep` the same way.

```
cargo install --locked cargo-mutants --version 27.1.0
python3 scripts/mutants_run.py main-crypto 0/4 /tmp/mutants-crypto   # one shard locally (Linux)
```

**Local runs change the checkout.** The runner uses `--in-place`: an interrupted run can leave a mutation in
the working tree. Run locally only in a disposable checkout (e.g. `git worktree add --detach …`), do not edit
or commit there while it runs, and check `git status` afterwards. The CI runs on throwaway runners.

Every surviving mutant is either a test gap (add a test that fails with the mutant and passes without it)
or an equivalent mutant: excluded in `.cargo/mutants.toml` only with a written reason in #425 and maintainer
approval. `cargo-mutants` does not mutate code under `tests/` (e.g. the Linux residue scanner); hand
mutations remain the check there.

A survivor in code that the run's platform does not compile (another platform's `cfg` branch) is neither a
test gap nor an equivalent mutant: it needs a run on a platform that compiles it. Code that no supported platform compiles always survives. Such code
is removed rather than excluded: unsupported targets refuse to build (#404); the former fallback
in `clear_regs.rs` for other architectures is a `compile_error!` since #428 (decision in #425).

### Pull requests

Small, one topic, English title. The CI must be green; review comments are resolved before merging
(squash merge). If you are unsure about the approach, open a discussion or comment on the issue
first.
