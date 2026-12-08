# Development guide

**English** | [Deutsch](../../de/development/DEVELOPMENT.md)

How to build, test and check a change locally – the same way the CI does. Rules and the way of
working are in [`CONTRIBUTING.md`](../../../CONTRIBUTING.md), the code map in
[`ARCHITECTURE.md`](../../../ARCHITECTURE.md). Questions: [GitHub Discussions (Q&A)](https://github.com/SpecterAoD/pqkeep/discussions/categories/q-a).

### Setup

- Rust stable (the repository pins `stable` with `rustfmt` and `clippy` in `rust-toolchain.toml`);
  minimum supported version 1.88.
- Python 3 (standard library only) for the script tests.
- Linux is the main development platform; Windows works for everything except the sandbox.

### Run the checks the CI runs

```
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --features secret-alloc --locked -- -D warnings
cargo test --locked
cargo test --locked --no-default-features --features secret-alloc
cargo test --locked --no-default-features --lib allocator_tests
bash scripts/check_limits.sh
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

The approved [fault/recovery design](../security/FAULT_RECOVERY.md) (#152) records checkpoints,
invariants and the process-crash/power-loss boundary. Approved step B adds scoped cfg(test)
envelope tests and ordinary STREAM Write adapters, discovered by existing cargo test/CI.
Approved C adds factor/archive/decrypt/cleanup and Unix parent-sync cases plus native Windows
sharing-lock tests. Approved D adds acknowledged kill/restart/multistage tests. No OS/power-loss
guarantee or production hook. Two ignored private child entries are run explicitly by parent tests;
they are not passing-skip evidence. Deadlines fail, never schedule termination.
[Native execution and rollback evidence](../security/FAULT_RECOVERY_EVIDENCE.md) pins the tested revision.

The [attack catalogue and baseline](../security/ATTACK_TEST_MATRIX.md) record scoped assertions and
actual execution separately. Update case/test/CI references together; new execution records need
the tested commit, platform/features and run/job/attempt. The validator is offline and does not
execute stored commands. CI runs it on all four platforms; no-default runtime tests run on Ubuntu
latest and Windows latest, while Ubuntu 22.04/ARM64 additionally compile no-default with clippy.

```
cargo test --locked --test cli_files            # one integration test file
cargo test --locked --test cli_files passphrase # tests whose name contains "passphrase"
cargo test --locked --lib files::               # unit tests of one module
cargo test --locked --lib fault_                # envelope/factor/archive/I/O (#152)
cargo test --locked --lib files_recovery_tests  # decrypt/cleanup and late tampering
cargo test --locked --lib crash_                # parent tests start isolated children
cargo test --locked --test files_recovery       # ordinary CLI/core with stale data
cargo test --locked --test windows_storage_locks # native Windows only; 0 on Linux
cargo test --locked --test crypto_stream_faults # ordinary STREAM I/O failures
cargo test --locked --no-default-features --features secret-alloc # without the REST API
```

- Integration tests live in `tests/`, grouped by prefix (`crypto_*`, `files_*`, `cli_*`, …);
  unit tests live next to the module as `<module>_tests.rs`, included with one
  `#[cfg(test)] mod …;` line.
- Tests create keys and passphrases at runtime with small Argon2 parameters
  (`tests/common/mod.rs`); never commit real secrets or encrypted files.
- Slower parts: known-answer tests (`tests/kat/`, large JSON files) and anything that runs the real
  Argon2 profile. Dependencies are optimised even in debug builds, so a full `cargo test` takes a few
  minutes, not hours.
- CLI tests start the real binary (`common::pqkeep`) with a temporary directory as working directory.

### Compile-fail snapshots

Compare diagnostics with stable Rust on Ubuntu x86_64 and Windows x86_64, the platforms of the
mandatory CI step (`ubuntu-latest`, `windows-latest`). Ordinary test runs leave the two snapshot
harnesses ignored.

```bash
cargo +stable test --locked --test compile_fail_tests -- --ignored
cargo +stable test --locked --no-default-features --features secret-alloc --test compile_fail_tests -- --ignored
cargo +stable test --locked -p pqkeep-platform --all-features --test compile_fail_tests -- --ignored
```

After a stable Rust upgrade, prefix the first and third commands with `TRYBUILD=overwrite`
on Ubuntu x86_64 to refresh the two sets of snapshots. Explicitly review every changed
`.stderr` file: each fixture must still fail for its intended trait bound, missing method
or type mismatch. Reject unrelated errors. Then run all three commands again without
`TRYBUILD=overwrite`, on Linux and Windows, and require a successful comparison on both before accepting
the snapshots.

### The sandbox (Linux)

Every command restricts itself before reading any input (Landlock for paths, seccomp for system
calls; [`docs/en/user/SANDBOX.md`](../user/SANDBOX.md)). Typical pitfalls:

- **"Permission denied" for a new file access:** the path is not in the command's list. Add it in
  `src/cli/access.rs` – only what the command really needs.
- **Process killed with `SIGSYS` (bad system call):** a new code path or dependency uses a system call
  that is not allowed. Find it with `strace -f pqkeep …` and add it to the right profile in
  `src/hardening/sandbox/syscalls.rs`, with a comment why.
- `pqkeep --no-sandbox …` helps to tell sandbox problems from other bugs – for debugging only.
- `pqkeep --verbose …` shows the sandbox state (e.g. `landlock=full seccomp=full`; `partial` on older kernels).
- The tests `sandbox_cli`, `sandbox_api` and `cli_sandbox` run with the active sandbox on Linux.

### Limits and conventions

- Production files ≤ 300 lines, functions ≤ 50 lines, test files ≤ 400 lines
  (`scripts/check_limits.sh`). Split modules early rather than fighting the limit.
- Comments in the form `// DE: …` / `// EN: …`. English alone is fine for external contributions –
  mark the pull request "needs translation".
- CLI texts: `src/cli/text_de.rs` and `src/cli/text_en.rs` (both required by the compiler).
- No new dependency without a short justification (maintenance, licence, advisories); `deny.toml`
  allows only Apache-2.0-compatible licences.

### Fuzzing

```
cargo +nightly install --locked cargo-fuzz
cd fuzz && cargo +nightly fuzz run pqkf_header -- -max_total_time=60
```

Targets: `fuzz/fuzz_targets/` (key files, public keys, `.pqkf` headers v1/v2, archive paths,
stream tampering, passphrases, API requests). The weekly workflow `fuzz.yml` runs all of them.

### Mutation tests

Mutation tests (`cargo-mutants`, #413) check that the tests of the protection code notice deliberate code
changes (SPEC section 8a rule 7). The areas (package, files, platform, built test targets) are fixed in
`scripts/mutants_run.py`; the workflow `mutants.yml` runs them weekly (night to Tuesday, 01:17 UTC) and on
demand, sharded across parallel jobs on Linux x86_64, Linux aarch64 and Windows.
`scripts/mutants_report.py` merges the runs: a mutant counts as missed only if it survives on every platform
where its code was compiled; a mutant that is unviable somewhere and caught nowhere counts as unviable
("missed" elsewhere only means "not compiled" there). A missing or incomplete shard fails the run. The
result is commented on tracking issue #425.

Platform code is exercised mainly by root-crate tests (residue tests with positive controls,
hardening). The areas `platform-linux-root`, `platform-windows-root` and `residue-windows-root` therefore
mutate `pqkeep-platform` and run the listed `pqkeep` tests (`--test-package=pqkeep`, one test thread).
`cargo-mutants` would build its baseline with the mutated package only, so the baseline is skipped and
`mutants_run.py` first runs the same tests without a mutant; a red baseline fails the shard (#425).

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
test gap nor an equivalent mutant: it needs a run on a platform that compiles it. The main-crate areas
therefore also run on Windows. Code that no supported platform compiles always survives. Such code
is removed rather than excluded: unsupported targets refuse to build (#404); the former fallback
in `clear_regs.rs` for other architectures is a `compile_error!` since #428 (decision in #425).

### Pull requests

Small, one topic, English title. The CI must be green; review comments are resolved before merging
(squash merge). If you are unsure about the approach, open a discussion or comment on the issue
first.

---
