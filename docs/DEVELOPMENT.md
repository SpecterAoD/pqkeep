# Development guide

How to build, test and check a change locally – the same way the CI does. Rules and the way of
working are in [`CONTRIBUTING.md`](../CONTRIBUTING.md), the code map in
[`ARCHITECTURE.md`](../ARCHITECTURE.md). Questions: [GitHub Discussions (Q&A)](https://github.com/SpecterAoD/pqkeep/discussions/categories/q-a).

## Setup

- Rust stable (the repository pins `stable` with `rustfmt` and `clippy` in `rust-toolchain.toml`);
  minimum supported version 1.89.
- Python 3 (standard library only) for the script tests.
- Linux (x86_64, aarch64) is the only supported platform; only `secretrun` also runs on Windows (x86_64)
  ([ADR Linux server first](ADR_LINUX_SERVER_FIRST.md)).

## Run the checks the CI runs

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
python3 scripts/check_secret_calls.py    # other crates get secrets only inside secretrun::run
python3 scripts/check_test_secrets.py    # no hard-coded passphrases or keys in the Rust tests
python3 scripts/secretrun_standalone.py # secretrun builds and passes its tests without the rest of the repository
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
[CI and release security](#ci-and-release-security).

## Run tests selectively

The tests for I/O faults and crashes are described in [Faults and crash recovery](#faults-and-crash-recovery). The
[evidence matrix](EVIDENCE.md) links every protection claim to its tests; update case,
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

## Compile-fail snapshots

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

## Limits and conventions

- Production files ≤ 300 lines, functions ≤ 50 lines, test files ≤ 400 lines
  (`scripts/check_limits.sh`). Split modules early rather than fighting the limit.
- Comments in English only.
- CLI texts: `crates/pqkeep-cli/src/cli/text.rs`, help topics in `topics.rs` (English only).
- No new dependency without a short justification (maintenance, licence, advisories); `deny.toml`
  allows only Apache-2.0-compatible licences.

## Fuzzing

```
cargo +nightly install --locked cargo-fuzz
python3 scripts/fuzz_corpus.py
cd fuzz && cargo +nightly fuzz run keyfile_parse -- -max_total_time=60
```

Targets in `fuzz/fuzz_targets/`: `hardened_run` (`secretrun::run`, needs no start corpus), `keyfile_parse`,
`passphrase`, `pgp_filter`. The weekly workflow `fuzz.yml` runs all of them with AddressSanitizer.

`fuzz_corpus.py` writes the start corpus from the valid files in `fuzz/seeds/` and from damaged variants of them.
Without it a short run reaches much less code. The seeds are test data, see `fuzz/seeds/README.md`.

An input that crashes a target becomes a regression test together with the fix, if it contains no real secret.

## Secret-dependent run time

`timing/` and `scripts/secret_timing.py` check whether branches, addresses or run time depend on secrets. Run them by hand
after a change of a cryptographic library or the compiler, see [SECRET_TIMING.md](SECRET_TIMING.md).

## Mutation tests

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

## Pull requests

Small, one topic, English title. The CI must be green; review comments are resolved before merging
(squash merge). If you are unsure about the approach, open a discussion or comment on the issue
first.

## Faults and crash recovery

How tests inject write errors and process crashes (#152). This is test infrastructure, not a storage or recovery
guarantee. Recorded results: [EVIDENCE.md](EVIDENCE.md).

### Invariants

| ID | Required assertion |
|---|---|
| I1 | Before commit, an existing valid file stays byte-identical and usable; sources stay unchanged. After an explicitly permitted replace, a complete valid new file is allowed; no extra backup of the old version is promised. |
| I2 | A failure of write, flush, file sync or publication returns an error; killed children never count as success. Parent-directory sync and secondary cleanup are best effort. |
| I3 | No final plaintext target before full authentication; after publication the result is complete and valid. |
| I4 | No passphrase, private key or secret content in logs, errors, assertion messages or uploaded artifacts. |
| I5 | The same initial state, point and occurrence yield the same defined outcome. OS randomness stays random. |
| I6 | A restart never adopts damaged temporary data; valid files reopen, incomplete ones are rejected, foreign files remain, and only known own remnants are cleaned. |

**Commit** means a successful hard link or rename, not a successful return to the caller. A process can
die after publishing a complete valid target but before reporting success. A successful hard link
followed by a failed removal of the temporary name can return an error with a valid target; cleanup must
not destroy it.

### Kinds of failure

- **Process crash:** kernel and file system keep running. Only this case is established by kill tests.
- **OS crash:** volatile kernel state can be lost.
- **Power loss:** device and controller caches also matter.

Rename, file sync and best-effort parent sync alone prove neither of the latter two.

### Technique

- Test-only checkpoints around the real system calls: `cfg(test)`, and for tests of the crates above the container
  the feature `test-support` of `pqkeep-container`. It is only a dev-dependency and does not compile without debug
  assertions, so no release build can contain them. No option or environment variable activates them.
- Each fault plan has a private directory, a named point, an occurrence index and an action. It applies to
  the current thread only, its consumption is checked, and an unreached point fails the test.
- Points: before open, after creating the temporary file, write, flush, file sync, before and after
  publication, hard link, rename, directory sync, removal.
- For crash tests the parent starts its own test binary, which acknowledges the chosen point and blocks;
  only then does the parent kill it. Deadlines are watchdogs, never triggers. Secrets travel only through
  pipes and memory, and test children are hardened before they get secrets.
- Rejected: time-based kills (no deterministic write point), mocks alone (no real commit or cleanup) and
  global hooks (disturb concurrent tests).

### Cases

| ID | Scope |
|---|---|
| QA1-REC-002 | Ctrl+C in the CLI: **no test** |
| QA1-REC-003 | Kill, abort or power loss before/after publication |
| QA1-REC-005 | Key replacement fails before commit |
| QA1-REC-007 / QA1-REC-008 | Encryption failures / decryption errors and late tampering |
| QA1-REC-009 | Primary error plus cleanup failure |
| QA1-REC-010 / QA1-REC-011 | Process death before commit / after publication |
| QA1-REC-012 | Restart with stale temporary files and incomplete data |
| QA1-REC-013 | Multi-stage interruption |
| QA1-REC-014 | Best-effort parent synchronization |
| QA1-REC-015 | Scope isolation and repeatability |

Not covered: OS crash, power loss, real out-of-memory situations and every Linux file system.

## Package tests

Tested are the CI candidates `pqkeep_<version>_amd64.deb` and `pqkeep_<version>_arm64.deb`; the release
packages `pqkeep-<version>-<architecture>.deb` are the same files under a different name.

### Target systems

Debian 12 and 13 and Ubuntu 22.04, 24.04 and 26.04 LTS are tested for amd64 and arm64 in
**native containers**: the official image (pinned by digest) on a GitHub runner of the same
architecture, without emulation or privileged options. Userspace, package management and
libraries come from the target distribution; the **kernel is the runner's** (Ubuntu 22.04,
4 KiB pages). The full Rust tests including memlock tests run natively on both
runner architectures (regular CI), not inside every container. Full-system emulation and purely
static checks are not used as evidence.

### Cases per target system

Every job runs `scripts/release_deb_smoke.py` and `scripts/release_deb_lifecycle.py`. PQKeep
runs as an unprivileged user; package management happens only in the disposable container.
`--force-…` is never used. Commands, versions and exit codes are in the job logs.

| Case | Required statement |
|---|---|
| Lintian | no overrides, no error |
| First install | dependencies resolvable; files, permissions (root:root, 0755/0644) and content as packaged; clean `dpkg --verify`; help; smoke test |
| Reinstall | same version again; state and files correct |
| Upgrade | candidate → successor test package (same binary, later version) |
| Downgrade | successor → candidate, explicitly with `--allow-downgrades` |
| Interrupted configuration | unpacked only (`dpkg --unpack`), then `dpkg --configure`; fully installed afterwards |
| Removal / purge | only package files removed, nothing left behind |
| Wrong architecture | the other architecture's package is rejected, no package state |
| Damaged package | truncated and corrupted files are rejected; nothing left behind |
| Missing dependency | apt refuses and changes nothing; dpkg leaves the package unconfigured, configuration fails, `dpkg --remove` restores the initial state |
| File conflict | a foreign package's file at `/usr/bin/pqkeep` is not overwritten |
| User data | key file, plaintext and an age file are created **before** the first installation; after every step hash, permissions and owner are unchanged and the age file decrypts correctly |

Upgrade and downgrade use two marked test revisions of the same build. This is **not** evidence
for upgrading from a published predecessor; that requires a published `.deb`.

### Without evidence

- **Real VMs with the distribution's own kernel** and **ARM64 hardware:** not tested with the current package.
- **ARM64 with 64 KiB pages:** no hardware available.
- **memlock** on the distribution kernels: tested in CI on the runner kernel only.
- Other distributions and 32-bit ARM (`armhf`).

## CI and release security

What runs, with which permissions, what is checked and which risks remain. The GitHub settings were read through the
API on 2026-12-24 (names and rules only); the settings themselves are authoritative.

### Workflows and permissions

Every workflow sets top-level `permissions: contents: read`; the repository's default token
permission is "read" as well. All actions are pinned to full commit SHAs (enforced in the settings).

| Workflow | Trigger | Extra permissions | Secrets |
|---|---|---|---|
| `ci.yml` | push to `main`, pull request | none | none |
| `codeql.yml` | push, pull request, weekly, manual | job: `security-events: write`, `actions: read` | none |
| `fuzz.yml` | weekly, manual, pull request (path filter) | none | none |
| `audit.yml` | weekly, manual | none | none |
| `security-policy.yml` | push/pull request on workflow changes, manual | none | none |
| `dependency-review.yml` | pull request | none | none |
| `scorecard.yml` | push to `main`, weekly, branch protection change, manual – **never** pull requests | job: `security-events: write`, `id-token: write`, `actions: read` | none |
| `build.yml` | called only (`workflow_call`) by `release.yml` | none (read only) | none |
| `mutants.yml` | weekly (Tuesday), manual | job: `issues: write` (result on tracking issue #425) | none |
| `translations.yml` | pull requests that change a README; hint if only one of the two changed | none | none |
| `release.yml` | tag `v*`, manual, pull request (path filter, without `publish`/`draft`) | `publish`: OIDC/attestations, `contents: read`; `verify`: read; only `draft`: `contents: write` | none (keyless signing via OIDC) |
| `publish-crate.yml` | tags `<crate>-v*` of the published libraries, pull request (path filter, without `publish`) | `publish`: `id-token: write`, `contents: read` | none (short-lived crates.io token via OIDC) |

Pull requests from forks run with a read token and without secrets. Code from a pull request
(build scripts, tests) is untrusted; hence no `pull_request_target` or `workflow_run` triggers, and
workflows with write permissions do not run for pull requests.

A pull request that only changes text, packaging, release scripts or other workflows skips the Rust work in `ci.yml`
(`scripts/ci_changes.py`, job `changed areas`); the required checks still report. Pushes to `main` always run everything.

### Automatic checks

| Check | Where | Purpose |
|---|---|---|
| Own rules (`scripts/check_actions_policy.py`) | `security-policy.yml` | explicit permissions, SHA pinning, no dangerous triggers, no secrets/write permissions in PR workflows, no `curl \| sh`, no downloads without a checksum |
| actionlint, zizmor (offline, installed with hashes) | `security-policy.yml` | syntax, shell errors, injection via `${{ }}`, permissions |
| Dependency Review | `dependency-review.yml` | new/changed dependencies per PR with known vulnerabilities (from "moderate") |
| OpenSSF Scorecard | `scorecard.yml` | measure for the supply chain; result public and as a README badge |
| CodeQL (Rust, Python, Actions) | `codeql.yml` | static analysis |
| gitleaks (archive verified by SHA-256) | `ci.yml` | secrets in history |
| cargo-deny, weekly advisory audit | `ci.yml`, `audit.yml` | licences, sources, known vulnerabilities in the whole tree |
| Dependabot (weekly, 7-day cooldown), security updates | `.github/dependabot.yml` | current crates and actions |
| Secret scanning with push protection | GitHub setting | reject secrets on push |


Trivy, GitGuardian, SonarCloud, Semgrep, Renovate and similar tools are deliberately not used: they duplicate the checks
above or do not fit a command line project.

### Downloads and data exfiltration

**Downloaded at runtime:** actions (by commit SHA), gitleaks (archive with fixed SHA-256), zizmor
(`pip --require-hashes`), actionlint (`go install` at a fixed version, verified through the Go
checksum database), cargo-deny and cargo-cyclonedx (`cargo install --locked` at fixed versions),
Rust dependencies (`Cargo.lock`, `--locked`). The own checker reports every `curl`/`wget` download
without `sha256sum -c` or `--require-hashes`.

**Exfiltration paths** from a compromised job: HTTP(S) and DNS to the internet, artefacts, caches,
logs. GitHub-hosted runners are **not** network-isolated. Limitation in PQKeep: there are no
secrets that could leak; short-lived write/OIDC permissions are confined to `publish`, `draft` and
`scorecard`; release privileges require environment approval, never running PR code. A manipulated tool could
produce wrong check results – not obtain keys or other jobs' signing rights.

An egress allowlist (Harden-Runner) is not used: it would be another third-party action with broad access to the runner,
and without secrets the benefit is small.

### GitHub settings

| Area | Setting |
|---|---|
| Ruleset `main` | no deletion, no force push, linear history, signed commits, pull request with squash only, all review threads resolved, branch up to date with `main`, 10 required checks; **no** bypass actors |
| Required checks | `fmt / clippy / test` on `ubuntu-latest` and `ubuntu-22.04`, `MSRV`, `line limits`, `binary hardening (ubuntu-latest)`, `cargo-deny`, `gitleaks`, `changed areas`, `interop with other programs`, `upstream tests and compiler diagnostics` |
| Ruleset tags `v*` | no deletion, update or force push; bypass for repository admins, who create the tags |
| Ruleset archive | archived branches and tags cannot be changed or deleted |
| CODEOWNERS | code owner review not required: with one maintainer it would block every merge |
| Environment `release` | approval by the maintainer; only tag `v*` and branch `main` (dry run) |
| Actions | SHA pinning enforced, token "read", Actions cannot approve reviews |
| Secrets | none, neither in the repository nor in the environment `release` |

Do not make `workflow policy` a required check: it runs only on workflow changes, and a required check
that never starts blocks every other pull request.

The settings do not protect against a takeover of the maintainer account; only a strong password and a second factor help
there. As admin, the maintainer can create tags and change settings.

### Incident: what to do

1. **Preserve, do not delete:** record time, run number, commit, workflow file and logs
   (screenshot or download) – runs and logs can disappear.
2. **Stop:** disable the affected workflow (Actions → workflow → "Disable workflow"), do not
   publish an open release draft, deny approval in the `release` environment.
3. **Access:** revoke and recreate only the affected secrets; if an account takeover is suspected,
   change the password and review sessions, tokens, SSH/signing keys and authorised apps.
4. **Check:** latest commits on `main` (signature!), tags, releases and their files against
   `SHA256SUMS`, attestations and Sigstore bundles; rulesets and environment rules.
5. **Restore** through a reviewed pull request; withdraw a manipulated release and point it out in
   the release notes and by security advisory (`SECURITY.md`).
6. **Write down:** timeline, what was affected, what is certain and what is not, follow-up actions.
