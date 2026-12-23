# Attack test matrix and baseline

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/security/ATTACK_TEST_MATRIX.md)

### Scope and approval

Issue [#151](https://github.com/SpecterAoD/pqkeep/issues/151), QA-1. The maintainer approved the
thirteen-file implementation plan on 2026-11-16 before implementation: versioned catalogue and
execution evidence, offline validation, two replay characterization tests, existing CI integration
and bilingual documentation. No production, cryptography, format or dependency changes.
The separate [roadmap draft #247](https://github.com/SpecterAoD/pqkeep/pull/247) remains independent.

The catalogue records existing assertions and missing evidence; it does not certify that every
attack is prevented. Reuse the [v2 catalogue](../reference/V2_TESTS.md), [threat model](../reference/THREAT_MODEL.md) and
[CI policy](CI_SECURITY.md). Related hardening #147–#150 remains open.
#152 owns deterministic fault/crash/recovery injection, #153 expanded parser/IPC/permission
fuzzing and sanitizer work, #154 reproducible builds, independent audit and the release gate.
Approved #152 A–E finalizes 1.1.0: 59 cases; twelve new bounded cases have native execution proof.
1.2.0 adds QA1-FMT-010 (#44, sender signature in `.pqkf`, format v3): 60 cases; its CI evidence
follows with the next baseline run.
1.3.0 adds QA1-FMT-011 (#316/#83, format v4 stream core): 61 cases; CI evidence follows likewise.
1.4.0 adds QA1-FMT-012 (#316, PADMÉ padding): 62 cases; CI evidence follows likewise.
1.5.0 adds QA1-FMT-013 (#316/#340, anonymous recipients, experimental, partial): 63 cases.
1.6.0 adds QA1-FMT-014 (#316, hidden sender): 64 cases.
1.7.0 adds QA1-FMT-015 (#335, container integrity matrix); QA1-FMT-003 covered, QA1-REC-003 partial (kill test, limit L1 → #338): 65 cases.
1.8.0: QA1-FS-008 partial (#338, deterministic race tests; gaps reproduced, fixes in PR 2–4): 65 cases.
1.9.0: QA1-FS-008 – Linux fixed (GHSA-9vh5-2vch-2r68, handle-based output); Windows and sources open: 65 cases.
1.10.0: QA1-REC-003 – Linux file/stream targets unnamed (O_TMPFILE), no leftover after a kill: 65 cases.
1.11.0: QA1-FS-008 – Windows fixed too (GHSA-9vh5-2vch-2r68, handle-based output); sources open: 65 cases.
1.12.0: QA1-FS-008 covered – sources race-safe too (#338 PR 4): 65 cases.
1.13.0: QA1-REC-003 – named leftovers detected on the next run, removed only after confirmation (#338 PR 5): 65 cases.
2.0.0 (#405 A1): schema 2 adds claims, findings and can-fail evidence. All 43 formerly covered
cases become partial until a negative control or mutation with a run record proves the test can fail.
QA1-FS-008 additionally records the confirmed races in #338. Historical baseline passes remain
historical execution records; they do not upgrade a case to covered under schema 2.
2.1.0 (#404, #428): first claim QA1-CLAIM-001 – register clearing refuses to build on unsupported
architectures when the module is compiled (riscv64 test `tests/test_unsupported_arch.py`, negative control recorded); status `partial`, **unverified** until a
mutation result exists (SPEC 8a rule 7).
3.0.0: REST API removed. QA1-API-001, -002 and -004 are retired, QA1-API-003 now checks that the removed
command names its last version, API parts leave the remaining cases and their execution records.
[Execution evidence](FAULT_RECOVERY_EVIDENCE.md) pins signed source/CI; broad original gaps stay open.

### Files, status and execution

- [attack-matrix.json](attack-matrix.json) is the authoritative case source, initially 47 cases.
- [attack-baseline.json](attack-baseline.json) contains separately versioned execution records.
- `python3 scripts/check_attack_matrix.py --summary` prints a bilingual table without maintaining
  a second copy. Run from the repository root; omit `--summary` for validation only.
- `python3 -m unittest discover -s tests -p 'test_attack_matrix.py' -v` tests the validator.
- `python3 scripts/evidence_matrix.py --check` checks the generated [evidence view](EVIDENCE_MATRIX.md).
- `python3 scripts/run_expected_failures.py` runs every platform-relevant expected-failure test.

| Coverage status | Meaning |
|---|---|
| `covered` | Existing automatic assertions and recorded can-fail evidence cover this narrowly described case |
| `partial` | Some variants, preconditions or evidence are missing |
| `missing` | No dedicated test/evidence found, including guarantees the product does not offer |
| `manual` | Controlled manual verification is needed; not executed merely by documenting it |
| `not-applicable` | The mechanism/component does not apply to this platform or current product; reason required |

`implementation_state` independently distinguishes `implemented`, `documented-only`,
`not-implemented` and `not-applicable`. `automation` distinguishes `automated`, `automatable`,
`manual` and `not-applicable`. Neither field establishes successful execution.
Execution uses `passed`, `failed`, `skipped`, `not-run` or `unknown` in baseline records.
A documented test, successful compilation or green parent job is not a passed security assertion.
Empty evidence references mean **no recorded execution**, even when a test exists.

### Data contract, version 2

Both documents require integer `schema_version: 2`; unknown fields and duplicate JSON keys fail.
Matrix: `matrix_version` (SemVer), `reviewed_source_commit` (full 40-character SHA), `cases`.
Baseline: `baseline_version` (SemVer), matching `matrix_version`, `evidence`.

| Case field | Contract |
|---|---|
| `id`, `category`, `component_paths` | Stable `QA1-<CRY/FMT/FS/MEM/ISO/REC/API/PLT>-NNN`, category, existing component files |
| `kind` | Required `attack`, `claim` or `finding`; claim/finding IDs use `QA1-CLAIM-NNN` / `QA1-FIND-NNN` |
| `claim_sources` | Claims only: nonempty `{type: doc\|issue\|advisory, ref}` list; documents use `docs/...#anchor`, issues `#123`, advisories `GHSA-...` |
| `can_fail_evidence` | `{type: mutation\|negative-control, ref, run}` list; `covered` requires at least one recorded proof |
| `scenario`, `expected_behavior`, `boundary`, `preconditions` | Objects with nonempty, equally maintained `de` and `en` text |
| `implementation_state`, `coverage_status`, `automation` | Independent implementation, scoped test coverage and automation states |
| `platforms`, `features` | OS/architecture profiles and relevant default/no-default feature conditions; individual test cfg conditions still apply |
| `test_refs` | Path, exact function/symbol, kind and `stage: existing|planned`; empty requires a gap |
| `ci_refs` | Workflow path, job key, runner filter, gate mapping, existing/planned stage |
| `priority`, `issues`, `v2_ids`, `evidence_refs` | Evidence priority P1–P3, issue numbers, existing V/C/U IDs, execution-record IDs |
| `gap`, `next_evidence` | Bilingual missing variant and next evidence step; null only for covered cases |
| `retired`, `replacement` | Keep retired IDs visible; optional replacement must exist and differ |

Test kinds: `rust-integration`, `rust-unit`, `doctest`, `python`, `fuzz`, `manual`.
Active findings require an issue and an existing integration-test reference with stage `expected-failure`
and `expected_message`. Retired findings retain their ID and history, but have no active
expected-failure test and are skipped by the runner. Findings cannot target unsupported Windows ARM64.
The runner invokes each active reproduction separately with `cargo test --locked --test
<target> <symbol> -- --ignored --exact`; success, no selected test, or a failure without the expected
message in the first line of that test's panic payload or its returned-error line fails CI.
Each declared feature profile runs separately: `default` and `no-default`
(`--no-default-features --features secret-alloc`; the same build as `default` since the REST API is gone). Reproduction tests for vulnerabilities are published only with the fix (#405).
The generated bilingual evidence view lists only `claim` and `finding` cases, with lifecycle
and replacement separate from coverage status. A1 adds neither kind.
`covered` is the schema-2 meaning of *verified* under SPEC 8a rule 9; other states are unverified.
The validator checks local file/symbol presence, **not** language semantics, compiled attributes,
assertion strength or the truth of a CI result. It never imports referenced files, executes stored
commands or accesses the network. Absolute/traversal paths and symlinks escaping the repository fail.
Planned references cannot establish `covered` or a `passed` result.
Workflow validation recognizes this repository's indented job form; actionlint and existing
workflow policy remain responsible for full workflow checks. `required-except-arm64` maps the
existing CI test jobs: three protected runner checks, optional native ARM64. It changes no rules.

Each evidence record identifies `id`, `source_commit`, observation time `observed_utc`, `origin`
(local/ci), `result`, platform, runner, feature configuration, observed environment, scoped
case/test references and bilingual `limits`. CI requires positive run/job/attempt IDs and the
matching job URL. Local records have null CI identifiers and URL. Kernel, page size or toolchain
not observed are `unknown`. Case/evidence references are reciprocal; a result covers only its
listed test references and environment. Partial/missing variants stay open despite a passing
subset. Historical records are not results on the current revision.

### Maintenance and reproduction

Never reuse IDs. Add cases with a MINOR matrix version; wording/reference corrections without
changed expectations use PATCH. Changed security semantics or incompatible contract require MAJOR
and review. Baseline updates have their own version and pin the matching matrix version.
Keep retired cases with reasons and optional replacement IDs. Git preserves older snapshots.
Review version bumps and ID continuity in the PR; the offline validator cannot infer semantic
changes or historical ID reuse from a shallow checkout.

Record real executions only, with full source SHA, platform/features, UTC observation date,
run/job/attempt and assertion scope. If logs expire, mark the evidence `unknown` and explain the
loss; never reconstruct a green result. Retain sanitized excerpts and hashes outside Git when
needed. Do not commit generated keys, encrypted archives, raw fuzz corpora or secret-bearing logs.
A reporting-only commit may follow a tested revision: record the tested SHA and verify unchanged
relevant product/test/workflow files rather than making a self-referential HEAD claim.

```text
cargo test --locked --test files_replay
cargo test --locked --test files_v2_roundtrip c06_downgrade_and_unknown_versions_are_rejected -- --exact
cargo test --locked --test sandbox_cli -- --nocapture
cargo test --locked --lib crypto::
python3 scripts/check_attack_matrix.py --summary
```

The full local checklist is in [DEVELOPMENT.md](../development/DEVELOPMENT.md). New runtime tests use existing
runtime-generated keys, helpers and tiny synthetic files. No production data or additional crates.
For Linux sandbox evidence, record actual kernel/Landlock capability and inspect conditional
skips; helper output may be captured even with `--nocapture`. Do not disable protections for tests.

### Baseline and platform boundaries

Initial B1 evidence: [main CI 43879233746](https://github.com/SpecterAoD/pqkeep/actions/runs/43879233746),
`4e34468d5dafacdaed994b9e29def2afa53be72a`. Reviewed logs report 524 Rust tests on Ubuntu latest
x86_64, 524 on native Ubuntu 22.04 ARM64 and 460 on Windows x86_64, including doctests/helper
entry points. Zero `ignored` does not count cfg exclusions or internal early returns.
The baseline lists only observed test symbols; it does not infer active Landlock enforcement
or actual denied locking from a successful parent test. Windows process hardening reports
unsupported; Linux-only tests are not Windows security evidence.

B2: [fuzz run 43667929295](https://github.com/SpecterAoD/pqkeep/actions/runs/43667929295) on
`a52353d062db29ae9d56721a65e9d99ffad1499f`, eight successful jobs, two detailed campaign records
(header v2 and stream tamper). Relevant source/fuzz/lock/config paths were unchanged between B2
and B1; this remains historical evidence. Pinned nightly, bounded time/RSS/maxinput and a seed
make an experiment describable, not bit-identical across environments.

The existing `ci.yml:test` validates the catalogue, checks the generated view, runs the Python
tests and runs expected failures on all four native runners. The expected-failure list is empty
in A1. Default Rust tests run on Ubuntu latest, Ubuntu 22.04, Ubuntu 22.04 ARM64 and
Windows latest. No new workflow is introduced;
expected failures are a new required step in the existing test job. Fuzz triggers/budgets remain
unchanged; a catalogue edit alone does not run fuzzing.

Known limits remain explicit in each case: valid whole-file replay is accepted; no trusted
freshness register/global version floor exists. Relabelled versions, weak KDF settings and modified
slots are rejected within existing tests. Old copies remain readable after recipient changes.
Windows has no equivalent sandbox (#130); access lists of read secret files are checked since #129; WER suppression is not guaranteed.
Locking is mandatory (see LOCKED_SECRETS.md); zeroization retains compiler/OS limits; abort skips Drop. Ordinary cleanup tests do not prove
SIGKILL/OOM/power-loss recovery. Source/publish/FAT races are documented. STREAM buffers are bounded,
but source/path bookkeeping and Argon2 memory are not constant total process memory.
ARM64 evidence uses 4-KiB pages; 64-KiB kernels need separate controlled verification.
Windows ARM64 is not a current release/CI target. Header fuzzing's 64-KiB input limit does not
reach every allowed large header. These are gaps, not guarantees introduced by this catalogue.

### Rollback

**Implementation evidence (2026-11-16):** [CI 43947063245](https://github.com/SpecterAoD/pqkeep/actions/runs/43947063245)
passed all ten jobs on checkout `c817c4464fc668238394231ca97028e3cba42019`, byte-identical to
signed branch `e735edb83559214c85d5de491f267a4a659f93fe` before this reporting-only update.
Linux default: 526 tests on each runner; no-default: 491 on Ubuntu latest. Windows: 462/429.
The 25 validator tests pass; Windows skips the Unix-only symlink fixture. Added no-default steps
took 96 s (Linux) and 148 s (Windows); catalogue steps <1 s on Linux, 4 s on Windows.
Local checks passed, including both Rust feature suites and all 105 Python tests without skips.
Practical revert of the two implementation commits in a separate worktree produced the exact
recorded base tree; fmt/limits/smoke and re-check/decrypt passed, generated key/archive hashes
unchanged. No production data, merge or deployment. Baseline 1.0.1 links exact new assertions;
the subsequent reporting commit does not alter product, test or workflow code.

Revert the isolated implementation PR through a signed, reviewed PR; validate affected references
and CI, especially if later work depends on the catalogue. No key/archive migration is needed.
A practical pre-merge check uses a separate temporary worktree, reverses only #151 changes,
compares the resulting tree to its recorded base and runs existing checks/smoke tests. Generated
synthetic key/archive hashes must remain unchanged. Preserve existing user work and evidence;
never force-push, remove protections or merge without approval.
