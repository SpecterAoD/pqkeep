# Fault recovery evidence

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:2109ae0e4c5ac9c25628b8c896a6dbf8dcfe237ff9e0b44aead883b2d2fede20 -->

**English** | [Deutsch](../../de/security/FAULT_RECOVERY_EVIDENCE.md)

## #338 recovery changes (working tree based on `d62ffa1`)

On Linux the candidate and its parent remain open across the confirmation prompt. Removal rechecks identity, ownership and age; a directory also requires a bounded tree of owned, protected entries on the same device. A changed candidate is retained. A separate cancellation path checks the operation tag and the protected tree. Where safe removal is unavailable, leave the candidate in place. Default-no and noninteractive notice-only behavior are unchanged.

A Linux x86_64 unit check retained the replacement after consent. In the six-target integration run the process-kill and rekey suites passed; two leftover-dialog assertions failed on this host, which reports Landlock unavailable. Native Windows disposition, termination and #412 integration evidence is still required. Process termination tests do not establish power-loss durability or physical erasure.


<!-- /coderabbit-ai-generated:v1 -->
[Main CI 44838917029](https://github.com/SpecterAoD/pqkeep/actions/runs/44838917029/job/136642157083)
exposed a BrokenPipe race: a restart child without a pause could exit before the parent sent
an unneeded continuation byte. This is a test-protocol failure, not a storage failure. The owner
approved PR #280's test-only correction: send continuation only after an acknowledged pause.
The regression forces child exit before finish and failed deterministically on the old driver.
Exit status, bounded output, secret checks and ACK-before-kill assertions remain; no ignored
BrokenPipe, retry, sleep-based scheduling or production changes. Final execution is recorded in
PR #280; the historical native records above retain their original source and counts.

Issue [#152](https://github.com/SpecterAoD/pqkeep/issues/152), A–D approved on 2026-11-17,
E on 2026-11-20. [Merged PR #279](https://github.com/SpecterAoD/pqkeep/pull/279) records final
local checks and PR CI; the owner authorized merge and issue completion on 2026-11-21.
No production deployment. Post-merge test-driver correction: [PR #280](https://github.com/SpecterAoD/pqkeep/pull/280).

### Source and executed assertions

Signed implementation: `ba52dcd99a7326f3bbb2add69dde25deab3dc94f`, based on main
`9683df8ae8f8b284b4854fcd3e9d856a0edd947b`. Four thematic A–D commits and a separate Windows
expectation correction have valid GitHub signatures. CI actually checked out
`aa80258d60a81ef02f97a8b90e91a93505ccaae2`; its complete tree equals the signed implementation.
The evidence/documentation commits in PR #279 preserve product, test, dependency and workflow bytes.

[CI 44820659991](https://github.com/SpecterAoD/pqkeep/actions/runs/44820659991), attempt 1:

| Runner / platform | Job | Default passed | No-default passed |
|---|---|---:|---:|
| Ubuntu latest / Linux x86_64 | [136580413180](https://github.com/SpecterAoD/pqkeep/actions/runs/44820659991/job/136580413180) | 581 | 542 |
| Ubuntu 22.04 / Linux x86_64 | [136580413283](https://github.com/SpecterAoD/pqkeep/actions/runs/44820659991/job/136580413283) | 581 | not run |
| Ubuntu 22.04 ARM / Linux ARM64 | [136580413074](https://github.com/SpecterAoD/pqkeep/actions/runs/44820659991/job/136580413074) | 581 | not run |
| Windows latest / Windows x86_64 | [136580413305](https://github.com/SpecterAoD/pqkeep/actions/runs/44820659991/job/136580413305) | 519 | 482 |

Each suite has zero failed tests and two ignored private child entries explicitly invoked by
parent tests. They are never counted as passed attack scenarios. All applicable named new
assertions were found as passed in each recorded feature/platform log. Unix-only parent/symlink
and directory-sync assertions are excluded from Windows evidence, not counted as passing skips.
ARM64 reports Linux 6.8.0-1070-azure, 4096-byte pages and rustc 1.100.0. Environment values not
printed by other jobs remain unknown. This is no 64-KiB-page or Windows ARM64 result.

All ten CI jobs passed, including native fmt/clippy with both configurations, MSRV, release
binary hardening, limits, cargo-deny and gitleaks. [CodeQL](https://github.com/SpecterAoD/pqkeep/actions/runs/44820660008)
and [dependency review](https://github.com/SpecterAoD/pqkeep/actions/runs/44820660233) passed.
Existing workflows discover the tests; no new jobs, dependencies, privileges or uploads.
Workflow policy is unchanged and not triggered by this PR's paths; its local validator is
included in final local checks. CodeQL excludes test files; those files were explicitly reviewed.

### Initial failure, coverage and limits

The [initial Windows run](https://github.com/SpecterAoD/pqkeep/actions/runs/44819132853/job/136575140904)
failed two lock-test expectations: Rust mapped a sharing violation to Uncategorized instead of
PermissionDenied. The correction first requires raw Windows error 32 from an ordinary open
under the same share_mode(0) lock, then requires exact propagation of its ErrorKind. Preservation,
no-final-plaintext and successful retry checks remain. No product repair or weaker generic
is_err-only expectation was introduced. The failed record is retained beside successful reruns.

Matrix/baseline 1.1.0 has 59 cases: 36 covered, 11 partial, 8 missing, 2 manual,
2 not-applicable. The original 47 cases and eleven historical records remain unchanged. Twelve
new narrowly bounded cases REC-005–015/FS-009 become covered only after all applicable references
have actual native execution proof. Six passed CI records and the initial failed record give
18 evidence records in total. Historical records remain tied to their earlier sources.

Named checkpoints/byte indices select errors; child ACK selects kill/wait, with bounded pipes,
secret-safe output checks and parent-failure reaping. Watchdogs are failure bounds. Native
Windows locks model sharing semantics, not antivirus. Multistage tests drive real core saves,
not a production batch/UI transaction. Process termination retains a running kernel. Parent-sync
is still best effort; own private plaintext temps can survive kill. Broad OOM/race/WER/AV/ACL/
reparse/OS-crash/power-loss gaps remain open. No raw secrets, fixtures, plaintext or dumps uploaded.
Ordinary builds expose no fault feature, environment variable, CLI switch or remote interface.

### Practical rollback and compatibility

A separate worktree practically reverted the four A–D commits and reproduced the exact main
base tree. Formatting, limits, base build and smoke passed. Runtime-generated v1/v2 key files,
v2 factor and v1/v2 passphrase archives plus recipient archives were opened/checked/decrypted
before the change, with the implementation and after revert. Stored keys were actually unlocked
by recipient-archive check/decrypt. All protected source/key/factor/archive hashes stayed equal.
Fixtures lived only in a private temporary directory and were removed. No historical-release-
binary claim. Final test/report-only changes are included in the final PR rollback review.
After merge: separate signed revert PR, CI and explicit approval; no user-data migration.
