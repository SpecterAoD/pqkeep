# Secret stack and vendor wipe evidence (#411)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

This matrix records observed results for the issue-specific protection paths. A passing
cross-build is not native execution. The repository-wide [evidence matrix](EVIDENCE_MATRIX.md)
tracks broader claims, including separate work on #338.

| Claim | Red control on original behavior | Green test on changed behavior | Boundary |
|---|---|---|---|
| Linux stack rejects either `MADV_DONTDUMP` or `MADV_WIPEONFORK` failure before the callback and discards the mapping | `each_rejected_advice_refuses_job_and_discards_mapping` failed: callback ran | Same test passed on native Linux x86_64 and aarch64 CI; `mincore` observed `ENOMEM`, next stack was fresh | Advice denial is test-only and thread-local; real kernel error is preserved. |
| Linux stack wipe, pool reuse, panic and nested call behavior | Existing regressions, not a new red control | 24 platform unit tests passed on native Linux x86_64 | A process killed by the OS cannot run cleanup. |
| Forked Linux child must not reuse a pool mapping whose lock was not inherited | `a_forked_child_never_reuses_the_parents_unlocked_pool` failed: the child reused its inherited pool | Same native Linux x86_64 child-process test passed after PID ownership check; hand mutation `s.pid == pid` → `s.pid != pid` was killed by the same test | A child must allocate and lock a fresh stack before executing the callback. |
| Rejected or undersized serde JSON scratch is wiped before protection ownership ends | `rejected_populated_scratch_is_wiped_before_unlock` failed with zero wipe calls | Three `protected_rejection` tests passed locally | Tests observe the protected allocation and destructor order; compiler copies are outside this claim. |
| Argon2 final block and byte scratch clear before finalization returns | `finalization_clears_block_bytes_and_final_block_before_return` failed on nonzero bytes | Success and error-path tests passed locally | This claim covers the named finalization fields, not every provider temporary. |
| HMAC in-place finalization retains the keyed state for reuse | `finalize_in_place_remains_keyed_for_the_next_message` failed against a fresh keyed state | Same test passed locally | Existing algorithm and output format remain unchanged. |
| Partial Landlock blocks private work | `partial_landlock_refuses_before_seccomp_installation` failed on the former warning path | Both status tests passed on native Linux x86_64 | Full Landlock ABI is required; older kernels now refuse protected operations. |
| Linux secret-heap cleanup failures are fatal | `failed_heap_release_aborts` failed because invalid unlock/unmap returned normally | Same subprocess test passed on native Linux x86_64 | The test uses an invalid address in its own child; no real secret is involved. |
| Linux secret-heap page-size query must succeed before private work | `unavailable_page_size_refuses_private_operation` failed because a 4 KiB guess let the callback run | Same deterministic native Linux x86_64 test passed after making the query fallible | The test injects a query failure only in test builds. |
| Registry-backed secret locks must not ignore a failed `LockGuard` unlock in release builds | Local `region::lock::tests::failed_guard_drop_aborts` failed: debug assertion produced a test failure instead of process abort; release builds would omit the assertion | Same Linux child-process test passed with SIGABRT; the Windows child-process test passed in [native CI](https://github.com/SpecterAoD/pqkeep/actions/runs/48620485451); 32 region unit tests and Linux/Windows `no_std` cross-checks passed | PQKeep uses `region::LockGuard` for secret page locks. The vendor `ProtectGuard` and `Allocation` guards are unused in this secret path. |
| Windows fiber has no usable unlocked edge | Native Windows CI test `entire_fiber_stack_is_locked_above_a_hard_barrier` failed on a reserved 8 KiB page before the change ([run 48551422757](https://github.com/SpecterAoD/pqkeep/actions/runs/48551422757)) | Native Windows platform suite and secret-stack step passed on changed head `24b2952` ([run 48554089423](https://github.com/SpecterAoD/pqkeep/actions/runs/48554089423)) | Stack bounds, committed pages, bottom guard, working-set residency and lock bits are read from Windows APIs; full CI remains separate. |
| Windows secret-heap cleanup failures are fatal | Native Windows `failed_heap_release_aborts` failed because invalid unlock/free returned normally; 71 other platform tests passed ([run 48555710473](https://github.com/SpecterAoD/pqkeep/actions/runs/48555710473)) | Native Windows platform suite passed on fixed head `d188059` ([run 48557235502](https://github.com/SpecterAoD/pqkeep/actions/runs/48557235502)) | The child uses an invalid address; no secret is involved. |

The Windows fiber path commits and verifies the whole reserved stack interval before the
private callback, keeps one inaccessible bottom page, locks every other page, then wipes
and unlocks that range before deleting the fiber. The native Windows platform test
passed; external review of the final commit remains separate. The Linux stack requires both advice calls before
pool admission. Failed cleanup aborts rather than returning a success value.

The full run on `109aa89d` passed on `ubuntu-latest` and Windows, but the Ubuntu 22.04
x86_64 and aarch64 jobs failed at `cli_anonymous`: key generation returned
`sandbox could not be enabled`. The local isolated reproduction confirmed the same
Landlock refusal. With maintainer approval, the old-kernel CI jobs now run library,
platform, memory-residue and security-policy tests plus the native
`incomplete_landlock_abi_refuses_key_generation` test, which passed locally and
requires exit 1, the sandbox error, and no output key. The named test must actually
run; zero selected tests fail the CI profile. Full CLI tests remain on current Linux
and Windows runners. The [CI run on implementation commit `37a8725d`](https://github.com/SpecterAoD/pqkeep/actions/runs/48620485451) passed on current Linux, Windows and Ubuntu 22.04 x86_64/aarch64, including the native Windows guard test. CodeQL, fuzzing, dependency review, workflow policy, cargo-deny, Gitleaks and binary hardening also passed.
Backup-monitoring fake-provider cases still run on old kernels; real CLI fixtures and
interactive terminal success cases run on current Linux and Windows runners.

The `--no-sandbox` user override remains a separate, explicit mode. Windows process
sandbox parity is tracked in #404; #411 does not claim to implement AppContainer or a
restricted token. Core dump policy, compiler/register copies and process termination
remain OS and threat-model limits described in [LOCKED_SECRETS.md](LOCKED_SECRETS.md).
