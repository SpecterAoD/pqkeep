# Deterministic faults and crash recovery

How tests inject write errors and process crashes (#152). This is test infrastructure, not a storage or
recovery guarantee. Recorded results: [EVIDENCE_MATRIX.md](EVIDENCE_MATRIX.md) and
[ATTACK_TEST_MATRIX.md](ATTACK_TEST_MATRIX.md).

## Invariants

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

## Kinds of failure

- **Process crash:** kernel and file system keep running. Only this case is established by kill tests.
- **OS crash:** volatile kernel state can be lost.
- **Power loss:** device and controller caches also matter.

Rename, file sync and best-effort parent sync alone prove neither of the latter two.

## Technique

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

## Cases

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
