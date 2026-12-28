# Roadmap

As of 2026-12-27. Direction and reasons: [ADR: Focused core](ADR_FOCUSED_CORE.md). Platform:
[ADR: Linux server first](ADR_LINUX_SERVER_FIRST.md). Binding rules: [SPEC](SPEC.md). What has
been done so far is in the [changelog](../CHANGELOG.md).

## Restructuring: finished

1. **Record the direction:** done.
2. **Reduce `main` to the core:** done.
3. **Split into five crates:** done; CI enforces the direction of the dependencies.
4. **Small API, fewer patches:** done. Of 19 patched crates 17 are back to the originals from crates.io, running inside
   `secretrun::run`; `age` and `age-core` stay patched for now ([why](AGE.md#implementation-notes-478)).
5. **Final check** of the whole repository: done on 2026-12-26.

## Next

1. **`v0.3.0-beta.1` and `v0.3.0-beta.2`**, the first releases of the reduced PQKeep: done on 2026-12-27 and 2026-12-28.
2. **`secretrun`, `pqkeep-container` and `pqkeep-openpgp` 0.1.0 on crates.io** (#71): done on 2026-12-27.
   `pqkeep-age` stays here, because it needs the patched `age`; the program depends on it. The library `pqkeep` combines
   the three published crates.
3. **Independent audit** (#154), required for 1.0.

`secretrun` stays in this repository for now.

## Milestones

| Milestone | Goal | Done when | Issues |
|---|---|---|---|
| **M1 – Hardening library** (P0/P1) | `secretrun` as its own crate with a small API | usable without PQKeep, works with the caller's allocator, every promise has a test | #98, #147, #150, #163, #425 |
| **M2 – Fewer patches** (P1) | use unmodified crates wherever `run` protects them | every remaining patch has a stated reason and passes the upstream tests | #437 |
| **M3 – Key container** (P1) | `pqkeep-container` with one format version | parser is fuzzed, all header data is bound, format documented | #153, #336 |
| **M4 – age and OpenPGP** (P2) | hybrid encryption in two crates | interoperability with other implementations is tested in CI | #500, #501 |
| **M5 – Publication and external review** (P2) | `secretrun`, `pqkeep-container` and `pqkeep-openpgp` on crates.io, later 1.0 | 0.1.0 published; independent review done before 1.0 (material: [overview](SECRETRUN.md), [upstream](UPSTREAM.md)) | #71, #154, #226, #274 |
| **Later** (P3) | key shielding for long-lived keys | not scheduled | #481 |

M1 comes first, because the other parts build on it. P0 and P1 issues take precedence over features.
Milestones have no dates.
