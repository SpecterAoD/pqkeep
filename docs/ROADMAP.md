# Roadmap

As of 2026-12-26. Direction and reasons: [ADR: Focused core](ADR_FOCUSED_CORE.md). Platform:
[ADR: Linux server first](ADR_LINUX_SERVER_FIRST.md). Binding rules: [SPEC](SPEC.md). What has
been done so far is in the [changelog](../CHANGELOG.md).

## Current work: restructuring

Each step is a series of small pull requests. Moving code and changing it never happen in the same one.

1. **Record the direction:** done.
2. **Reduce `main` to the core:** done.
3. **Split into five crates:** done; CI enforces the direction of the dependencies.
4. **Small API, fewer patches:** done. Of 19 patched crates 17 are back to the originals from crates.io, running inside
   `secretrun::run`; `age` and `age-core` stay patched for now ([why](AGE.md#implementation-notes-478)).
5. **Final check** of the whole repository: in progress.

`secretrun` stays in this repository for now. It is published on crates.io once its interface is stable
and its documentation is understandable without PQKeep. It needs no patched dependencies.

## Milestones

| Milestone | Goal | Done when | Issues |
|---|---|---|---|
| **M1 – Hardening library** (P0/P1) | `secretrun` as its own crate with a small API | usable without PQKeep, works with the caller's allocator, every promise has a test | #98, #147, #150, #163, #382, #384, #425, #480 |
| **M2 – Fewer patches** (P1) | use unmodified crates wherever `run` protects them | every remaining patch has a stated reason and passes the upstream tests | #386, #437 |
| **M3 – Key container** (P1) | `pqkeep-container` with one format version | parser is fuzzed, all header data is bound, format documented | #153, #336 |
| **M4 – age and OpenPGP** (P2) | hybrid encryption in two crates | interoperability with other implementations is tested in CI | #500, #501 |
| **M5 – External review** (P2) | library ready to publish | independent review done, [material](SECRETRUN.md) for [RustCrypto](UPSTREAM.md) prepared | #71, #154, #226, #274, #482 |
| **Later** (P3) | key shielding for long-lived keys | not scheduled | #481 |

M1 comes first, because the other parts build on it. P0 and P1 issues take precedence over features.
Milestones have no dates.
