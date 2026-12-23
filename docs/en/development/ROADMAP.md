# Roadmap

As of 2026-12-23. Direction and reasons: [ADR: Focused core](ADR_FOCUSED_CORE.md). Platform:
[ADR: Linux server first](ADR_LINUX_SERVER_FIRST.md). Binding rules: [SPEC](../reference/SPEC.md). What has
been done so far is in the [changelog](../../../CHANGELOG.md).

## Current work: restructuring

Each step is a series of small pull requests. Moving code and changing it never happen in the same one.

1. **Record the direction:** ADR, SPEC, rules, roadmap; then sort the issues.
2. **Remove frozen code from `main`:** REST API (done), `.pqsig`, `.pqkf`, own key kinds, factor file and container
   version 2. Everything stays available in tag `archive-full-scope-2026-12`.
3. **Split into five crates:** `secretrun`, `pqkeep-container`, `pqkeep-age`, `pqkeep-openpgp`, `pqkeep-cli`.
   CI enforces the direction of the dependencies. Then merge the documents and switch to English only.
4. **Small API, fewer patches:** settle the interface of `secretrun`, then remove vendor patches one group at
   a time, measured before and after.

## Milestones

| Milestone | Goal | Done when | Issues |
|---|---|---|---|
| **M1 – Hardening library** (P0/P1) | `secretrun` as its own crate with a small API | usable without PQKeep, works with the caller's allocator, every promise has a test | #98, #99, #147, #150, #163, #382, #384, #402, #425, #480 |
| **M2 – Fewer patches** (P1) | use unmodified crates wherever `run` protects them | every remaining patch has a stated reason and passes the upstream tests | #386, #400, #413, #437 |
| **M3 – Key container** (P1) | `pqkeep-container` with one format version | parser is fuzzed, all header data is bound, format documented | #153, #336, #397 |
| **M4 – age and OpenPGP** (P2) | hybrid encryption in two crates | interoperability with other implementations is tested in CI | #500, #501 |
| **M5 – External review** (P2) | library ready to publish | independent review done, material for RustCrypto prepared | #71, #154, #226, #274, #482 |
| **Later** (P3) | key agent, `rewrap` for age, hardware keys, verified updates | not scheduled; not before the restructuring is finished | #89, #143, #481 |

M1 comes first, because the other parts build on it. P0 and P1 issues take precedence over features.
Milestones have no dates.

## Frozen

File format, signature format, own key kinds, server and everything that depends on them. The
[ADR](ADR_FOCUSED_CORE.md#what-is-frozen) lists them and explains how to restore them. Issues:
[`is:closed label:status:frozen`](https://github.com/SpecterAoD/pqkeep/issues?q=is%3Aclosed+label%3Astatus%3Afrozen).
