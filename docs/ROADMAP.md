# Roadmap

As of 2026-12-31. Direction and reasons: [ADR: Focused core](ADR_FOCUSED_CORE.md). Platform:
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

Done: `v0.3.0-beta.1` to `v0.3.0-beta.3`, and the libraries `secretrun`, `pqkeep-container`, `pqkeep-openpgp` and
`pqkeep` on crates.io. `pqkeep-age` stays here, because it needs the patched `age`; the program depends on it.

The order, without dates:

1. **New versions of the published crates** (#71): `secretrun`, `pqkeep-openpgp` and `pqkeep`.
2. **Open hardening work on Linux:** #663, #600, #641; then #659 (add a revocation to an OpenPGP certificate).
3. **Containers:** measure what Docker and Podman need, and document it (#635). An official image is not planned.
4. **Windows** (#579): `secretrun` first, then the key container, age, OpenPGP and the program.
5. **Independent audit** (#154), required for 1.0.

Beta versions appear regularly, after a finished block of work, and at once for security fixes. PQKeep stays in beta
while features are being added. `secretrun` stays in this repository for now.

## Platforms

Supported today: **Linux x86_64 and aarch64 only**. Every other target refuses to build.

| Platform | State |
|---|---|
| Linux servers | supported, always first |
| Docker, Podman | not tested yet (#635) |
| Windows | planned before 1.0, step by step (#579) |
| macOS | only later or with a contributor, because the maintainer has no Mac |
| Android, iOS | distant future, no plan |

Rules for every new platform:

- First measure what the system can protect, then promise it.
- No protection on Linux gets weaker because of another platform.
- Weaker protection is an explicit choice of the user, never a silent fallback.
- Until a platform is supported, it refuses to build.

## Milestones

| Milestone | Goal | Done when | Open issues |
|---|---|---|---|
| **M1 – Hardening library** (P0/P1) | `secretrun` as its own crate with a small API | usable without PQKeep, works with the caller's allocator, every promise has a test | #163, #425, #600, #635, #641, #663 |
| **M2 – Fewer patches** (P1) | use unmodified crates wherever `run` protects them | every remaining patch has a stated reason and passes the upstream tests | done, except `age` and `age-core` |
| **M3 – Key container** (P1) | `pqkeep-container` with one format version | parser is fuzzed, all header data is bound, format documented | done |
| **M4 – age and OpenPGP** (P2) | hybrid encryption in two crates | interoperability with other implementations is tested in CI | #659 |
| **M5 – Publication and external review** (P2) | `secretrun`, `pqkeep-container` and `pqkeep-openpgp` on crates.io, later 1.0 | 0.1.0 published; independent review done before 1.0 (material: [overview](SECRETRUN.md), [upstream](UPSTREAM.md)) | #71, #154, #226 |
| **Later** (P3) | Windows; key shielding for long-lived keys; power loss, hibernation and VM hosts | Windows see above, the rest is not scheduled | #481, #579, #601 |

M1 comes first, because the other parts build on it. P0 and P1 issues take precedence over features.
Milestones have no dates.
