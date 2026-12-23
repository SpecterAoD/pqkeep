# ADR: Focused core

Status: **accepted** (maintainer decision, 2026-12-23) · Builds on [Linux server first](ADR_LINUX_SERVER_FIRST.md):
its platform decision stays in force. Its direction for later milestones (decision 4) is narrowed by this ADR;
server and TLS work is frozen.

## Context

PQKeep grew into five products at once: its own file format (`.pqkf`), its own signature format (`.pqsig`),
its own key kinds, a REST server, and memory hardening. One maintainer cannot keep all of them reviewed and
tested. age and OpenPGP (RFC 9580, RFC 9980) now offer hybrid post-quantum encryption, so a separate
file format adds little. The hardening is what other tools do not provide.

The hardening itself was hard to reuse: it relied on more than 20 patched copies of other crates, and
`[patch.crates-io]` does not reach users of a published library. The open question was whether
**unmodified** crates can be protected from the outside.

## Feasibility result

Each operation ran 100 times per variant and case. Afterwards the process memory was searched for keys and
intermediate values. "Inside" means that the call runs in PQKeep's locked, wiped stack and heap scope (`run`).

| Unmodified crate | Called directly | Called inside `run` |
|---|---|---|
| AES-256-GCM | residue in 100 of 100 | none found |
| ML-KEM-768 | residue in 100 of 100 | none found |
| Argon2id, without the `parallel` feature | residue in 100 of 100 | none found |
| Argon2id, with `parallel` and 4 lanes | residue in 100 of 100 | **residue in 100 of 100** |

Tested on x86_64 (without AVX, with AVX2 or AVX-512) and on native aarch64. Method, commands and numbers:
branch `experiment/unpatched-providers`, commit `870ea5b`, directory `experiments/unpatched-providers/`.

Limits of this result:

- "None found" means not found by this test. It does not see registers, kernel buffers, values during the
  computation, other encodings, or fragments below 8 bytes.
- Work that a crate moves to its own threads is not protected. Argon2id is therefore built without `parallel`.
- age and OpenPGP as a whole, HKDF, HMAC, ML-DSA, X25519 and Ed25519 are not covered by the table. No patch
  is removed before the calls that depend on it have been measured.
- Argon2id was searched with 1 MiB. `run` allows 512 MiB of heap, the strongest profile needs 1 GiB.
  Passing that block in as a separately locked buffer is planned but not measured.

## Decision

1. **Five parts, each its own crate**, with dependencies pointing downwards only:
   - **`secretrun`**, the hardening library and the main contribution: run a call in locked memory that is
     wiped afterwards. It complements existing crypto crates and does not replace them.
   - **`pqkeep-container`**: passphrase-protected key files (`*.key.json`) for age and OpenPGP keys only.
   - **`pqkeep-age`** and **`pqkeep-openpgp`**: hybrid encryption with the existing implementations.
   - **`pqkeep-cli`**: a small command line, including the passphrase check, generator and word lists.
2. **One container format.** Version 1 stays unchanged. Version 2 and the factor file are removed. Any
   change to the format needs maintainer approval.
3. **Passphrase strength is checked by the CLI, not by the container crate.** This is weaker for direct
   library users than today's type-enforced check, so the container call will be named as unchecked.
4. **Only measured properties are promised.** Without `memfd_secret` or enough lock quota nothing runs; the
   only weaker mode stays the explicit option `--allow-without-secretmem`.
5. **Licence:** `secretrun` is `MIT OR Apache-2.0`, everything else stays Apache-2.0.
6. **Language:** English only. The README is also kept in German.
7. **No compatibility code and no migration** for frozen formats.

## What is frozen

| Area | Content |
|---|---|
| File encryption | `.pqkf` versions 1–4: folders, streaming, `check`, `list`, padding, anonymous recipients, hidden sender |
| Signatures | `.pqsig` and sender signatures inside `.pqkf` |
| Own key kinds | plain ML-KEM, ML-DSA and AES-256 keys. The algorithms stay where age, OpenPGP or the container need them |
| Server | REST API, daemon, remote access, Docker images |
| Planned, not built | drive container, `pqkeep-exchange`, contacts, backup manifest, key rotation |

Until each part is removed from `main`, it receives security fixes only.

## Where it is and how to restore it

- **Tag `archive-full-scope-2026-12`** (commit `db59c09`): the complete state, with all code, tests and
  documents. Unmerged work is in branches `archive/**`. Windows and desktop stay in tag
  `archive-windows-desktop-2026-12`.
- **Issues** are closed as "not planned" with label `status:frozen` in milestone
  "Frozen – full scope 2026-12". Find them with `is:closed label:status:frozen`.
- **To read or build the old state:** `git checkout archive-full-scope-2026-12`, then `cargo build --locked`.
- **To resume a topic:** reopen its issue, and build it as a separate crate on top of the new ones instead of
  merging the old code back.

## Consequences for users

- **Decrypt `.pqkf` files and verify `.pqsig` files with the old version.** `v0.2.0-beta.1` is the last
  release that supports them. Keep that program as long as you keep such files, or re-encrypt them with age
  or OpenPGP. Archives with names that differ only in case need a build of the archive tag
  (`decrypt --case-sensitive`).
- Key files for age and OpenPGP without a factor file stay readable. Key files with a factor file, and plain
  ML-KEM, ML-DSA or AES-256 key files, also need the old version.
- Folders must be packed first, for example with `tar`. `check`, `list`, anonymous recipients, padding and
  the REST API have no replacement.
- The German user interface is removed.
