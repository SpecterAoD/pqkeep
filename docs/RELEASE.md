# Release process

For the maintainer. Implementation: `.github/workflows/release.yml`; requirements: SPEC 5a;
checklist: [release checklist](#release-checklist) (below); version numbers: [VERSIONS.md](VERSIONS.md).

**Dry run:** Actions → Release → Run workflow (`main`); after build, package installation tests and
the manifest check, approve the `release` environment when asked;
the artifact `release-bundle` is produced and the "verification" job must pass. No GitHub release
is created. Attestations and Sigstore entries are public and permanent (checksums and workflow
identity only).

**Release or beta:** set the version in `crates/pqkeep-cli/Cargo.toml` via PR; on current `main`
(`git switch main && git pull --ff-only`) run
`git tag -s v<version> -m "PQKeep v<version>"`, `git verify-tag v<version>`,
`git push origin v<version>`; approve signing and drafting in the existing `release` environment; only after
verification succeeds, open the draft under Releases, review it and publish. The workflow stops if the tag signature
does not match `.github/allowed_signers`. If something fails before publishing: delete the draft and the tag, fix, tag
again. Never delete or move a published tag.

**Package content:** `pqkeep` only.

**Artifacts and manifest:** a release consists of exactly four user artifacts, each with its own
CycloneDX SBOM:

| Artifact | File | SBOM |
|---|---|---|
| Linux AMD64 | `pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz` | `…-x86_64-unknown-linux-gnu.cdx.json` |
| Linux ARM64 | `pqkeep-<version>-aarch64-unknown-linux-gnu.tar.gz` | `…-aarch64-unknown-linux-gnu.cdx.json` |
| Debian amd64 | `pqkeep-<version>-amd64.deb` | `pqkeep-<version>-amd64.deb.cdx.json` |
| Debian arm64 | `pqkeep-<version>-arm64.deb` | `pqkeep-<version>-arm64.deb.cdx.json` |

`SHA256SUMS` covers all eight files; the four artifacts and `SHA256SUMS` each get a Sigstore bundle, and every
artifact gets a build provenance and a CycloneDX attestation; the provenance is also attached as
`pqkeep-<version>.intoto.jsonl` (Sigstore bundle, verifiable offline with
`gh attestation verify <file> --bundle …`; the "verification" job checks it against every artifact). `scripts/release_manifest.py`
holds the fixed list. The "artifact manifest" job (also in PRs, without permissions) rejects
missing, additional, duplicate or wrongly assigned files and checks the assignment: SBOM ↔
target and commit, package ↔ architecture, program in the package ↔ program in the archive of
the same architecture. Only its result (`release-input`) is signed, and only after all
installation and lifecycle jobs passed; the "verification" job checks the finished bundle
against the manifest again. `candidate-debian-*` and `lifecycle-debian-*` are never published.
For a signed tag the package version is `<upstream>-<revision>` with `~` before a pre-release
identifier (e.g. `0.1.0~beta.2-1`), otherwise the CI scheme `…~ci.<UTC time>.<commit>`; the
release file name follows the archive scheme because GitHub replaces `~` in asset names. The
package SBOM is derived from the archive SBOM of the same architecture, with its own
`serialNumber` and `pqkeep:debian:*` properties. Both Linux targets build natively with glibc
symbols capped at 2.35; tested distributions and limits: [package tests](DEVELOPMENT.md#package-tests).

## Release checklist

(also for betas)

- [ ] CI on `main` green (Linux x86_64 and ARM64), `cargo audit`/`deny` without open findings
- [ ] Version in `crates/pqkeep-cli/Cargo.toml` and `CHANGELOG` updated
- [ ] Every lock file follows the new versions, those of `fuzz/`, `timing/` and `examples/aes-gcm/` too
- [ ] **Signed** Git tag `vX.Y.Z` or `vX.Y.Z-beta.N` created
- [ ] Release workflow ran in the `release` environment (reviewer approved)
- [ ] Four artifacts (Linux AMD64/ARM64, Debian amd64/arm64): each with build provenance and
      SBOM attestation, Sigstore signature and SBOM; `SHA256SUMS` (signed); manifest job green
- [ ] Package revision in `packaging/debian/metadata.json` checked (new upstream version: `1`)
- [ ] Verification job green (attestation, signature, checksum)
- [ ] Release draft checked (assets, notes) and published by hand
- [ ] Beta marked as "Pre-release"
- [ ] Release notes in English, including verification instructions

## Libraries on crates.io

Libraries: `secretrun`, `pqkeep-container`, `pqkeep-openpgp`, `pqkeep`, in this order, because each needs the ones before it.
Implementation: `.github/workflows/publish-crate.yml` with [Trusted Publishing](https://crates.io/docs/trusted-publishing): no
stored token. `CRATES` in `scripts/release_crate.py` is the fixed list; `pqkeep-age` and `pqkeep-cli` must never be on it.
**A published version is permanent:** it can only be yanked.

1. Set the version in the `Cargo.toml` of the crate via PR ([rules](VERSIONS.md)). CI builds all four from their package
   contents alone (`cargo package --locked`).
2. On this commit on `main`, with green CI: `git tag -s <crate>-v<version> -m "<crate> <version>"`, then push this one tag.
   For several crates one after the other: the check fails until the crates below are published.
3. The job "check tag and package" stops if the signature, the name in the tag, the version or the crate is wrong or the
   commit is not on `main`, and builds the package without any token. Then approve the `crates-io` environment.
4. Check the page on crates.io and docs.rs, and build a new project that uses the crate.

If the upload fails, run the failed job again; the tag stays.

**Setup, once per crate:** crates.io → crate → Settings → Trusted Publishing → Add: GitHub, `SpecterAoD`, `pqkeep`,
`publish-crate.yml`, environment `crates-io`. After the first successful run tick "Require trusted publishing for all new
versions". The GitHub environment `crates-io` needs a required reviewer and only the tag rules `<crate>-v*` of the list.

**First version of a new crate:** crates.io accepts it only with an API token, so publish it by hand
(`cargo publish --locked --dry-run -p <crate>`, then without `--dry-run`), push the tag afterwards and reject the
approval of the run it starts.

crates.io packages carry no signature or attestation of ours. The package names its commit in `.cargo_vcs_info.json`;
compare its contents with the signed tag.

## Verified release chain (#186)

`scripts/release_ref.py` rejects untrusted events/refs, unsigned or moved tags, wrong
versions/commits and tag-supplied signing roots. `scripts/release_trust.py` checks the exact
manifest and hashes, six Sigstore signatures and fifteen build/bundle/SBOM attestation checks.
Expected repository, exact workflow certificate identity, OIDC issuer, ref and source/signer
digests come from trusted workflow context, never from downloaded metadata. Missing proof or
network/tool failure stops the chain. No artifact executable is run during verification.

A branch PR cannot exercise environment-gated signing/drafting without changing protections.
Read-only replay tests the same verifier against real existing signed artifacts; it does not
claim a new signing or draft-creation run. After the owner merges, run the normal approved main
dry run before the next release tag. Existing builds and package formats stay unchanged.

## Code signing policy

Only artifacts built by GitHub Actions from this public repository are signed. Build scripts and CI configuration are part
of the reviewed source. Signing is keyless (OIDC, no stored key), and each release is approved manually in the protected
environment `release`. How to check a release: [README](../README.md#verifying-a-release).

Committer, reviewer and approver is [SpecterAoD](https://github.com/SpecterAoD), using multi-factor authentication.
Changes by others are reviewed before merging.
