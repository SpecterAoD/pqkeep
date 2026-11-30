# Release process

**English** | [Deutsch](../../de/development/RELEASE.md)

For the maintainer. Implementation: `.github/workflows/release.yml`; requirements: SPEC 5a;
checklist: [release checklist](#release-checklist) (below).

**Dry run:** Actions → Release → Run workflow (`main`); after build, package installation tests and
the manifest check, approve the `release` environment when asked;
the artifact `release-bundle` is produced and the "verification" job must pass. No GitHub release
is created. Attestations and Sigstore entries are public and permanent (checksums and workflow
identity only).

**Release or beta:** set the version in `Cargo.toml` via PR; on current `main` run
`git tag -s v<version> -m "PQKeep v<version>"`, `git verify-tag v<version>`,
`git push origin v<version>`; approve signing and drafting in the existing `release` environment; only after verification succeeds, open
the draft under Releases, review it and publish. If something fails before publishing: delete the
draft and the tag, fix, tag again.

**Package content:** Linux `pqkeep`; Windows `pqkeep.exe` plus the launcher `pqkeepw.exe` (context menu
without a console window). Both Windows programs pass the hardening check; packaging fails if
`pqkeepw.exe` is missing. With SignPath both would have to be signed.

**Windows signing (SignPath):** only after approval by the SignPath Foundation – add the signing
step before packaging, credentials only as secrets of the `release` environment.

**Artifacts and manifest:** a release consists of exactly five user artifacts, each with its own
CycloneDX SBOM:

| Artifact | File | SBOM |
|---|---|---|
| Linux AMD64 | `pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz` | `…-x86_64-unknown-linux-gnu.cdx.json` |
| Linux ARM64 | `pqkeep-<version>-aarch64-unknown-linux-gnu.tar.gz` | `…-aarch64-unknown-linux-gnu.cdx.json` |
| Windows | `pqkeep-<version>-x86_64-pc-windows-msvc.zip` | `…-x86_64-pc-windows-msvc.cdx.json` |
| Debian amd64 | `pqkeep-<version>-amd64.deb` | `pqkeep-<version>-amd64.deb.cdx.json` |
| Debian arm64 | `pqkeep-<version>-arm64.deb` | `pqkeep-<version>-arm64.deb.cdx.json` |

`SHA256SUMS` covers all ten files; the five artifacts and `SHA256SUMS` each get a Sigstore bundle, and every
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
symbols capped at 2.35; tested distributions and limits: [package tests](PACKAGE_TESTS.md).

## Preview builds (weekly)

Besides betas and releases, a **preview** of `main` is built every week (Sunday, early morning UTC):
workflow `.github/workflows/preview.yml`. It uses the same build as the releases
(`.github/workflows/build.yml`: build, hardening check, smoke test, archives, `.deb`, SBOM,
installation tests, manifest). Only publishing differs.

| | Beta / release | Preview |
|---|---|---|
| Trigger | signed tag `v*` (release workflow) | schedule or *Run workflow* |
| Version in `--version` | `0.1.0-beta.3` | `0.1.0-beta.3+preview.<date>.<commit>` |
| In the program | – | banner (terminal), "PREVIEW" in window titles |
| File name | `pqkeep-0.1.0-beta.3-…` | `pqkeep-0.1.0-beta.3-preview.<date>.<commit>-…` |
| GitHub | draft, published by hand | pre-release `preview-<date>.<commit>`, never "Latest" |
| Signing | Sigstore, approval in environment `release` | keyless Sigstore, build/SBOM attestations and checksums; no `release` environment |
| Retention | permanent | the last four |

Flow: the schedule skips the run when there is no new commit since the last preview or CI on the
commit is not green; a manual start always runs. `preview.yml` does not run on pull
requests; changes to `build.yml` are built and tested by `release.yml` in the pull request.

**Betas and releases stay untouched:** the marking exists only at build time through
`PQKEEP_CHANNEL=preview` and `PQKEEP_BUILD_ID`; release builds do not set the variables at all, and
the step "check channel" in `build.yml` fails if a release carries `+preview.` or a preview does
not. Whoever changes `build.yml` checks it with a dry run of the release workflow.

New previews from PR #281 are verified before publication: checksums for five packages and
five SBOMs, Sigstore bundles for the five packages and `SHA256SUMS`, build provenance (also as
`.intoto.jsonl`) and CycloneDX attestations for all five packages. Verify as for releases,
but use identity `https://github.com/SpecterAoD/pqkeep/.github/workflows/preview.yml@refs/heads/main`.
Older previews do not gain signatures retroactively. No SignPath/Authenticode; signatures prove
origin and integrity, not an independent security audit.
Previews are **not independently audited** and not meant for data you cannot lose.

## Release checklist

(also for betas)

- [ ] CI on `main` green (Linux and Windows), `cargo audit`/`deny` without open findings
- [ ] Version in `Cargo.toml` and `CHANGELOG` updated
- [ ] **Signed** Git tag `vX.Y.Z` or `vX.Y.Z-beta.N` created
- [ ] Release workflow ran in the `release` environment (reviewer approved)
- [ ] Five artifacts (Linux AMD64/ARM64, Windows, Debian amd64/arm64): each with build provenance and
      SBOM attestation, Sigstore signature and SBOM; `SHA256SUMS` (signed); manifest job green
- [ ] Package revision in `packaging/debian/metadata.json` checked (new upstream version: `1`)
- [ ] Windows binary signed with SignPath (once approved), otherwise a SmartScreen note in the release notes
- [ ] Verification job green (attestation, signature, checksum)
- [ ] Release draft checked (assets, notes) and published by hand
- [ ] Beta marked as "Pre-release"
- [ ] Release notes bilingual, including verification instructions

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
dry run before the next release tag. Existing shared builds, preview publication and package
formats stay unchanged. Design, dependencies, test distinctions and rollback:
[RELEASE_CHAIN_DESIGN.md](../security/RELEASE_CHAIN_DESIGN.md).
