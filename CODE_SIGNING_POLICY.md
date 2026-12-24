# Code signing policy

Linux release artifacts are protected by GitHub build attestations, Sigstore signatures and checksums. How to
check them: [Verifying a release](README.md#verifying-a-release).

### What is signed

- Only artifacts built by GitHub Actions from this public repository (`SpecterAoD/pqkeep`) are
  signed. Build scripts and CI configuration are part of the reviewed source.
- Signing is keyless (OIDC, no stored key). Releases are approved manually in the protected GitHub
  environment `release`; weekly previews are signed without that approval and marked as previews.

### Team roles

| Role | Members |
|---|---|
| Committers and reviewers | [SpecterAoD](https://github.com/SpecterAoD) |
| Approvers | [SpecterAoD](https://github.com/SpecterAoD) |

Changes from non-committers (pull requests) are reviewed by a committer before merging. All team
members use multi-factor authentication for GitHub.

### Privacy policy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

PQKeep contains no telemetry and no network code: it neither opens nor accepts connections.

### Licence

PQKeep is licensed under the [Apache License 2.0](LICENSE), its hardening library `crates/secretrun` under
`MIT OR Apache-2.0`, and contains no proprietary code.
