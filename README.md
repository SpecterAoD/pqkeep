# PQKeep

**English** | [Deutsch](README.de.md)

**Hybrid post-quantum encryption with age and OpenPGP, in hardened memory.**

[![CI](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml/badge.svg)](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SpecterAoD/pqkeep?include_prereleases&sort=semver&filter=v*&label=release)](https://github.com/SpecterAoD/pqkeep/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SpecterAoD/pqkeep/badge)](https://scorecard.dev/viewer/?uri=github.com/SpecterAoD/pqkeep)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16717/badge)](https://www.bestpractices.dev/projects/16717)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors)](https://github.com/sponsors/SpecterAoD)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Buy%20me%20a%20coffee-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/specteraod)

> **Status: beta (`v0.3.0-beta.4`) – not audited, not FIPS 140 validated.**
> Formats and options may still change before 1.0. Please do not use PQKeep to protect
> secrets you cannot afford to lose. See [Status and limitations](#status-and-limitations).

---

### What PQKeep does

PQKeep **encrypts files and signs documents** in the open formats **age** and **OpenPGP**, always with
hybrid post-quantum schemes: a classical and a new NIST algorithm together. Data you encrypt today should
stay confidential even once quantum computers can break today's common public-key encryption
("harvest now, decrypt later").

- Encrypt a file for one or more people via their public key; other age and OpenPGP programs that support
  the same hybrid schemes can read it.
- Sign documents and verify signatures (OpenPGP).
- Private keys never lie on disk unprotected: they are stored in a passphrase-protected key file.
- While it works, secrets stay in locked memory that is wiped afterwards.
- Runs **locally** on Linux (x86_64, ARM64): no cloud, no account, no telemetry, no network connections.

### Who it is for

- **Administrators** encrypting server backups: unattended mode (`--batch`, `--passphrase-file`,
  systemd credentials) and stable exit codes – see [`docs/INSTALL.md`](docs/INSTALL.md#servers).
- **People with sensitive files** who want long-term protection on Linux.
- **Developers and security reviewers** interested in tested memory hardening around existing
  cryptography.

### Try it safely

1. **Download and verify** the archive for your platform from the
   [releases page](https://github.com/SpecterAoD/pqkeep/releases), together with `SHA256SUMS`:
   ```
   sha256sum -c SHA256SUMS --ignore-missing
   ```
   Unpack it (Debian/Ubuntu: `sudo apt install ./pqkeep-<version>-amd64.deb`, see
   [installation](docs/INSTALL.md)). Full origin check: [Verifying a release](#verifying-a-release).
2. **Use a test file in an empty folder** – not your originals:
   ```
   mkdir pqkeep-test && cd pqkeep-test
   echo "hello" > test.txt
   pqkeep passphrase                              # suggests a strong passphrase
   pqkeep age keygen -n Test -o test.key.json     # new key, asks for the passphrase twice
   pqkeep age recipient test.key.json             # shows the public recipient age1pq1…, asks for the passphrase
   pqkeep age encrypt test.txt --recipient age1pq1… -o test.txt.age
   pqkeep age decrypt test.txt.age -k test.key.json -o copy.txt
   ```
3. **Explore:** `pqkeep help` shows the built-in help. Delete the test folder when you are done.

### Features

- **age** (#478): reads and writes age files for the hybrid recipient `mlkem768x25519` (ML-KEM-768 + X25519)
  ([`docs/AGE.md`](docs/AGE.md)).
- **OpenPGP** (#479): v6 keys with the RFC 9980 algorithms ML-DSA-65+Ed25519 and ML-KEM-768+X25519, or with
  `--level 5` ML-DSA-87+Ed448 and ML-KEM-1024+X448;
  encrypts, decrypts, signs and verifies. Classic OpenPGP data is refused
  ([`docs/PGP.md`](docs/PGP.md)).
- **Key files:** a documented JSON container, encrypted with **AES-256-GCM** under a key derived from a
  strong passphrase with **Argon2id**; metadata is integrity-protected
  ([`docs/KEY_CONTAINER.md`](docs/KEY_CONTAINER.md)).
- **Passphrases:** strength check with reasons (Unicode NFKC, patterns, word lists), generator.
- **Interface:** command line with built-in help, unattended mode, no partial output.
- **Hardening:** secrets in locked memory, secret stack and heap in `memfd_secret` (#480), wiping after use,
  no core dumps. If a protection is missing, PQKeep stops
  ([`docs/MEMORY_HARDENING.md`](docs/MEMORY_HARDENING.md)). **Raise the memlock
  limit before the first use:** a passphrase needs 256 MiB to 1 GiB, usual is 8 MiB. Templates:
  [`docs/INSTALL.md`](docs/INSTALL.md#locked-memory-memlock).

### Command overview

Linux needs `memfd_secret` (enabled by default since kernel 6.5) and glibc ≥ 2.35, e.g. Debian 13+, Ubuntu 24.04 or
Linux Mint 22; without `memfd_secret` PQKeep refuses to process secrets ([details](docs/INSTALL.md#locked-memory-memlock)); releases provide
Linux x86_64 and ARM64 archives and Debian packages (amd64, arm64).
Build from
source (Rust ≥ 1.89): `cargo build --release --locked` (binary: `target/release/pqkeep`).
The program is not on crates.io; the crate [`pqkeep`](crates/pqkeep/README.md) there is a library that combines the three
for your own Rust programs: [`secretrun`](crates/secretrun/README.md) (memory hardening),
[`pqkeep-container`](crates/pqkeep-container/README.md) (key file) and [`pqkeep-openpgp`](crates/pqkeep-openpgp/README.md).

```
pqkeep passphrase                                   # generate a secure passphrase
pqkeep age keygen -n "Backup" -o backup.key.json    # new age key
pqkeep age recipient backup.key.json                # show the public recipient
pqkeep age encrypt report.pdf --recipient age1pq1… -o report.pdf.age
pqkeep age decrypt report.pdf.age -k backup.key.json -o report.pdf
pqkeep pgp keygen -n "Jane Doe <jane@example.org>" -o jane.key.json
pqkeep pgp export -k jane.key.json -o jane.asc      # public certificate
pqkeep pgp encrypt report.pdf -r anna.asc -o report.pdf.pgp
pqkeep pgp sign report.pdf -k jane.key.json -o report.pdf.asc
pqkeep pgp verify report.pdf -s report.pdf.asc -c jane.asc
pqkeep pgp revoke -k jane.key.json --reason compromised -o jane.rev.asc  # revoke the key
pqkeep rekey jane.key.json --out jane.new.key.json  # new passphrase for a key file
pqkeep inspect jane.key.json                        # show metadata without unlocking
pqkeep help security                                # topics: passphrase, algorithms, container, files, security, verify
```

Passphrases are never command-line
arguments – only a hidden prompt, `--passphrase-stdin` or `--passphrase-file` (servers: see
[`docs/INSTALL.md`](docs/INSTALL.md#servers)). For `rekey`, use hidden input or three stdin lines;
`--passphrase-file` is not supported. See [`docs/KEYS.md`](docs/KEYS.md#rekey).

### Security at a glance

- No own primitives: age and rPGP on top of the unmodified RustCrypto crates; only age itself has a small patch
  ([`vendor/README.md`](vendor/README.md)).
- Known-answer tests for Argon2id (RFC 9106) and AES-256-GCM, interoperability tests with Go age and
  Sequoia in CI, property-based tests and fuzzing for parsers.
- The key file authenticates its full header; strict parsing, downgrade checks.
- Supply chain: locked dependencies, `cargo-deny` and RustSec checks in CI, weekly audit, signed
  commits, CI on Linux x86_64 and ARM64, hardened workflows, OpenSSF Scorecard and
  [OpenSSF Best Practices badge](https://www.bestpractices.dev/projects/16717) (passing)
  ([`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md#ci-and-release-security)).
- Secret outputs (decrypted files, key files) are readable by the user only. Targets without effective
  permissions (e.g. FAT) are refused with exit code 8 unless you explicitly confirm or pass
  `--allow-unprotected-target` ([`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#secret-outputs-and-permissions)).
- Threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) · Server limits with systemd:
  [`docs/INSTALL.md`](docs/INSTALL.md#servers) · Report a vulnerability: [`SECURITY.md`](SECURITY.md)

### Status and limitations

- **Development status:** beta (`v0.3.0-beta.4`), active development. Formats and options
  may change before 1.0. Changes: [`CHANGELOG.md`](CHANGELOG.md).
- **Audit status:** no external security audit has been performed. An independent review is
  planned before 1.0.
- **Validation status:** the libraries implement FIPS 203 and FIPS 204 but are **not FIPS 140
  validated** modules. PQKeep is not suitable where FIPS 140 validated cryptography is required.
- **Platforms:** Linux x86_64 and ARM64 only; other systems refuse to build
  ([ADR Linux server first](docs/ADR_LINUX_SERVER_FIRST.md)). Windows is planned
  before 1.0 ([roadmap](docs/ROADMAP.md#platforms)).

### How this project is developed

PQKeep is developed by a single maintainer with the help of an AI coding assistant (Claude by
Anthropic), which writes most of the code and documentation under the maintainer's direction.
Every change follows the written specification ([`docs/SPEC.md`](docs/SPEC.md)) and a plan the
maintainer has approved, and goes through a pull request with CI
on Linux (formatting, lints, tests, known-answer tests, dependency audit) and an automated review.
The maintainer merges it, or the assistant does within an approved plan, only if CI is green and no review
finding is open. AI-assisted commits carry a `Co-Authored-By` trailer. AI
assistance is not a substitute for an independent security review.

AI-assisted code reviews complement, but do not replace, automated testing, independent security audits, and verification by the maintainer.

**Contributions are welcome** – code, tests and documentation, in English.
Start with [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[good first issues](https://github.com/SpecterAoD/pqkeep/labels/good%20first%20issue).

### Verifying a release

Releases are built by GitHub Actions from this repository only. Each archive and each Debian
package comes with a SHA-256 checksum, a build provenance attestation, a Sigstore signature and
an SBOM (CycloneDX). Replace `<version>` and `<target>` with the values of the file you
downloaded; the commands work the same way for `.deb` files
(`pqkeep-<version>-amd64.deb`, `pqkeep-<version>-arm64.deb`):

```
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify pqkeep-<version>-<target>.tar.gz --repo SpecterAoD/pqkeep
cosign verify-blob --bundle pqkeep-<version>-<target>.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/SpecterAoD/pqkeep/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  pqkeep-<version>-<target>.tar.gz
```

### Documentation

| Topic | Documents |
|---|---|
| Using | [Installation and servers (Linux)](docs/INSTALL.md) · [Docker and Podman](docs/INSTALL_DOCKER.md) · [Windows](docs/INSTALL_WINDOWS.md) · [keys, passphrases, exit codes, JSON](docs/KEYS.md) · [age](docs/AGE.md) · [OpenPGP](docs/PGP.md) |
| Security | [Threat model](docs/THREAT_MODEL.md) · [memory hardening](docs/MEMORY_HARDENING.md) · [system hardening](docs/SYSTEM_HARDENING.md) · [evidence](docs/EVIDENCE.md) · [comparison with standards](docs/STANDARDS.md) · [key file format](docs/KEY_CONTAINER.md) |
| Development | [Architecture](ARCHITECTURE.md) · [development guide](docs/DEVELOPMENT.md) · [specification](docs/SPEC.md) · [releases](docs/RELEASE.md) · [version rules](docs/VERSIONS.md) |
| Direction | [Roadmap](docs/ROADMAP.md) · [focused core](docs/ADR_FOCUSED_CORE.md) · [Linux server first](docs/ADR_LINUX_SERVER_FIRST.md) |

### Project

- License: [Apache License 2.0](LICENSE); the hardening library `crates/secretrun` is `MIT OR Apache-2.0`
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) · Code of conduct: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- [Code signing policy](docs/RELEASE.md#code-signing-policy)
- **Support:** if PQKeep is useful to you, you can buy the developer a coffee via
  [GitHub Sponsors](https://github.com/sponsors/SpecterAoD) or [Ko-fi](https://ko-fi.com/specteraod)
  (no GitHub account needed). Entirely optional – feedback, bug reports
  and contributions help just as much.
- Privacy: this program will not transfer any information to other networked systems unless
  specifically requested by the user or the person installing or operating it.

---

<div align="center">

**Developed by SpecterAoD**

<a href="https://github.com/SpecterAoD">
  <img src="docs/images/specteraod-banner.jpg" alt="SpecterAoD – developer logo" width="600" />
</a>

</div>
