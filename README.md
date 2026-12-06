# PQKeep

**English** | [Deutsch](README.de.md)

**Post-quantum keys, kept simple and documented.**

[![CI](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml/badge.svg)](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SpecterAoD/pqkeep?include_prereleases&sort=semver&filter=v*&label=release)](https://github.com/SpecterAoD/pqkeep/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SpecterAoD/pqkeep/badge)](https://scorecard.dev/viewer/?uri=github.com/SpecterAoD/pqkeep)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16717/badge)](https://www.bestpractices.dev/projects/16717)
[![Code Review - CodeRabbit](https://img.shields.io/badge/Code%20Review-CodeRabbit-FF570A)](https://www.coderabbit.ai/)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors)](https://github.com/sponsors/SpecterAoD)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Buy%20me%20a%20coffee-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/specteraod)

> **Status: beta (`v0.1.0-beta.7`) – not audited, not FIPS 140 validated.**
> File formats and options may still change before 1.0. Please do not use PQKeep to protect
> secrets you cannot afford to lose. See [Status and limitations](#status-and-limitations).

---

### What PQKeep does

PQKeep **encrypts files and folders and signs documents** with the new post-quantum standards
from NIST. Data you encrypt today should stay confidential even once quantum computers can break
today's common public-key encryption ("harvest now, decrypt later").

- Protect a file or a whole folder with a passphrase – optionally plus a second factor (a factor
  file, e.g. on a USB stick) – or for one or more people via their public key.
- Sign documents and verify signatures.
- Check encrypted backups completely without unpacking them.
- Runs **locally** on Linux and Windows: no cloud, no account, no telemetry, no outgoing network
  connections.

### Who it is for

- **People with sensitive files and backups** who want long-term protection: interactive menu in
  the terminal and a right-click menu in the file manager (Linux and Windows) – no commands to
  memorise.
- **Administrators** encrypting server backups: unattended mode (`--batch`, `--passphrase-file`,
  systemd credentials), backup checks with exit codes and JSON output – see
  [`docs/en/user/SERVER.md`](docs/en/user/SERVER.md).
- **Developers and security reviewers** looking for a transparent post-quantum tool: documented
  file formats, test vectors, a local REST API and a written specification.

### Try it safely

1. **Download and verify** the archive for your platform from the
   [releases page](https://github.com/SpecterAoD/pqkeep/releases), together with `SHA256SUMS`:
   ```
   sha256sum -c SHA256SUMS --ignore-missing     # Windows: Get-FileHash <file> -Algorithm SHA256
   ```
   Unpack it (Debian/Ubuntu: `sudo apt install ./pqkeep-<version>-amd64.deb`, see
   [installation](docs/en/user/INSTALL.md)). Full origin check: [Verifying a release](#verifying-a-release).
2. **Use a test file in an empty folder** – not your originals:
   ```
   mkdir pqkeep-test && cd pqkeep-test
   echo "hello" > test.txt
   pqkeep passphrase                              # suggests a strong passphrase
   pqkeep encrypt test.txt                        # → test.txt.pqkf (asks for the passphrase twice)
   pqkeep decrypt test.txt.pqkf --out copy.txt    # → copy.txt
   ```
3. **Explore:** run `pqkeep` without arguments for the interactive menu, `pqkeep help` for the
   built-in help (`--lang en|de`). Delete the test folder when you are done.

### Features

- **Keys:** ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204) and AES-256; metadata (name,
  organisation …) integrity-protected; public key export with fingerprint. Private keys are stored
  in a documented JSON container, encrypted with **AES-256-GCM** under a key derived from a strong
  passphrase with **Argon2id**.
- **File and directory encryption** (`.pqkf`): passphrase mode or recipient mode (ML-KEM-768, up to
  64 recipients), streaming AEAD, safe extraction rules, no partial output.
- **Optional second factor** (since beta.3): a factor file (`pqkeep factor`, `--factor-file`; also in
  the menu and the context menu) in addition to the passphrase – see [`docs/en/user/KEY_MANAGEMENT.md`](docs/en/user/KEY_MANAGEMENT.md).
- **Sender signature in `.pqkf`** (since beta.4): `encrypt --sign-with` signs the encrypted file itself;
  `decrypt`/`check` verify it and name the sender, `--signer` requires a specific one
  ([`docs/en/reference/V3_SIGNED.md`](docs/en/reference/V3_SIGNED.md)).
- **Random outer file names** (since beta.4): `encrypt --random-name` / `--privacy high` hides the
  original name; `decrypt` restores it from the archive ([`docs/en/reference/FILE_FORMAT.md`](docs/en/reference/FILE_FORMAT.md)).
- **More privacy** (from beta.6, format v4): `--pad` hides the exact size, `--hide-sender` moves the
  sender signature into the encrypted part, `--stdin` encrypts from a pipe; **experimental** anonymous
  recipients (`--anonymous-recipients`, ML-KEM-1024, #340). `--privacy high` (also menu and context menu)
  combines everything; anonymous recipients come with a warning and can be deselected
  ([`docs/en/reference/V4_DRAFT.md`](docs/en/reference/V4_DRAFT.md)).
- **Signatures:** `sign`/`verify` with ML-DSA-87 over the file's SHA3-512 (detached `.pqsig`;
  not an eIDAS signature).
- **Backup checks** (since beta.3): `pqkeep check` verifies encrypted files completely without
  writing anything; `--json` for scripts and monitoring ([`docs/en/user/JSON.md`](docs/en/user/JSON.md)).
- **Archive listing** (#117): `pqkeep list` shows bounded names and sizes only after full
  verification, without extraction; the JSON schema is `pqkeep-list/1`. Integrity is not sender
  identity ([`docs/en/user/LIST.md`](docs/en/user/LIST.md)).
- **Passphrases:** strength check with reasons (Unicode NFKC, patterns, word lists), generator.
- **Interfaces:** CLI with interactive menu and bilingual help (English/German); right-click menu
  in Nemo, Nautilus, Dolphin, Thunar and Windows Explorer; local REST API (`/v1/generate`,
  `/v1/validate`, `/v1/health`) bound to 127.0.0.1 by default.
- **Hardening:** `unsafe` forbidden in the application crate, mandatory secret memory locking
  (including KDF workspace; operation fails if unavailable), wiping before release and Linux
  Landlock/seccomp. Narrow provider FFI and OS limits: [locked secrets](docs/en/security/LOCKED_SECRETS.md).
  Locking needs up to 1 GiB; the Debian package grants `/usr/bin/pqkeep` `CAP_IPC_LOCK` for this
  ([`docs/en/user/INSTALL.md`](docs/en/user/INSTALL.md#locked-memory-memlock)).

### Command overview

Linux builds need glibc ≥ 2.35 (e.g. Ubuntu 22.04+, Debian 12+, Linux Mint 21+); releases provide
Linux x86_64 and ARM64 archives, Debian packages (amd64, arm64) and a Windows archive. Build from
source (Rust ≥ 1.88): `cargo build --release --locked` (binary: `target/release/pqkeep`).

```
pqkeep                                   # interactive menu (in a terminal)
pqkeep generate                          # guided: purpose, strength, details, passphrase
pqkeep passphrase                        # generate a secure passphrase
pqkeep rekey jane.key.json --out jane.new.key.json  # renew key file protection
pqkeep generate --name "Jane Doe" --out jane.key.json
pqkeep export jane.key.json --out jane.pub.json   # share your public key
pqkeep encrypt report.pdf                # with a passphrase
pqkeep factor --out /media/usb/jane.factor        # optional second factor (keep it apart, back it up)
pqkeep encrypt report.pdf --factor-file /media/usb/jane.factor   # passphrase + factor file
pqkeep encrypt folder --to anna.pub.json # for a recipient (ML-KEM)
pqkeep encrypt report.pdf --to anna.pub.json --to ben.pub.json   # several recipients (up to 64)
pqkeep decrypt folder.pqkf --key anna.key.json
pqkeep check --key anna.key.json backups/*.pqkf    # verify completely, write nothing (exit code 0/3/1)
pqkeep list backup.pqkf --key anna.key.json --json  # deliberately show authenticated archive metadata
pqkeep sign --key anna.key.json contract.pdf      # → contract.pdf.pqsig (ML-DSA-87 key)
pqkeep verify --pub anna.pub.json contract.pdf    # [VERIFIED] / [INVALID]
pqkeep help security                     # topics: passphrase, algorithms, container, files, security, verify
pqkeep serve --init-token --token-file api.token   # show API token once, store hash only
pqkeep serve --token-file api.token      # REST API on 127.0.0.1:8787 (bearer token)
pqkeep integrate install                 # right-click menu in Nemo/Nautilus/Dolphin/Thunar (Linux)
```

Language: `--lang en|de` (default: system language). Passphrases are never command-line
arguments – only a hidden prompt, `--passphrase-stdin` or `--passphrase-file` (servers: see
[`docs/en/user/SERVER.md`](docs/en/user/SERVER.md)). For `rekey`, use hidden input or three stdin lines;
`--passphrase-file` is not supported. See [`docs/en/user/REKEY.md`](docs/en/user/REKEY.md).

### Security at a glance

- Cryptography from the RustCrypto project ([`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem), [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa), [`pqkeep-aes-gcm`](https://crates.io/crates/pqkeep-aes-gcm), [`pqkeep-argon2`](https://crates.io/crates/pqkeep-argon2) – narrowly patched copies, see [`vendor/README.md`](vendor/README.md)); no own
  primitives.
- Known-answer tests against NIST ACVP (ML-KEM, ML-DSA), Wycheproof (AES-GCM) and RFC 9106
  (Argon2); property-based tests for parsers; fuzzing.
- Container and file formats authenticate their full header; strict parsing, downgrade checks.
- Supply chain: locked dependencies, `cargo-deny` and RustSec checks in CI, weekly audit, signed
  commits, CI on Linux and Windows, hardened workflows, OpenSSF Scorecard and
  [OpenSSF Best Practices badge](https://www.bestpractices.dev/projects/16717) (passing)
  ([`docs/en/security/CI_SECURITY.md`](docs/en/security/CI_SECURITY.md)).
- Threat model: [`docs/en/reference/THREAT_MODEL.md`](docs/en/reference/THREAT_MODEL.md) · Sandbox:
  [`docs/en/user/SANDBOX.md`](docs/en/user/SANDBOX.md) · Report a vulnerability: [`SECURITY.md`](SECURITY.md)

### Status and limitations

- **Development status:** sixth published beta (`v0.1.0-beta.7`; `v0.1.0-beta.5` was tagged but not released), active development. Formats and options
  may change before 1.0. Changes: [`CHANGELOG.md`](CHANGELOG.md).
- **Audit status:** no external security audit has been performed. An independent review is
  planned before 1.0.
- **Validation status:** the libraries implement FIPS 203 and FIPS 204 but are **not FIPS 140
  validated** modules. PQKeep is not suitable where FIPS 140 validated cryptography is required.
- **Platforms:** the sandbox is Linux only. The missing Windows equivalent is a known parity gap under [SPEC §8a, rule 2](docs/en/reference/SPEC.md#8a-engineering-rules-for-security-since-v225), tracked in [#404](https://github.com/SpecterAoD/pqkeep/issues/404).

### How this project is developed

PQKeep is developed by a single maintainer with the help of an AI coding assistant (Claude by
Anthropic), which writes most of the code and documentation under the maintainer's direction.
Every change follows the written specification ([`docs/en/reference/SPEC.md`](docs/en/reference/SPEC.md); German original
[`docs/en/reference/SPEC.md`](docs/en/reference/SPEC.md)), is
planned and approved by the maintainer before implementation, goes through a pull request with CI
on Linux and Windows (formatting, lints, tests, known-answer tests, dependency audit) and is
merged only by the maintainer. AI-assisted commits carry a `Co-Authored-By` trailer. AI
assistance is not a substitute for an independent security review.

#### AI-assisted code reviews with CodeRabbit

As the independent developer and maintainer of PQKeep, I use CodeRabbit as an additional tool for AI-assisted code reviews.

Its detailed and security-focused feedback has proven particularly valuable when reviewing security-critical Rust code, cryptographic implementations, and protected memory management.

I genuinely appreciate the depth and quality of CodeRabbit’s reviews and their contribution to improving the code quality, reliability, and security of PQKeep.

AI-assisted code reviews complement, but do not replace, automated testing, independent security audits, and verification by the maintainer.

<a href="https://www.coderabbit.ai/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://www.coderabbit.ai/content/assets/white-typemark.svg" />
    <img src="https://www.coderabbit.ai/content/assets/orange-typemark.svg" alt="CodeRabbit logo – AI-assisted code review" width="180" />
  </picture>
</a>

**Contributions are welcome** – code, tests, documentation and translations; English is enough.
Start with [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[good first issues](https://github.com/SpecterAoD/pqkeep/labels/good%20first%20issue).

### Verifying a release

Releases are built by GitHub Actions from this repository only. Each archive and each Debian
package comes with a SHA-256 checksum, a build provenance attestation, a Sigstore signature and
an SBOM (CycloneDX). Replace `<version>` and `<target>` with the values of the file you
downloaded; the commands work the same way for `.zip` and `.deb` files
(`pqkeep-<version>-amd64.deb`, `pqkeep-<version>-arm64.deb`):

```
sha256sum -c SHA256SUMS --ignore-missing          # Windows: Get-FileHash <file> -Algorithm SHA256
gh attestation verify pqkeep-<version>-<target>.tar.gz --repo SpecterAoD/pqkeep
cosign verify-blob --bundle pqkeep-<version>-<target>.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/SpecterAoD/pqkeep/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  pqkeep-<version>-<target>.tar.gz
```

The Windows binary is not yet Authenticode-signed (see the [code signing policy](CODE_SIGNING_POLICY.md)),
so Windows SmartScreen may warn when it is started for the first time.

### Documentation
All documentation, grouped by topic: **[docs/en/README.md](docs/en/README.md)**. Good starting points:

- [Installation](docs/en/user/INSTALL.md) and [key management](docs/en/user/KEY_MANAGEMENT.md)
- [Servers and unattended use](docs/en/user/SERVER.md), [JSON output and exit codes](docs/en/user/JSON.md)
- [File format overview](docs/en/reference/FILE_FORMAT.md), [cryptography](docs/en/reference/CRYPTO.md), [threat model](docs/en/reference/THREAT_MODEL.md)
- [Architecture](ARCHITECTURE.md) and [development guide](docs/en/development/DEVELOPMENT.md) for contributors

German translations: [docs/de/README.md](docs/de/README.md) (they may lag behind the English text).

### Project

- License: [Apache License 2.0](LICENSE)
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) · Code of conduct: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- [Code signing policy](CODE_SIGNING_POLICY.md)
- **Support:** if PQKeep is useful to you, you can buy the developer a coffee via
  [GitHub Sponsors](https://github.com/sponsors/SpecterAoD) or [Ko-fi](https://ko-fi.com/specteraod)
  (no GitHub account needed). Entirely optional – feedback, bug reports
  and contributions help just as much.
- Privacy: this program will not transfer any information to other networked systems unless
  specifically requested by the user or the person installing or operating it.

---

---

<div align="center">

**Developed by SpecterAoD**

<a href="https://github.com/SpecterAoD">
  <img src="docs/images/specteraod-banner.jpg" alt="SpecterAoD – developer logo" width="600" />
</a>

</div>
