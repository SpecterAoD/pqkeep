# CI and release security

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/security/CI_SECURITY.md)

Inventory of PQKeep's GitHub Actions setup: what runs, with which permissions, what is checked,
which residual risks remain. **As of 2026-11-15.** GitHub settings were read through the GitHub
API (names and rules only, no secret values). Settings can change – check again before a release.

### Workflows and permissions

Every workflow sets top-level `permissions: contents: read`; the repository's default token
permission is "read" as well. All actions are pinned to full commit SHAs (enforced in the settings).

| Workflow | Trigger | Extra permissions | Secrets |
|---|---|---|---|
| `ci.yml` | push to `main`, pull request | none | none |
| `codeql.yml` | push, pull request, weekly, manual | job: `security-events: write`, `actions: read` | none |
| `fuzz.yml` | weekly, manual, pull request (path filter) | none | none |
| `audit.yml` | weekly, manual | none | none |
| `security-policy.yml` | push/pull request on workflow changes, manual | none | none |
| `dependency-review.yml` | pull request | none | none |
| `scorecard.yml` | push to `main`, weekly, branch protection change, manual – **never** pull requests | job: `security-events: write`, `id-token: write`, `actions: read` | none |
| `build.yml` | called only (`workflow_call`) by `release.yml` and `preview.yml` | none (read only) | none |
| `preview.yml` | weekly (Sunday), manual | job `publish`: `contents: write`, `id-token: write`, `attestations: write` (pre-release, Sigstore) | none |
| `windows-repro.yml` | manual, pull request on changes to `build.yml`/`windows-repro.yml` | none | none |
| `release.yml` | tag `v*`, manual, pull request (path filter, without `publish`/`draft`) | `publish`: OIDC/attestations, `contents: read`; `verify`: read; only `draft`: `contents: write` | none (keyless signing via OIDC) |

Pull requests from forks run with a read token and without secrets. Code from a pull request
(build scripts, tests) is untrusted; hence no `pull_request_target` or `workflow_run` triggers, and
workflows with write permissions do not run for pull requests.

### Automatic checks

| Check | Where | Purpose |
|---|---|---|
| Own rules (`scripts/check_actions_policy.py`) | `security-policy.yml` | explicit permissions, SHA pinning, no dangerous triggers, no secrets/write permissions in PR workflows, no `curl \| sh`, no downloads without a checksum |
| actionlint, zizmor (offline, installed with hashes) | `security-policy.yml` | syntax, shell errors, injection via `${{ }}`, permissions |
| Dependency Review | `dependency-review.yml` | new/changed dependencies per PR with known vulnerabilities (from "moderate") |
| OpenSSF Scorecard | `scorecard.yml` | measure for the supply chain; result public and as a README badge |
| Windows reproducibility | `windows-repro.yml` | Two independent release builds of one commit (`pqkeep.exe`, `pqkeepw.exe`) must be byte-identical, without normalization |
| CodeQL (Rust, Python, Actions) | `codeql.yml` | static analysis |
| gitleaks (archive verified by SHA-256) | `ci.yml` | secrets in history |
| cargo-deny, weekly advisory audit | `ci.yml`, `audit.yml` | licences, sources, known vulnerabilities in the whole tree |
| Dependabot (weekly, 7-day cooldown), security updates | `.github/dependabot.yml` | current crates and actions |
| Secret scanning with push protection | GitHub setting | reject secrets on push |

Deliberately **not** used: Trivy, GitGuardian, SonarCloud, Semgrep, Checkov/KICS, ZAP, Renovate –
they duplicate existing checks or do not fit a CLI project without containers, infrastructure code
or a web service. An automatic SonarCloud analysis ran briefly (until 2026-11-25) and was removed
again: no findings in the Rust code, 29 findings only in helper scripts and workflows, 22 of them false
positives; CodeQL (Rust, Python, Actions), clippy pedantic, `check_limits.sh`, zizmor and actionlint
cover the same ground. The valid minor points (HTTPS-only `curl` with at least TLS 1.3, actionlint as a verified
binary) are implemented.

### Downloads and data exfiltration

**Downloaded at runtime:** actions (by commit SHA), gitleaks (archive with fixed SHA-256), zizmor
(`pip --require-hashes`), actionlint (`go install` at a fixed version, verified through the Go
checksum database), cargo-deny and cargo-cyclonedx (`cargo install --locked` at fixed versions),
Rust dependencies (`Cargo.lock`, `--locked`). The own checker reports every `curl`/`wget` download
without `sha256sum -c` or `--require-hashes`.

**Exfiltration paths** from a compromised job: HTTP(S) and DNS to the internet, artefacts, caches,
logs. GitHub-hosted runners are **not** network-isolated. Limitation in PQKeep: there are no
secrets that could leak; short-lived write/OIDC permissions are confined to `publish`, `draft`, `preview` and
`scorecard`; release privileges require environment approval, never running PR code. A manipulated tool could
produce wrong check results – not obtain keys or other jobs' signing rights.

**Harden-Runner (egress allowlist): not used for now.** It would itself be a third-party action with
broad access to the runner, and without secrets the benefit is small. Reassess if `publish` ever
needs a long-lived secret (e.g. a SignPath integration, #88).

### GitHub settings (read on 2026-11-15)

| Area | Current | Assessment |
|---|---|---|
| Ruleset `main` | no deletion, no force push, linear history, signed commits, pull request with squash only, all review threads resolved, 9 required checks (CI on Linux/Windows, MSRV, limits, binary hardening, cargo-deny, gitleaks); **no** bypass actors | good |
| Ruleset tags `v*` | no deletion, update, force push; bypass for repository admins only | good (needed to create tags) |
| CODEOWNERS | file present, code owner review **not** required by the ruleset | correct: with a single maintainer the requirement would block every merge |
| Environment `release` | maintainer approval required; allowed refs only tag `v*` and branch `main` (dry run) | good |
| Actions settings | all actions allowed, SHA pinning **enforced**, token "read", Actions cannot approve reviews | good |
| Secrets | none (repository and environment `release`) | good |

### Attack catalogue (#151)

The [versioned matrix and baseline](ATTACK_TEST_MATRIX.md) separate coverage from execution.
`ci.yml:test` checks the data contract, local test/workflow references and validator rejection tests
offline on Linux x86_64/ARM64 and Windows x86_64. Two replay tests run in the existing Rust suite:
they characterize accepted old valid files, not freshness. The no-default Rust suite additionally
runs once on Ubuntu latest and Windows latest; Ubuntu 22.04/ARM64 retain no-default clippy without
another runtime run. No new jobs, required checks or privileges. Fuzzing remains path-filtered and
historically referenced; cfg/Landlock/root skips are not passing assertions. Recorded source SHAs
and actual platform limitations remain explicit in the catalogue.

### Open items

1. **Release chain (#186):** signing/staging → complete verification → independently gated draft.
   Verify repository/workflow/ref/source and signer commits, inventory, signatures and attestations;
   reverify after the draft job downloads the bundle. Only draft gets release write permission;
   both privileged boundaries retain the environment approval. Publication stays manual.
   [Design and limits](RELEASE_CHAIN_DESIGN.md).
2. **Do not make required:** `Workflow-Prüfung / workflow policy` (runs only on workflow changes) –
   a required check that never starts blocks every other PR. Dependency Review can become required
   once it has proven itself for a few weeks.
3. **External monitoring** deliberately does not exist; for a one-person project GitHub's
   notifications for workflow runs, releases and security alerts are enough.

### Limits

- Repository rules do not protect against a takeover of the maintainer account. Only a strong
  password and a second factor help there (both active).
- As admin, the maintainer can create tags and change settings; this is intended.
- This file describes the state of one day. The settings themselves are authoritative.

### Incident: what to do

1. **Preserve, do not delete:** record time, run number, commit, workflow file and logs
   (screenshot or download) – runs and logs can disappear.
2. **Stop:** disable the affected workflow (Actions → workflow → "Disable workflow"), do not
   publish an open release draft, deny approval in the `release` environment.
3. **Access:** revoke and recreate only the affected secrets; if an account takeover is suspected,
   change the password and review sessions, tokens, SSH/signing keys and authorised apps.
4. **Check:** latest commits on `main` (signature!), tags, releases and their files against
   `SHA256SUMS`, attestations and Sigstore bundles; rulesets and environment rules.
5. **Restore** through a reviewed pull request; withdraw a manipulated release and point it out in
   the release notes and by security advisory (`SECURITY.md`).
6. **Write down:** timeline, what was affected, what is certain and what is not, follow-up actions.
