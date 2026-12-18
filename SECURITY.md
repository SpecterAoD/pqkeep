# Security policy

**English** | [Deutsch](SECURITY.de.md)

### Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private reporting:
**[Report a vulnerability](https://github.com/SpecterAoD/pqkeep/security/advisories/new)** (Security → Report a vulnerability in this repository).
Published advisories: <https://github.com/SpecterAoD/pqkeep/security/advisories>. Helpful details:

- affected version or commit, platform (distribution, kernel, architecture) and how PQKeep was used;
- steps to reproduce or a proof of concept (no real secrets, please);
- your assessment of the impact.

### What to expect

PQKeep is maintained by a single person in their spare time. Targets, not guarantees:

| Step | Target |
|---|---|
| Acknowledgement | within 7 days |
| Initial assessment | within 30 days |
| Fix and coordinated disclosure | within 90 days, earlier for critical issues |

Reporters are credited in the advisory unless they prefer otherwise.

### Scope

In scope: cryptographic misuse, weaknesses in the key container or `.pqkf` file format, parser
issues (crashes, resource exhaustion), passphrase handling, REST API authentication and limits,
sandbox escapes, supply-chain issues in this repository.

Out of scope: a compromised host (malware, keyloggers), hardware side channels, vulnerabilities in
upstream crates without a PQKeep-specific impact (please report those upstream), findings that
require deliberately disabling protections (e.g. `--no-sandbox`).

### Supported versions

Before 1.0 only the latest release (and `main`) receives fixes.

### Status

No external security audit has been performed yet. The cryptographic libraries implement FIPS 203
and FIPS 204 but are not FIPS 140 validated. Zeroization is best effort: `zeroize` cannot guarantee
removal of copies outside managed buffers.
Required secret memory locking must succeed before sensitive processing; there is no unlocked
fallback. See
[`docs/en/reference/THREAT_MODEL.md`](docs/en/reference/THREAT_MODEL.md).

---
