# Documentation

**English** | [Deutsch](../de/README.md)

Start with the [README](../../README.md). Documents are maintained in English only; the German ones are outdated and will be removed. Planning lives in the [milestones](https://github.com/SpecterAoD/pqkeep/milestones) and the [project board](https://github.com/users/SpecterAoD/projects/1).

## Using PQKeep

Installation, daily use, servers, interfaces.

- [REST API](user/API.md)
- [Installation](user/INSTALL.md)
- [Machine-readable output and exit codes](user/JSON.md)
- [Key management](user/KEY_MANAGEMENT.md)
- [Archive listing without extraction](user/LIST.md)
- [Change a key file passphrase](user/REKEY.md)
- [Sandbox (Linux)](user/SANDBOX.md)
- [Passphrase rules](user/SECURITY_PASSPHRASE.md)
- [PQKeep on servers](user/SERVER.md)
- [age interoperability (hybrid)](user/AGE.md)
- [OpenPGP with post-quantum hybrid (RFC 9980)](user/PGP.md)

## Reference

Formats, cryptography, threat model, specification.

- [Cryptography](reference/CRYPTO.md)
- [Encrypted file format (`.pqkf`)](reference/FILE_FORMAT.md)
- [Container format (key file)](reference/FORMAT.md)
- [Memory and process hardening](reference/MEMORY_HARDENING.md)
- [Signature file format (`.pqsig`)](reference/SIGNATURE_FORMAT.md)
- [Specification](reference/SPEC.md)
- [Threat model](reference/THREAT_MODEL.md)
- [Format v2: factor file and several recipients](reference/V2_DRAFT.md)
- [Test catalogue v2](reference/V2_TESTS.md)
- [Format v3: sender signature inside `.pqkf`](reference/V3_SIGNED.md)
- [Format v4: privacy and stream mode](reference/V4_DRAFT.md)

## Development

Building, testing, releasing, roadmap.

- [Development guide](development/DEVELOPMENT.md)
- [Debian package tests](development/PACKAGE_TESTS.md)
- [Release process](development/RELEASE.md)
- [Roadmap](development/ROADMAP.md)
- [ADR: Focused core](development/ADR_FOCUSED_CORE.md)
- [ADR: Linux server first](development/ADR_LINUX_SERVER_FIRST.md)

## Security

Reviews, evidence, design decisions, CI and release security.

- [Attack test matrix and baseline](security/ATTACK_TEST_MATRIX.md)
- [CI and re
lease security](security/CI_SECURITY.md)
- [Confidential archive metadata / Vertrauliche Archivmetadaten (#147 R8)](security/CONFIDENTIAL_METADATA_ADR.md)
- [Container integrity (#335)](security/CONTAINER_INTEGRITY_AUDIT.md)
- [Deterministic faults and crash recovery](security/FAULT_RECOVERY.md)
- [Fault recovery evidence](security/FAULT_RECOVERY_EVIDENCE.md)
- [File I/O races (#338)](security/FILE_IO_RACES.md)
- [#117 – Vorab-Abstimmung / Pre-implementation coordination](security/LIST_DESIGN.md)
- [User MFA, passkeys and step-up authentication (#278)](security/USER_MFA_STEP_UP_ADR.md)
- [Locked secret memory / Gesperrter Secret-Speicher](security/LOCKED_SECRETS.md)
- [Verified platform support / verifizierte Plattformunterstützung (#147 R7)](security/PLATFORM_SUPPORT_PLAN.md)
- [Rekey design and threat model / Rekey-Entwurf und Bedrohungsmodell (#109)](security/REKEY_DESIGN.md)
- [Verified release chain / Verifizierte Release-Kette (#186)](security/RELEASE_CHAIN_DESIGN.md)
- [Protected HTTP and JSON ingress / gesperrter HTTP-/JSON-Eingang (#147 R4)](security/SECRET_INGRESS_ADR.md)
- [Secret lifetime audit / Secret-Lebensdauer-Audit (#147)](security/SECRET_LIFETIME_AUDIT.md)
- [Secret copy inventory / Inventar der Secret-Kopien (#147)](security/SECRET_LIFETIME_INVENTORY.md)
- [Remediation proposal / Behebungsvorschlag (#147)](security/SECRET_LIFETIME_REMEDIATION.md)
- [Audit tests and limits / Auditprüfungen und Grenzen (#147)](security/SECRET_LIFETIME_TESTS.md)
- [Process capability decision / Prozessentscheidung (#147 R7, #128/#149/#150)](security/SECRET_PROCESS_CAPABILITY_ADR.md)
- [Security self-review](security/SECURITY_REVIEW.md)
- Working notes and plans of the secret-lifetime audit (#147): [archive](security/archive/)

## More

- [Changelog](../../CHANGELOG.md)
- [Release notes](../releases/)
- [Contributing](../../CONTRIBUTING.md), [Security policy](../../SECURITY.md)
- [Architecture](../../ARCHITECTURE.md)
