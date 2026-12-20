# Dokumentation

[English](../en/README.md) | **Deutsch**

Beginne mit der [README](../../README.de.md). Englisch ist die führende Sprache; deutsche Übersetzungen können nachhinken (siehe Übersetzungs-Issues). Die Planung steht in den [Meilensteinen](https://github.com/SpecterAoD/pqkeep/milestones) und im [Project-Board](https://github.com/users/SpecterAoD/projects/1).

## PQKeep benutzen

Installation, Alltag, Server, Oberflächen.

- [REST-API](user/API.md)
- [Installation](user/INSTALL.md)
- [Maschinenlesbare Ausgabe (`--json`) und Exit-Codes](user/JSON.md)
- [Schlüsselverwaltung](user/KEY_MANAGEMENT.md)
- [Archivliste ohne Extraktion](user/LIST.md)
- [Passphrase einer Schlüsseldatei ändern](user/REKEY.md)
- [Sandbox (Linux)](user/SANDBOX.md)
- [Passphrase-Regeln](user/SECURITY_PASSPHRASE.md)
- [PQKeep auf Servern](user/SERVER.md)
- [age-Interoperabilität (hybrid)](user/AGE.md)
- [OpenPGP mit Post-Quanten-Hybrid (RFC 9980)](user/PGP.md)

## Referenz

Formate, Kryptografie, Bedrohungsmodell, Spezifikation.

- [Kryptografie](reference/CRYPTO.md)
- [Format verschlüsselter Dateien (`.pqkf`)](reference/FILE_FORMAT.md)
- [Container-Format (Schlüsseldatei)](reference/FORMAT.md)
- [Speicher- und Prozesshärtung](reference/MEMORY_HARDENING.md)
- [Format der Signaturdatei (`.pqsig`)](reference/SIGNATURE_FORMAT.md)
- [MASTER-PROJEKT-SPEZIFIKATION v2.25: PQKeep (Core, CLI & API)](reference/SPEC.md)
- [Bedrohungsmodell](reference/THREAT_MODEL.md)
- [Format v2: Faktordatei und mehrere Empfänger](reference/V2_DRAFT.md)
- [Testkatalog v2](reference/V2_TESTS.md)
- [Format v3: Absender-Signatur in `.pqkf`](reference/V3_SIGNED.md)
- [Format v4: Privatsphäre und Strom-Modus](reference/V4_DRAFT.md)

## Entwicklung

Bauen, Testen, Veröffentlichen, Fahrplan.

- [Entwickleranleitung](development/DEVELOPMENT.md)
- [Debian-Paket-Tests](development/PACKAGE_TESTS.md)
- [Release-Ablauf](development/RELEASE.md)
- [Fahrplan](../en/development/ROADMAP.md) (zweisprachig, im englischen Ordner)

## Sicherheit

Prüfungen, Nachweise, Entwurfsentscheidunge
n, CI- und Release-Sicherheit.

- [Angriffstest-Matrix und Baseline](security/ATTACK_TEST_MATRIX.md)
- [CI- und Release-Sicherheit](security/CI_SECURITY.md)
- [Container-Integrität](security/CONTAINER_INTEGRITY_AUDIT.md)
- [Deterministische Fehler und Wiederanlauf](security/FAULT_RECOVERY.md)
- [Nachweise für Fehler und Wiederanlauf](security/FAULT_RECOVERY_EVIDENCE.md)
- [Datei-Races](security/FILE_IO_RACES.md)
- [Benutzer-MFA, Passkeys und Step-up-Authentifizierung (#278)](security/USER_MFA_STEP_UP_ADR.md)
- [Sicherheits-Selbstreview](security/SECURITY_REVIEW.md)
- Weitere Sicherheitsdokumente (Entscheidungen, Audits, Archiv) gibt es nur auf Englisch: [Security (English)](../en/security/)

## Weiteres

- [Änderungsprotokoll](../../CHANGELOG.md) (Englisch)
- [Release-Notizen](../releases/)
- [Mitwirken](../../CONTRIBUTING.de.md), [Sicherheitsrichtlinie](../../SECURITY.de.md)
- [Architektur](../../ARCHITECTURE.de.md)
