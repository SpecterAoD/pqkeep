# PQKeep

[English](README.md) | **Deutsch**

**Hybride Post-Quanten-Verschlüsselung mit age und OpenPGP, in gehärtetem Speicher.**

[![CI](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml/badge.svg)](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SpecterAoD/pqkeep?include_prereleases&sort=semver&filter=v*&label=release)](https://github.com/SpecterAoD/pqkeep/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SpecterAoD/pqkeep/badge)](https://scorecard.dev/viewer/?uri=github.com/SpecterAoD/pqkeep)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16717/badge)](https://www.bestpractices.dev/projects/16717)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors)](https://github.com/sponsors/SpecterAoD)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Buy%20me%20a%20coffee-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/specteraod)

> **Status: Beta (`v0.3.0-beta.4`) – nicht geprüft (kein Audit), nicht FIPS-140-validiert.**
> Formate und Optionen können sich vor 1.0 noch ändern. Bitte schütze mit PQKeep keine
> Geheimnisse, die du nicht verlieren darfst. Siehe [Stand und Grenzen](#stand-und-grenzen).

---

### Was PQKeep kann

PQKeep **verschlüsselt Dateien und signiert Dokumente** in den offenen Formaten **age** und **OpenPGP**,
immer mit hybriden Post-Quanten-Verfahren: ein klassisches und ein neues NIST-Verfahren zusammen. Was du
heute verschlüsselst, soll auch dann vertraulich bleiben, wenn Quantencomputer die heute verbreitete
Public-Key-Verschlüsselung brechen können („jetzt sammeln, später entschlüsseln“).

- Dateien für eine oder mehrere Personen über deren öffentlichen Schlüssel verschlüsseln; andere age- und
  OpenPGP-Programme mit denselben hybriden Verfahren können sie lesen.
- Dokumente signieren und Signaturen prüfen (OpenPGP).
- Private Schlüssel liegen nie ungeschützt auf der Platte, sondern in einer passphrasengeschützten
  Schlüsseldatei.
- Während der Arbeit bleiben Geheimnisse in gesperrtem Speicher, der danach überschrieben wird.
- Läuft **lokal** unter Linux (x86_64, ARM64): keine Cloud, kein Konto, keine Telemetrie, keine
  Netzwerkverbindungen.

### Für wen

- **Administratorinnen und Administratoren**, die Server-Backups verschlüsseln: unbeaufsichtigter Betrieb
  (`--batch`, `--passphrase-file`, systemd-Credentials) und feste Exit-Codes – siehe
  [`docs/INSTALL.md`](docs/INSTALL.md#servers).
- **Menschen mit sensiblen Dateien**, die langfristigen Schutz unter Linux wollen.
- **Entwicklerinnen, Entwickler und Sicherheitsprüfende**, die sich für getestete Speicherhärtung rund um
  vorhandene Kryptografie interessieren.

### Sicher ausprobieren

1. **Herunterladen und prüfen:** Archiv für die eigene Plattform und `SHA256SUMS` von der
   [Release-Seite](https://github.com/SpecterAoD/pqkeep/releases) laden:
   ```
   sha256sum -c SHA256SUMS --ignore-missing
   ```
   Entpacken (Debian/Ubuntu: `sudo apt install ./pqkeep-<Version>-amd64.deb`, siehe
   [Installation](docs/INSTALL.md)). Vollständige Herkunftsprüfung: [Release prüfen](#release-prüfen).
2. **Mit einer Testdatei in einem leeren Ordner** – nicht mit Originalen:
   ```
   mkdir pqkeep-test && cd pqkeep-test
   echo "hallo" > test.txt
   pqkeep passphrase                              # schlägt eine starke Passphrase vor
   pqkeep age keygen -n Test -o test.key.json     # neuer Schlüssel, fragt die Passphrase zweimal
   pqkeep age recipient test.key.json             # zeigt den öffentlichen Empfänger age1pq1…, fragt nach der Passphrase
   pqkeep age encrypt test.txt --recipient age1pq1… -o test.txt.age
   pqkeep age decrypt test.txt.age -k test.key.json -o kopie.txt
   ```
3. **Erkunden:** `pqkeep help` zeigt die eingebaute Hilfe auf Englisch. Den Testordner danach löschen.

### Funktionen

- **age** (#478): liest und schreibt age-Dateien für den hybriden Empfänger `mlkem768x25519`
  (ML-KEM-768 + X25519) ([`docs/AGE.md`](docs/AGE.md)).
- **OpenPGP** (#479): v6-Schlüssel mit den RFC-9980-Verfahren ML-DSA-65+Ed25519 und ML-KEM-768+X25519, mit
  `--level 5` ML-DSA-87+Ed448 und ML-KEM-1024+X448;
  verschlüsselt, entschlüsselt, signiert und prüft. Klassische OpenPGP-Daten werden abgelehnt
  ([`docs/PGP.md`](docs/PGP.md)).
- **Schlüsseldateien:** ein dokumentierter JSON-Container, verschlüsselt mit **AES-256-GCM**; der Schlüssel
  wird mit **Argon2id** aus einer starken Passphrase abgeleitet, Metadaten sind integritätsgeschützt
  ([`docs/KEY_CONTAINER.md`](docs/KEY_CONTAINER.md)).
- **Passphrasen:** Stärkeprüfung mit Begründung (Unicode NFKC, Muster, Wortlisten), Generator.
- **Bedienung:** Kommandozeile mit eingebauter Hilfe (Englisch), unbeaufsichtigter Betrieb, keine
  halbfertigen Ausgaben.
- **Härtung:** Geheimnisse in gesperrtem Speicher, Geheimstack und -Heap in `memfd_secret` (#480),
  Überschreiben nach Gebrauch, keine Core-Dumps. Fehlt ein Schutz, bricht PQKeep ab
  ([`docs/MEMORY_HARDENING.md`](docs/MEMORY_HARDENING.md)). **Vor der ersten
  Nutzung das memlock-Limit anheben:** Eine Passphrase braucht 256 MiB bis 1 GiB, üblich sind 8 MiB. Vorlagen:
  [`docs/INSTALL.md`](docs/INSTALL.md#locked-memory-memlock).

### Befehlsübersicht

Linux braucht `memfd_secret` (seit Kernel 6.5 standardmäßig an) und glibc ≥ 2.35, z. B. Debian 13+, Ubuntu 24.04 oder
Linux Mint 22; ohne `memfd_secret` verarbeitet PQKeep keine Geheimnisse ([Details](docs/INSTALL.md#locked-memory-memlock)); Releases
enthalten Linux-Archive für x86_64 und ARM64 sowie Debian-Pakete (amd64, arm64).
Bau aus dem Quelltext (Rust ≥ 1.89): `cargo build --release --locked` (Programm:
`target/release/pqkeep`).
Das Programm gibt es nicht auf crates.io; das Crate [`pqkeep`](crates/pqkeep/README.md) dort ist eine Bibliothek und fasst
die drei für eigene Rust-Programme zusammen: [`secretrun`](crates/secretrun/README.md) (Speicherhärtung),
[`pqkeep-container`](crates/pqkeep-container/README.md) (Schlüsseldatei) und [`pqkeep-openpgp`](crates/pqkeep-openpgp/README.md).

```
pqkeep passphrase                                   # sichere Passphrase erzeugen
pqkeep age keygen -n "Backup" -o backup.key.json    # neuer age-Schlüssel
pqkeep age recipient backup.key.json                # öffentlichen Empfänger anzeigen
pqkeep age encrypt bericht.pdf --recipient age1pq1… -o bericht.pdf.age
pqkeep age decrypt bericht.pdf.age -k backup.key.json -o bericht.pdf
pqkeep pgp keygen -n "Max Muster <max@example.org>" -o max.key.json
pqkeep pgp export -k max.key.json -o max.asc        # öffentliches Zertifikat
pqkeep pgp encrypt bericht.pdf -r anna.asc -o bericht.pdf.pgp
pqkeep pgp sign bericht.pdf -k max.key.json -o bericht.pdf.asc
pqkeep pgp verify bericht.pdf -s bericht.pdf.asc -c max.asc
pqkeep pgp revoke -k max.key.json --reason compromised -o max.rev.asc  # Schlüssel widerrufen
pqkeep rekey max.key.json --out max.neu.key.json    # neue Passphrase für eine Schlüsseldatei
pqkeep inspect max.key.json                         # Metadaten ohne Entsperren anzeigen
pqkeep help security                                # Hilfethemen: passphrase, algorithms, container, files, security, verify
```

Hilfe und Meldungen sind auf Englisch. Passphrasen sind nie Argumente auf der
Kommandozeile – nur verdeckte Eingabe, `--passphrase-stdin` oder `--passphrase-file` (Server:
siehe [`docs/INSTALL.md`](docs/INSTALL.md#servers)). Bei `rekey` verdeckte Eingabe oder drei Stdin-Zeilen
verwenden; `--passphrase-file` wird nicht unterstützt. Siehe [`docs/KEYS.md`](docs/KEYS.md#rekey).

### Sicherheit auf einen Blick

- Keine eigenen Primitive: age und rPGP auf Basis der unveränderten RustCrypto-Crates; nur age selbst hat einen kleinen
  Patch ([`vendor/README.md`](vendor/README.md)).
- Known-Answer-Tests für Argon2id (RFC 9106) und AES-256-GCM, Interoperabilitätstests mit Go-age und
  Sequoia in der CI, eigenschaftsbasierte Tests und Fuzzing für Parser.
- Die Schlüsseldatei authentisiert ihren gesamten Header; strenges Parsen, Downgrade-Prüfungen.
- Lieferkette: feste Abhängigkeiten, `cargo-deny`- und RustSec-Prüfung in der CI, wöchentliches
  Audit, signierte Commits, CI unter Linux x86_64 und ARM64, gehärtete Workflows, OpenSSF Scorecard und
  [OpenSSF-Best-Practices-Badge](https://www.bestpractices.dev/projects/16717) (Stufe passing)
  ([`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md#ci-and-release-security)).
- Geheime Ausgaben (entschlüsselte Dateien, Schlüsseldateien) kann nur das eigene Konto lesen. Ziele ohne
  wirksame Rechte (z. B. FAT) werden mit Exit-Code 8 abgelehnt, außer du bestätigst ausdrücklich oder gibst
  `--allow-unprotected-target` an ([`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#secret-outputs-and-permissions)).
- Bedrohungsmodell: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) · Grenzen per systemd auf Servern:
  [`docs/INSTALL.md`](docs/INSTALL.md#servers) · Sicherheitslücke melden: [`SECURITY.md`](SECURITY.md)

### Stand und Grenzen

- **Entwicklungsstand:** Beta (`v0.3.0-beta.4`), aktive Entwicklung. Formate und Optionen
  können sich bis 1.0 ändern. Änderungen: [`CHANGELOG.md`](CHANGELOG.md).
- **Audit:** Es gab noch kein externes Sicherheitsaudit; eine unabhängige Prüfung ist vor 1.0
  geplant.
- **Validierung:** Die Bibliotheken setzen FIPS 203 und FIPS 204 um, sind aber **keine
  FIPS-140-validierten** Module. PQKeep eignet sich nicht, wo FIPS-140-validierte Kryptografie
  vorgeschrieben ist.
- **Plattformen:** nur Linux x86_64 und ARM64; andere Systeme verweigern den Bau
  ([ADR Linux server first](docs/ADR_LINUX_SERVER_FIRST.md)). Windows ist vor 1.0
  geplant ([Roadmap](docs/ROADMAP.md#platforms)).

### Wie das Projekt entwickelt wird

PQKeep wird von einem Maintainer mit Hilfe eines KI-Assistenten (Claude von Anthropic)
entwickelt, der den Großteil von Code und Dokumentation nach Vorgabe des Maintainers schreibt.
Jede Änderung folgt der Spezifikation ([`docs/SPEC.md`](docs/SPEC.md)) und einem vom Maintainer
freigegebenen Plan und läuft per Pull Request durch die CI unter Linux (Formatierung, Lints,
Tests, Known-Answer-Tests, Abhängigkeitsprüfung) und ein automatisches Review. Gemergt wird vom Maintainer
oder, im Rahmen eines freigegebenen Plans, vom Assistenten, und nur bei grüner CI ohne offene Funde.
KI-gestützte Commits tragen einen `Co-Authored-By`-Vermerk. Das ersetzt kein unabhängiges
Sicherheitsreview.

KI-gestützte Code-Reviews ergänzen automatisierte Tests, unabhängige Sicherheitsaudits und die Prüfung durch den Maintainer, ersetzen diese jedoch nicht.

**Mitwirkung ist willkommen** – Code, Tests und Dokumentation, auf Englisch.
Einstieg: [`CONTRIBUTING.md`](CONTRIBUTING.md) und die
[good first issues](https://github.com/SpecterAoD/pqkeep/labels/good%20first%20issue).

### Release prüfen

Releases baut ausschließlich GitHub Actions aus diesem Repository. Jedes Archiv und jedes
Debian-Paket hat eine SHA-256-Prüfsumme, eine Build-Attestation, eine Sigstore-Signatur und eine
SBOM (CycloneDX). `<Version>` und `<Ziel>` durch die Werte der geladenen Datei ersetzen; für
`.deb` (`pqkeep-<Version>-amd64.deb`, `pqkeep-<Version>-arm64.deb`) gilt dasselbe:

```
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify pqkeep-<Version>-<Ziel>.tar.gz --repo SpecterAoD/pqkeep
cosign verify-blob --bundle pqkeep-<Version>-<Ziel>.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/SpecterAoD/pqkeep/.github/workflows/release.yml@refs/tags/v<Version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  pqkeep-<Version>-<Ziel>.tar.gz
```

### Dokumentation

Die Dokumentation ist auf Englisch.

| Thema | Dokumente |
|---|---|
| Benutzen | [Installation und Server (Linux)](docs/INSTALL.md) · [Docker und Podman](docs/INSTALL_DOCKER.md) · [Windows](docs/INSTALL_WINDOWS.md) · [Schlüssel, Passphrasen, Exit-Codes, JSON](docs/KEYS.md) · [age](docs/AGE.md) · [OpenPGP](docs/PGP.md) |
| Sicherheit | [Bedrohungsmodell](docs/THREAT_MODEL.md) · [Speicherhärtung](docs/MEMORY_HARDENING.md) · [Systemhärtung](docs/SYSTEM_HARDENING.md) · [Nachweise](docs/EVIDENCE.md) · [Abgleich mit Standards](docs/STANDARDS.md) · [Format der Schlüsseldatei](docs/KEY_CONTAINER.md) |
| Entwickeln | [Architektur](ARCHITECTURE.md) · [Entwickleranleitung](docs/DEVELOPMENT.md) · [Spezifikation](docs/SPEC.md) · [Releases](docs/RELEASE.md) · [Versionsregeln](docs/VERSIONS.md) |
| Ausrichtung | [Roadmap](docs/ROADMAP.md) · [Schlanker Kern](docs/ADR_FOCUSED_CORE.md) · [Linux-Server zuerst](docs/ADR_LINUX_SERVER_FIRST.md) |

### Projekt

- Lizenz: [Apache License 2.0](LICENSE); die Härtungsbibliothek `crates/secretrun` steht unter `MIT OR Apache-2.0`
- Mitwirken: [`CONTRIBUTING.md`](CONTRIBUTING.md) · Verhaltenskodex: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- [Code signing policy](docs/RELEASE.md#code-signing-policy)
- **Unterstützung:** Wenn dir PQKeep nützt, kannst du dem Entwickler über
  [GitHub Sponsors](https://github.com/sponsors/SpecterAoD) oder [Ko-fi](https://ko-fi.com/specteraod)
  (ohne GitHub-Konto) einen Kaffee spendieren. Ganz freiwillig –
  Rückmeldungen, Fehlerberichte und Beiträge helfen genauso.
- Datenschutz: Das Programm überträgt keine Informationen an andere Systeme, außer auf
  ausdrücklichen Wunsch der Person, die es nutzt, installiert oder betreibt.

---

<div align="center">

**Entwickelt von SpecterAoD**

<a href="https://github.com/SpecterAoD">
  <img src="docs/images/specteraod-banner.jpg" alt="SpecterAoD – Entwicklerlogo" width="600" />
</a>

</div>
