# PQKeep

[English](README.md) | **Deutsch**

**Post-Quanten-Schlüssel – einfach und dokumentiert.**

[![CI](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml/badge.svg)](https://github.com/SpecterAoD/pqkeep/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SpecterAoD/pqkeep?include_prereleases&sort=semver&filter=v*&label=release)](https://github.com/SpecterAoD/pqkeep/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/SpecterAoD/pqkeep/badge)](https://scorecard.dev/viewer/?uri=github.com/SpecterAoD/pqkeep)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16717/badge)](https://www.bestpractices.dev/projects/16717)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors)](https://github.com/sponsors/SpecterAoD)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Buy%20me%20a%20coffee-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/specteraod)

> **Status: Beta (`v0.2.0-beta.1`) – nicht geprüft (kein Audit), nicht FIPS-140-validiert.**
> Dateiformate und Optionen können sich vor 1.0 noch ändern. Bitte schütze mit PQKeep keine
> Geheimnisse, die du nicht verlieren darfst. Siehe [Stand und Grenzen](#stand-und-grenzen).

---

### Was PQKeep kann

PQKeep **verschlüsselt Dateien und Ordner und signiert Dokumente** mit den neuen
Post-Quanten-Standards der NIST. Was du heute verschlüsselst, soll auch dann vertraulich bleiben,
wenn Quantencomputer die heute verbreitete Public-Key-Verschlüsselung brechen können („jetzt
sammeln, später entschlüsseln“).

- Eine Datei oder einen ganzen Ordner mit einer Passphrase schützen – auf Wunsch zusätzlich mit
  einem zweiten Faktor (Faktordatei, z. B. auf einem USB-Stick) – oder für eine oder mehrere
  Personen über deren öffentlichen Schlüssel.
- Dokumente signieren und Signaturen prüfen.
- Verschlüsselte Backups vollständig prüfen, ohne sie auszupacken.
- Läuft **lokal** unter Linux (x86_64, ARM64): keine Cloud, kein Konto, keine Telemetrie, keine
  ausgehenden Netzwerkverbindungen.

### Für wen

- **Menschen mit sensiblen Dateien und Backups**, die langfristigen Schutz unter Linux wollen.
- **Administratorinnen und Administratoren**, die Server-Backups verschlüsseln: unbeaufsichtigter
  Betrieb (`--batch`, `--passphrase-file`, systemd-Credentials), Backup-Prüfung mit Exit-Codes und
  JSON-Ausgabe – siehe [`docs/de/user/SERVER.md`](docs/de/user/SERVER.md).
- **Entwicklerinnen, Entwickler und Sicherheitsprüfende**, die ein nachvollziehbares
  Post-Quanten-Werkzeug suchen: dokumentierte Dateiformate, Testvektoren, lokale REST-API und
  eine schriftliche Spezifikation.

### Sicher ausprobieren

1. **Herunterladen und prüfen:** Archiv für die eigene Plattform und `SHA256SUMS` von der
   [Release-Seite](https://github.com/SpecterAoD/pqkeep/releases) laden:
   ```
   sha256sum -c SHA256SUMS --ignore-missing
   ```
   Entpacken (Debian/Ubuntu: `sudo apt install ./pqkeep-<Version>-amd64.deb`, siehe
   [Installation](docs/de/user/INSTALL.md)). Vollständige Herkunftsprüfung: [Release prüfen](#release-prüfen).
2. **Mit einer Testdatei in einem leeren Ordner** – nicht mit Originalen:
   ```
   mkdir pqkeep-test && cd pqkeep-test
   echo "hallo" > test.txt
   pqkeep passphrase                              # schlägt eine starke Passphrase vor
   pqkeep encrypt test.txt                        # → test.txt.pqkf (fragt die Passphrase zweimal)
   pqkeep decrypt test.txt.pqkf --out kopie.txt   # → kopie.txt
   ```
3. **Erkunden:** `pqkeep help` zeigt die eingebaute Hilfe (`--lang de|en`). Den Testordner danach löschen.

### Funktionen

- **Schlüssel:** ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204) und AES-256; Metadaten
  (Name, Organisation …) integritätsgeschützt; Export des öffentlichen Schlüssels mit
  Fingerabdruck. Private Schlüssel liegen in einem dokumentierten JSON-Container, verschlüsselt
  mit **AES-256-GCM**; der Schlüssel wird mit **Argon2id** aus einer starken Passphrase abgeleitet.
- **Datei- und Ordnerverschlüsselung** (`.pqkf`): Passphrase-Modus oder Empfänger-Modus
  (ML-KEM-768, bis zu 64 Empfänger), Streaming-AEAD, sichere Entpackregeln, keine halbfertigen
  Ausgaben.
- **Optionaler zweiter Faktor** (seit beta.3): eine Faktordatei (`pqkeep factor`, `--factor-file`) zusätzlich zur Passphrase – siehe
  [`docs/de/user/KEY_MANAGEMENT.md`](docs/de/user/KEY_MANAGEMENT.md).
- **Absender-Signatur in `.pqkf`** (seit beta.4): `encrypt --sign-with` signiert die verschlüsselte Datei
  selbst; `decrypt`/`check` prüfen sie und nennen den Absender, `--signer` verlangt einen bestimmten
  ([`docs/de/reference/V3_SIGNED.md`](docs/de/reference/V3_SIGNED.md)).
- **Zufällige äußere Dateinamen** (seit beta.4): `encrypt --random-name` / `--privacy high` verbirgt
  den Originalnamen; `decrypt` stellt ihn aus dem Archiv her ([`docs/de/reference/FILE_FORMAT.md`](docs/de/reference/FILE_FORMAT.md)).
- **Mehr Privatsphäre** (ab beta.6, Format v4): `--pad` verbirgt die genaue Größe, `--hide-sender` legt
  die Absender-Signatur in den verschlüsselten Teil, `--stdin` verschlüsselt aus einer Pipe;
  **experimentell** anonyme Empfänger (`--anonymous-recipients`, ML-KEM-1024, #340). `--privacy high`
  fasst alles zusammen; anonyme Empfänger mit Warnung und abwählbar
  ([`docs/de/reference/V4_DRAFT.md`](docs/de/reference/V4_DRAFT.md)).
- **Signaturen:** `sign`/`verify` mit ML-DSA-87 über den SHA3-512 der Datei (abgesetzte `.pqsig`;
  keine eIDAS-Signatur).
- **Backup-Prüfung** (seit beta.3): `pqkeep check` prüft verschlüsselte Dateien vollständig, ohne
  etwas zu schreiben; `--json` für Skripte und Monitoring ([`docs/de/user/JSON.md`](docs/de/user/JSON.md)).
- **age-Interoperabilität** (#478): `pqkeep age` liest und schreibt age-Dateien für den hybriden
  Post-Quanten-Empfänger `mlkem768x25519` (ML-KEM-768 + X25519); Identitäten bleiben in einem
  geschützten PQKeep-Schlüsselcontainer, nie im Klartext ([`docs/de/user/AGE.md`](docs/de/user/AGE.md)).
- **OpenPGP mit Post-Quanten-Hybrid** (#479): `pqkeep pgp` erzeugt OpenPGP-v6-Schlüssel und
  verschlüsselt, entschlüsselt, signiert und prüft mit den RFC-9980-Verfahren ML-DSA-65+Ed25519 und
  ML-KEM-768+X25519; Schlüssel bleiben im geschützten PQKeep-Container, klassische OpenPGP-Daten werden
  abgelehnt ([`docs/de/user/PGP.md`](docs/de/user/PGP.md)).
- **Archivliste** (#117): `pqkeep list` gibt begrenzte Namen und Größen erst nach vollständiger
  Prüfung aus, ohne Extraktion; das JSON-Schema heißt `pqkeep-list/1`. Integrität ist keine
  Absenderidentität ([`docs/de/user/LIST.md`](docs/de/user/LIST.md)).
- **Passphrasen:** Stärkeprüfung mit Begründung (Unicode NFKC, Muster, Wortlisten), Generator.
- **Bedienung:** CLI mit zweisprachiger Hilfe (Deutsch/Englisch), unbeaufsichtigtem Betrieb und
  JSON-Ausgabe; lokale REST-API
  (`/v1/generate`, `/v1/validate`, `/v1/health`), standardmäßig nur an 127.0.0.1.
- **Härtung:** `unsafe` im Anwendungscode verboten, Secret-Speichersperren einschließlich
  KDF-Arbeitspuffer zwingend (sonst Abbruch), Löschen vor Freigabe und Linux-Landlock/Seccomp.
  Begrenzte Provider-FFI und OS-Grenzen: [Secret-Speicher](docs/en/security/LOCKED_SECRETS.md).
  Das Sperren braucht bis zu 1 GiB; das Debian-Paket gibt `/usr/bin/pqkeep` dafür `CAP_IPC_LOCK`;
  Geheimstack und -Heap nutzen `memfd_secret` (#480), Limits und Vorlagen:
  ([`docs/de/user/INSTALL.md`](docs/de/user/INSTALL.md#gesperrter-speicher-memlock)).

### Befehlsübersicht

Linux braucht Kernel ≥ 6.12 (volle Landlock-Sandbox; ältere Kernel verarbeiten keine Geheimnisse) und glibc ≥ 2.35,
z. B. Debian 13+, oder Ubuntu 24.04 / Linux Mint 22 mit HWE-Kernel (`linux-generic-hwe-24.04`); Releases
enthalten Linux-Archive für x86_64 und ARM64 sowie Debian-Pakete (amd64, arm64). Windows und die
Desktop-Oberflächen sind bis nach 1.0 eingefroren ([ADR Linux-Server first](docs/de/development/ADR_LINUX_SERVER_FIRST.md)). Bau aus dem Quelltext (Rust ≥ 1.89): `cargo build --release --locked` (Programm:
`target/release/pqkeep`).

```
pqkeep passphrase                        # sichere Passphrase erzeugen
pqkeep rekey anna.key.json --out anna.neu.key.json  # Schutz der Schlüsseldatei erneuern
pqkeep generate --name "Max Muster" --out max.key.json
pqkeep export max.key.json --out max.pub.json   # öffentlichen Schlüssel weitergeben
pqkeep encrypt bericht.pdf               # mit Passphrase
pqkeep factor --out /media/usb/max.factor         # optionaler zweiter Faktor (getrennt aufbewahren, sichern)
pqkeep encrypt bericht.pdf --factor-file /media/usb/max.factor   # Passphrase + Faktordatei
pqkeep encrypt Ordner --to anna.pub.json # für eine Empfängerin (ML-KEM)
pqkeep encrypt bericht.pdf --to anna.pub.json --to ben.pub.json  # mehrere Empfänger (bis 64)
pqkeep decrypt Ordner.pqkf --key anna.key.json
pqkeep check --key anna.key.json backups/*.pqkf    # vollständig prüfen, nichts schreiben (Exit-Code 0/3/1)
pqkeep list backup.pqkf --key anna.key.json --json  # Archivmetadaten bewusst nach Prüfung anzeigen
pqkeep sign --key anna.key.json vertrag.pdf       # → vertrag.pdf.pqsig (ML-DSA-87-Schlüssel)
pqkeep verify --pub anna.pub.json vertrag.pdf     # [VERIFIED] / [INVALID]
pqkeep help security                     # Hilfethemen: passphrase, algorithms, container, files, security, verify
pqkeep serve --init-token --token-file api.token   # API-Token einmal anzeigen, nur Hash speichern
pqkeep serve --token-file api.token      # REST-API auf 127.0.0.1:8787 (Bearer-Token)
```

Sprache: `--lang de|en` (Standard: Systemsprache). Passphrasen sind nie Argumente auf der
Kommandozeile – nur verdeckte Eingabe, `--passphrase-stdin` oder `--passphrase-file` (Server:
siehe [`docs/de/user/SERVER.md`](docs/de/user/SERVER.md)). Bei `rekey` verdeckte Eingabe oder drei Stdin-Zeilen
verwenden; `--passphrase-file` wird nicht unterstützt. Siehe [`docs/de/user/REKEY.md`](docs/de/user/REKEY.md).

### Sicherheit auf einen Blick

- Kryptografie aus dem RustCrypto-Projekt ([`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem), [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa), [`pqkeep-aes-gcm`](https://crates.io/crates/pqkeep-aes-gcm), [`pqkeep-argon2`](https://crates.io/crates/pqkeep-argon2) – narrowly patched copies, see [`vendor/README.md`](vendor/README.md)); keine eigenen
  Primitive.
- Known-Answer-Tests gegen NIST ACVP (ML-KEM, ML-DSA), Wycheproof (AES-GCM) und RFC 9106
  (Argon2); eigenschaftsbasierte Tests für Parser; Fuzzing.
- Container- und Dateiformate authentisieren ihren gesamten Header; strenges Parsen,
  Downgrade-Prüfungen.
- Lieferkette: feste Abhängigkeiten, `cargo-deny`- und RustSec-Prüfung in der CI, wöchentliches
  Audit, signierte Commits, CI unter Linux x86_64 und ARM64, gehärtete Workflows, OpenSSF Scorecard und
  [OpenSSF-Best-Practices-Badge](https://www.bestpractices.dev/projects/16717) (Stufe passing)
  ([`docs/de/security/CI_SECURITY.md`](docs/de/security/CI_SECURITY.md)).
- Geheime Ausgaben (entschlüsselte Dateien, Schlüssel- und Faktordateien) sind privat
  (`0600`/`0700`); sie erben keine Rechte vom Zielordner. Ziele ohne
  wirksame Rechte (z. B. FAT) werden mit Exit-Code 8 abgelehnt, außer Sie bestätigen ausdrücklich oder
  geben `--allow-unprotected-target` an ([`docs/de/security/FILE_IO_RACES.md`](docs/de/security/FILE_IO_RACES.md)).
- Bedrohungsmodell: [`docs/de/reference/THREAT_MODEL.md`](docs/de/reference/THREAT_MODEL.md) · Sandbox:
  [`docs/de/user/SANDBOX.md`](docs/de/user/SANDBOX.md) · Sicherheitslücke melden: [`SECURITY.md`](SECURITY.de.md)

### Stand und Grenzen

- **Entwicklungsstand:** erste Beta der reinen Linux-Linie 0.2 (`v0.2.0-beta.1`, nach sieben 0.1-Betas), aktive Entwicklung. Formate und Optionen
  können sich bis 1.0 ändern. Änderungen: [`CHANGELOG.md`](CHANGELOG.md).
- **Audit:** Es gab noch kein externes Sicherheitsaudit; eine unabhängige Prüfung ist vor 1.0
  geplant.
- **Validierung:** Die Bibliotheken setzen FIPS 203 und FIPS 204 um, sind aber **keine
  FIPS-140-validierten** Module. PQKeep eignet sich nicht, wo FIPS-140-validierte Kryptografie
  vorgeschrieben ist.
- **Plattformen:** nur Linux x86_64 und ARM64; andere Systeme verweigern den Bau. Windows und die
  Desktop-Oberflächen sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt
  ([ADR Linux-Server first](docs/de/development/ADR_LINUX_SERVER_FIRST.md)).

### Wie das Projekt entwickelt wird

PQKeep wird von einem Maintainer mit Hilfe eines KI-Assistenten (Claude von Anthropic)
entwickelt, der den Großteil von Code und Dokumentation nach Vorgabe des Maintainers schreibt.
Jede Änderung folgt der Spezifikation ([`docs/de/reference/SPEC.md`](docs/de/reference/SPEC.md), englisch
[`docs/en/reference/SPEC.md`](docs/en/reference/SPEC.md)), wird vorher geplant und
freigegeben, läuft per Pull Request durch die CI unter Linux (Formatierung, Lints,
Tests, Known-Answer-Tests, Abhängigkeitsprüfung) und wird nur vom Maintainer gemergt.
KI-gestützte Commits tragen einen `Co-Authored-By`-Vermerk. Das ersetzt kein unabhängiges
Sicherheitsreview.

KI-gestützte Code-Reviews ergänzen automatisierte Tests, unabhängige Sicherheitsaudits und die Prüfung durch den Maintainer, ersetzen diese jedoch nicht.

**Mitwirkung ist willkommen** – Code, Tests, Dokumentation und Übersetzungen; Englisch genügt.
Einstieg: [`CONTRIBUTING.md`](CONTRIBUTING.de.md) und die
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
Die gesamte Dokumentation nach Themen: **[docs/de/README.md](docs/de/README.md)**. Gute Einstiegspunkte:

- [Installation](docs/de/user/INSTALL.md) und [Schlüsselverwaltung](docs/de/user/KEY_MANAGEMENT.md)
- [Server und unbeaufsichtigter Betrieb](docs/de/user/SERVER.md), [JSON-Ausgabe und Exit-Codes](docs/de/user/JSON.md)
- [Überblick über die Dateiformate](docs/de/reference/FILE_FORMAT.md), [Kryptografie](docs/de/reference/CRYPTO.md), [Bedrohungsmodell](docs/de/reference/THREAT_MODEL.md)
- [Architektur](ARCHITECTURE.de.md) und [Entwickleranleitung](docs/de/development/DEVELOPMENT.md) für Mitwirkende

Die englische Fassung ist maßgeblich ([docs/en/README.md](docs/en/README.md)); die deutsche kann nachhinken.

### Projekt

- Lizenz: [Apache License 2.0](LICENSE)
- Mitwirken: [`CONTRIBUTING.md`](CONTRIBUTING.de.md) · Verhaltenskodex: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- [Code signing policy](CODE_SIGNING_POLICY.de.md)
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
