# Release-Ablauf

[English](../../en/development/RELEASE.md) | **Deutsch**

Für den Maintainer. Technische Grundlage: `.github/workflows/release.yml`, Anforderungen: SPEC 5a,
Häkchenliste: [Release-Checkliste](#release-checkliste) (unten).

## Trockenlauf (ohne Veröffentlichung)

1. GitHub → *Actions* → *Release* → *Run workflow* (Branch `main`).
2. Nach Build, Rauchtest, Paketinstallationen und Manifestabgleich wartet der Job „Signieren und bereitstellen“ auf die Freigabe:
   *Review deployments* → `release` → *Approve*.
3. Ergebnis: Artefakt `release-bundle` (Pakete, SBOMs, `SHA256SUMS`, Sigstore-Bundles); der Job
   „Prüfung“ muss grün sein. Es entsteht **kein** GitHub-Release. Hinweis: Attestationen und
   Sigstore-Einträge sind öffentlich und dauerhaft (nur Prüfsummen und Workflow-Identität).

**Paketinhalt:** Linux `pqkeep`; Windows `pqkeep.exe` und das Startprogramm `pqkeepw.exe` (Kontextmenü
ohne Konsolenfenster). Beide Windows-Programme durchlaufen die Härtungsprüfung; fehlt `pqkeepw.exe`,
bricht das Verpacken ab. Mit SignPath wären beide zu signieren.

## Release oder Beta

1. Version in `Cargo.toml` setzen (z. B. `0.1.0-beta.1`), `Cargo.lock` aktualisieren, per PR mergen.
2. Lokal auf dem aktuellen `main` einen **signierten** Tag erstellen und prüfen:
   ```
   git switch main && git pull --ff-only
   git tag -s v0.1.0-beta.1 -m "PQKeep v0.1.0-beta.1"
   git verify-tag v0.1.0-beta.1
   git push origin v0.1.0-beta.1
   ```
   Der Workflow bricht ab, wenn die Signatur nicht zu `.github/allowed_signers` aus dem geschützten `origin/main` passt oder Tag und
   `Cargo.toml` nicht übereinstimmen.
3. Freigaben für Signieren und Entwurf im bestehenden `release`-Environment (*Review deployments*).
4. Wenn „Prüfung“ grün ist: *Releases* → Entwurf öffnen, Assets und Text prüfen (Betas sind als
   *Pre-release* markiert) → *Publish release*.
5. Fehlgeschlagen: Entwurf löschen, Ursache beheben, Tag löschen (`git push --delete origin <tag>`,
   `git tag -d <tag>`) und neu erstellen – nur solange nichts veröffentlicht wurde.

## Artefakte und Manifest

Ein Release besteht aus genau fünf Nutzartefakten, je mit eigener CycloneDX-SBOM:

| Artefakt | Datei | SBOM |
|---|---|---|
| Linux AMD64 | `pqkeep-<Version>-x86_64-unknown-linux-gnu.tar.gz` | `…-x86_64-unknown-linux-gnu.cdx.json` |
| Linux ARM64 | `pqkeep-<Version>-aarch64-unknown-linux-gnu.tar.gz` | `…-aarch64-unknown-linux-gnu.cdx.json` |
| Windows | `pqkeep-<Version>-x86_64-pc-windows-msvc.zip` | `…-x86_64-pc-windows-msvc.cdx.json` |
| Debian amd64 | `pqkeep-<Version>-amd64.deb` | `pqkeep-<Version>-amd64.deb.cdx.json` |
| Debian arm64 | `pqkeep-<Version>-arm64.deb` | `pqkeep-<Version>-arm64.deb.cdx.json` |

Dazu kommen `SHA256SUMS` (alle zehn Dateien) und je ein Sigstore-Bundle (`.sigstore.json`) für
die fünf Artefakte und `SHA256SUMS`. Jedes Artefakt erhält eine Build-Provenance- und eine
CycloneDX-Attestation; die Provenance liegt zusätzlich als `pqkeep-<Version>.intoto.jsonl` im
Release (Sigstore-Bundle, offline prüfbar mit `gh attestation verify <datei> --bundle …`; der Job
„Prüfung“ prüft sie gegen jedes Artefakt).

- **Manifest:** `scripts/release_manifest.py` enthält die Liste fest. Der Job
  „Artefaktmanifest“ (läuft auch in PRs, ohne Rechte) prüft die Build-Artefakte `dist-*`:
  fehlende, zusätzliche, doppelte oder falsch zugeordnete Dateien brechen ab. Geprüft wird
  auch die Zuordnung: SBOM ↔ Ziel und Commit, Paket ↔ Architektur, Programm im Paket ↔
  Programm im Archiv derselben Architektur. Signiert wird nur das Ergebnis (`release-input`).
  Der Job „Prüfung“ gleicht das fertige Bündel erneut mit dem Manifest ab.
- **Reihenfolge:** Signiert wird erst, wenn alle Installations- und Lebenszyklusjobs
  (`debian`) grün sind. `candidate-debian-*` (Eingabe dieser Tests, bytegleich mit dem
  Release-Paket) und `lifecycle-debian-*` (Nachfolger-Testpaket) werden nie veröffentlicht.
- **Paketversion:** Bei einem signierten Tag `<Upstream>-<Revision>` mit `~` vor einer
  Vorabkennung (z. B. `0.1.0~beta.2-1`), sonst CI-Schema `…~ci.<UTC-Zeit>.<Commit>`. Der
  Dateiname im Release folgt dem Schema der Archive, weil GitHub `~` in Asset-Namen ersetzt.
  Die Paketrevision steht in `packaging/debian/metadata.json`.
- **Paket-SBOM:** aus der SBOM des Archivs derselben Architektur abgeleitet, mit eigener
  `serialNumber` und den Eigenschaften `pqkeep:debian:package`, `…:version`,
  `…:architecture`, `…:binary-sha256`.
- **Builds:** beide Linux-Ziele nativ (`ubuntu-22.04`, `ubuntu-22.04-arm`), glibc-Symbole bis
  2.35; getestete Distributionen und Grenzen: [Paket-Tests](PACKAGE_TESTS.md).

## Windows-Signatur (SignPath)

Erst nach Zusage der SignPath Foundation: Signierschritt vor dem Verpacken einbauen, Zugangsdaten
nur als Secret im Environment `release`, Hinweis gemäß [`CODE_SIGNING_POLICY.md`](../../../CODE_SIGNING_POLICY.de.md).

## Vorschau-Builds (wöchentlich)

Neben Betas und Releases entsteht jede Woche (Sonntag, früher Morgen UTC) eine **Vorschau** von
`main`: Workflow `.github/workflows/preview.yml`. Sie nutzt denselben Build wie die Releases
(`.github/workflows/build.yml`: bauen, Härtungsprüfung, Rauchtest, Archive, `.deb`, SBOM,
Installationstests, Manifest). Nur das Veröffentlichen unterscheidet sich.

| | Beta / Release | Vorschau |
|---|---|---|
| Auslöser | signierter Tag `v*` (Release-Workflow) | Zeitplan oder *Run workflow* |
| Version in `--version` | `0.1.0-beta.3` | `0.1.0-beta.3+preview.<Datum>.<Commit>` |
| Im Programm | – | Banner (Terminal), „PREVIEW“ in Fenstertiteln |
| Dateiname | `pqkeep-0.1.0-beta.3-…` | `pqkeep-0.1.0-beta.3-preview.<Datum>.<Commit>-…` |
| GitHub | Entwurf, von Hand veröffentlicht | Pre-Release `preview-<Datum>.<Commit>`, nie „Latest“ |
| Signierung | Sigstore, Freigabe im Environment `release` | Keyless Sigstore, Build-/SBOM-Attestationen und Prüfsummen; kein Environment `release` |
| Aufbewahrung | dauerhaft | die letzten vier |

Ablauf: Der Zeitplan überspringt den Lauf, wenn es seit der letzten Vorschau keinen neuen Commit
gibt oder die CI auf dem Commit nicht grün ist; von Hand startet er immer. Bei Pull Requests läuft
`preview.yml` nicht; Änderungen an `build.yml` baut und testet `release.yml` im Pull Request.

**Betas und Releases bleiben unberührt:** Die Kennzeichnung entsteht nur beim Bauen über
`PQKEEP_CHANNEL=preview` und `PQKEEP_BUILD_ID`; Release-Builds setzen die Variablen gar nicht, und
der Schritt „Kanal prüfen“ in `build.yml` bricht ab, wenn ein Release `+preview.` trägt oder eine
Vorschau nicht. Wer `build.yml` ändert, prüft das mit einem Trockenlauf des Release-Workflows.

Neue Vorschauen ab PR #281 werden vor Veröffentlichung geprüft: Prüfsummen für fünf Pakete und
fünf SBOMs, Sigstore-Bundles für die fünf Pakete und `SHA256SUMS`, Build-Provenance (auch als
`.intoto.jsonl`) und CycloneDX-Attestationen für alle fünf Pakete. Verifikation wie bei Releases,
aber mit Identität `https://github.com/SpecterAoD/pqkeep/.github/workflows/preview.yml@refs/heads/main`.
Alte Vorschauen erhalten nachträglich keine Signaturen. Kein SignPath/Authenticode; Signaturen
belegen Herkunft und Unverändertheit, keine unabhängige Sicherheitsprüfung.
Vorschauen sind **nicht unabhängig geprüft** und nicht für Daten gedacht, die nicht verloren gehen dürfen.

---

## Release-Checkliste

(auch für Betas)

- [ ] CI auf `main` grün (Linux und Windows), `cargo audit`/`deny` ohne offene Funde
- [ ] Version in `Cargo.toml` und `CHANGELOG` angepasst
- [ ] **Signierten** Git-Tag `vX.Y.Z` bzw. `vX.Y.Z-beta.N` erstellt
- [ ] Release-Workflow lief im Environment `release` (Reviewer hat freigegeben)
- [ ] Fünf Artefakte (Linux AMD64/ARM64, Windows, Debian amd64/arm64): je Build-Provenance- und
      SBOM-Attestation, Sigstore-Signatur, SBOM; `SHA256SUMS` (signiert); Manifest-Job grün
- [ ] Paketrevision in `packaging/debian/metadata.json` geprüft (neue Upstream-Version: `1`)
- [ ] Windows-Binary mit SignPath signiert (sobald freigegeben), sonst Hinweis auf SmartScreen in den Release-Notes
- [ ] Verifikations-Job grün (Attestation, Signatur, Prüfsumme)
- [ ] Release-Entwurf geprüft (Assets, Notes) und von Hand veröffentlicht
- [ ] Beta als „Pre-release“ markiert
- [ ] Release-Notes zweisprachig, inkl. Verifikationsanleitung

Bauen → Signieren/Bereitstellen (`publish`, nur OIDC/Attestationsschreiben) →
Prüfen (`verify`, nur Lesen) → Entwurf (`draft`, nur Release-Schreiben). `draft` hängt von
erfolgreichem `verify` ab und prüft das heruntergeladene Bündel erneut vor dem Schreibzugriff.
Nur ein gültiger signierter Versionstag erzeugt einen Entwurf; main-Trockenläufe erzeugen keinen.
Der Tag muss zum ausgecheckten Commit passen und gegen die Signiererliste aus geschütztem
`origin/main` bestehen, nicht gegen eine möglicherweise im Tag geänderte Liste.
Beide privilegierten Jobs behalten die bestehenden Reviewer-/Refschutzregeln; daher können
zwei Environment-Freigaben anfallen. Ein Feature-Branch erhält keinen Signier-/Veröffentlichungspfad.
Reine Lese-Gegenproben können ein zuvor freigegebenes signiertes main-Bündel mit unabhängig
bekannten Erwartungen prüfen: `python3 scripts/release_trust_probe.py` (Erwartungen aus `TRIAL_DIST`, `TRIAL_VERSION`,
`TRIAL_REPO`, `TRIAL_REF`, `TRIAL_COMMIT`, keine CLI-Weitergabe).
Sie verändern nur temporäre Kopien; ungültige Signaturen/Identitäten/Refs/Commits müssen scheitern.
