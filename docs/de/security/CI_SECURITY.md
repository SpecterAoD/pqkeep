# CI- und Release-Sicherheit

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/security/CI_SECURITY.md) | **Deutsch**

Bestandsaufnahme der GitHub-Actions-Umgebung von PQKeep: was läuft, mit welchen Rechten, was
geprüft ist, welche Restrisiken bleiben. **Stand: 15.11.2026.** Die Angaben zu den
GitHub-Einstellungen wurden über die GitHub-API gelesen (nur Namen und Regeln, keine Secret-Werte).
Einstellungen können sich ändern – vor einem Release erneut prüfen.

## Workflows und Rechte

Alle Workflows setzen oben `permissions: contents: read`; Standardrecht des Tokens im Repository
ist ebenfalls „read“. Alle Actions sind auf vollständige Commit-SHAs gepinnt (in den Einstellungen
erzwungen).

| Workflow | Auslöser | Zusätzliche Rechte | Secrets |
|---|---|---|---|
| `ci.yml` | Push auf `main`, Pull Request | keine | keine |
| `codeql.yml` | Push, Pull Request, wöchentlich, manuell | Job: `security-events: write`, `actions: read` | keine |
| `fuzz.yml` | wöchentlich, manuell, Pull Request (Pfadfilter) | keine | keine |
| `audit.yml` | wöchentlich, manuell | keine | keine |
| `security-policy.yml` | Push/Pull Request bei Workflow-Änderungen, manuell | keine | keine |
| `dependency-review.yml` | Pull Request | keine | keine |
| `scorecard.yml` | Push auf `main`, wöchentlich, Änderung am Branch-Schutz, manuell – **nie** Pull Request | Job: `security-events: write`, `id-token: write`, `actions: read` | keine |
| `build.yml` | nur aufgerufen (`workflow_call`) von `release.yml` und `preview.yml` | keine (nur Lesen) | keine |
| `preview.yml` | wöchentlich (Sonntag), manuell | Job `publish`: `contents: write`, `id-token: write`, `attestations: write` (Pre-Release, Sigstore) | keine |
| `windows-repro.yml` | manuell, Pull Request bei Änderung an `build.yml`/`windows-repro.yml` | keine | keine |
| `release.yml` | Tag `v*`, manuell, Pull Request (Pfadfilter, ohne `publish`/`draft`) | `publish`: OIDC/Attestationsrechte, `contents: read`; `verify`: Lesen; nur `draft`: `contents: write` | keine (Signatur schlüssellos über OIDC) |

Pull Requests aus Forks laufen mit Lesetoken und ohne Secrets. Code aus einem Pull Request
(Build-Skripte, Tests) gilt als nicht vertrauenswürdig; deshalb gibt es keine
`pull_request_target`- oder `workflow_run`-Auslöser, und Workflows mit Schreibrechten laufen nicht
für Pull Requests.

## Automatische Prüfungen

| Prüfung | Wo | Zweck |
|---|---|---|
| Eigene Regeln (`scripts/check_actions_policy.py`) | `security-policy.yml` | explizite Rechte, SHA-Pinning, keine gefährlichen Auslöser, keine Secrets/Schreibrechte in PR-Workflows, kein `curl \| sh`, keine Downloads ohne Prüfsumme |
| actionlint, zizmor (offline, mit Prüfsummen installiert) | `security-policy.yml` | Syntax, Shell-Fehler, Injection über `${{ }}`, Rechte |
| Dependency Review | `dependency-review.yml` | neue/geänderte Abhängigkeiten je PR mit bekannten Schwachstellen (ab „moderate“) |
| OpenSSF Scorecard | `scorecard.yml` | Messgröße für die Lieferkette; Ergebnis öffentlich und als Kennzeichen in der README |
| Reproduzierbarkeit Windows | `windows-repro.yml` | Zwei unabhängige Release-Builds desselben Commits (`pqkeep.exe`, `pqkeepw.exe`) müssen Byte für Byte gleich sein, ohne Normalisierung |
| CodeQL (Rust, Python, Actions) | `codeql.yml` | statische Analyse |
| gitleaks (Archiv mit SHA-256 geprüft) | `ci.yml` | Geheimnisse in der Historie |
| cargo-deny, wöchentliches Advisory-Audit | `ci.yml`, `audit.yml` | Lizenzen, Quellen, bekannte Schwachstellen im ganzen Baum |
| Dependabot (wöchentlich, 7 Tage Wartezeit), Sicherheitsupdates | `.github/dependabot.yml` | Aktualität von Crates und Actions |
| Secret Scanning mit Push Protection | GitHub-Einstellung | Geheimnisse beim Push abweisen |

Bewusst **nicht** eingesetzt: Trivy, GitGuardian, SonarCloud, Semgrep, Checkov/KICS, ZAP, Renovate –
sie doppeln vorhandene Prüfungen oder passen nicht zu einem CLI-Projekt ohne Container,
Infrastruktur-Code und Webdienst. Eine automatische SonarCloud-Analyse lief kurzzeitig (bis
25.11.2026) und wurde wieder entfernt: keine Befunde im Rust-Code, 29 Befunde nur in Hilfsskripten und
Workflows, davon 22 Fehlalarme; CodeQL (Rust, Python, Actions), clippy pedantic, `check_limits.sh`,
zizmor und actionlint decken dasselbe ab. Die berechtigten Kleinigkeiten (HTTPS-Zwang bei `curl` mit
mindestens TLS 1.3, actionlint als geprüfte Binärdatei) sind umgesetzt.

## Downloads und Abfluss von Daten

**Was zur Laufzeit geladen wird:** Actions (per Commit-SHA), gitleaks (Archiv mit fester
SHA-256), zizmor (`pip --require-hashes`), actionlint (`go install` mit fester Version, geprüft über
die Go-Prüfsummendatenbank), cargo-deny und cargo-cyclonedx (`cargo install --locked` mit fester
Version), Rust-Abhängigkeiten (`Cargo.lock`, `--locked`). Der eigene Prüfer meldet jeden Download
mit `curl`/`wget` ohne `sha256sum -c` bzw. `--require-hashes`.

**Abflusswege** aus einem kompromittierten Job: HTTP(S) und DNS ins Internet, Artefakte, Caches,
Protokolle. GitHub-gehostete Runner sind **nicht** netzwerkisoliert. Begrenzung bei PQKeep: Es gibt
keine Secrets, die abfließen könnten; kurzlebige Schreib-/OIDC-Rechte sind auf `publish`, `draft`, `preview` und `scorecard`
begrenzt; Release-Rechte verlangen das `release`-Environment, keine dieser Grenzen führt PR-Code aus. Was ein manipuliertes
Werkzeug erreichen könnte, sind falsche Prüfergebnisse – nicht Schlüssel oder Signaturrechte
anderer Jobs.

**Harden-Runner (Egress-Allowlist): vorerst nicht eingesetzt.** Er wäre selbst eine fremde Action
mit weitgehendem Zugriff auf den Runner, und ohne Secrets ist der Nutzen gering. Neu bewerten, falls
`publish` je ein langlebiges Secret braucht (z. B. eine SignPath-Anbindung, #88).

## GitHub-Einstellungen (gelesen am 15.11.2026)

| Bereich | Ist | Bewertung |
|---|---|---|
| Ruleset `main` | kein Löschen, kein Force-Push, lineare Historie, signierte Commits, nur Pull Request mit Squash, alle Review-Threads gelöst, 9 Pflichtprüfungen (CI auf Linux/Windows, MSRV, Limits, Binär-Härtung, cargo-deny, gitleaks); **keine** Umgehungsberechtigten | gut |
| Ruleset Tags `v*` | kein Löschen, Ändern, Force-Push; Umgehung nur für Repository-Admins | gut (nötig, um Tags anzulegen) |
| CODEOWNERS | Datei vorhanden, Code-Owner-Review im Ruleset **nicht** verlangt | richtig so: mit einem einzigen Maintainer würde die Pflicht jeden Merge blockieren |
| Environment `release` | Freigabe durch den Maintainer nötig; erlaubte Refs nur Tag `v*` und Branch `main` (Trockenlauf) | gut |
| Actions-Einstellungen | alle Actions erlaubt, SHA-Pinning **erzwungen**, Token „read“, Actions dürfen keine Reviews freigeben | gut |
| Secrets | keine (Repository und Environment `release`) | gut |

## Angriffskatalog (#151)

Die [versionierte Matrix und Baseline](ATTACK_TEST_MATRIX.md) trennen Testabdeckung und Ausführung.
`ci.yml:test` prüft Datenvertrag, lokale Test-/Workflow-Verweise und Validator-Negativtests offline
auf Linux x86_64/ARM64 und Windows x86_64. Zwei neue Replay-Tests laufen in der bestehenden
Rust-Suite; sie belegen akzeptierte gültige alte Dateien, keine Frischegarantie. Zusätzlich läuft
die No-default-Rust-Suite je einmal auf Ubuntu latest und Windows latest. Ubuntu 22.04/ARM64
behalten No-default-Clippy ohne weiteren Runtime-Lauf. Keine neuen Jobs/Pflichtchecks oder Rechte.
Fuzzing bleibt pfadgefiltert/historisch referenziert; cfg-/Landlock-/root-Auslassungen sind keine
bestandenen Assertions. Nachweis-SHAs und tatsächliche Plattformgrenzen stehen im Katalog.

## Offene Punkte

1. **Release-Kette (#186):** `publish` signiert nur; `verify` prüft Manifest, Prüfsummen,
   Signaturen und Build-/SBOM-Attestationen gegen erwartetes Repository, Workflow, Ref und Commit.
   Erst danach darf `draft` mit `contents: write` das erneut geprüfte Bündel als privaten Entwurf
   bereitstellen. Beide schreibenden/signierenden Grenzen behalten das `release`-Environment;
   Veröffentlichung bleibt manuell. [Plan und Grenzen](../../en/security/RELEASE_CHAIN_DESIGN.md).
2. **Nicht als Pflichtprüfung eintragen:** `Workflow-Prüfung / workflow policy` (läuft nur bei
   Workflow-Änderungen) – eine Pflichtprüfung, die nicht startet, blockiert jeden anderen PR.
   Dependency Review kann Pflichtprüfung werden, sobald sie sich einige Wochen bewährt hat.
3. **Externe Überwachung** gibt es bewusst nicht; für ein Ein-Personen-Projekt genügen die
   GitHub-Benachrichtigungen zu Workflow-Läufen, Releases und Sicherheitswarnungen.

## Grenzen

- Regeln im Repository schützen nicht vor einer Übernahme des Maintainer-Kontos. Dagegen helfen
  nur starkes Passwort und zweiter Faktor (beides aktiv).
- Der Maintainer kann als Admin Tags anlegen und Einstellungen ändern; das ist gewollt.
- Diese Datei beschreibt den Stand eines Tages. Maßgeblich sind die Einstellungen selbst.

## Vorfall: was tun

1. **Sichern, nicht löschen:** Zeitpunkt, Lauf-Nummer, Commit, Workflow-Datei und Protokolle
   festhalten (Bildschirmfoto oder Download) – Läufe und Protokolle können verschwinden.
2. **Anhalten:** betroffenen Workflow deaktivieren (Actions → Workflow → „Disable workflow“),
   offenen Release-Entwurf nicht veröffentlichen, Freigabe im Environment `release` verweigern.
3. **Zugänge:** nur betroffene Geheimnisse widerrufen und neu anlegen; bei Verdacht auf
   Kontoübernahme Passwort ändern, Sitzungen, Tokens, SSH-/Signaturschlüssel und zugelassene Apps
   prüfen.
4. **Prüfen:** letzte Commits auf `main` (Signatur!), Tags, Releases und deren Dateien gegen
   `SHA256SUMS`, Attestierungen und Sigstore-Bündel; Rulesets und Environment-Regeln.
5. **Wiederherstellen** über einen geprüften Pull Request; ein manipuliertes Release zurückziehen
   und in den Release-Notizen und per Sicherheitshinweis (`SECURITY.md`) darauf hinweisen.
6. **Aufschreiben:** Ablauf, Betroffenes, was sicher ist und was nicht, Folgemaßnahmen.
