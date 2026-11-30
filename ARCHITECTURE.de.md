# Architektur

[English](ARCHITECTURE.md) | **Deutsch**

Ein Wegweiser durch den Code für Neue: was wo liegt, wie ein Befehl durch das Programm läuft, wo
die Vertrauensgrenzen sind und welche Regeln bei Änderungen gelten müssen. Einzelheiten stehen in
den verlinkten Dokumenten; verbindlich ist die Spezifikation ([DE](docs/de/reference/SPEC.md),
[EN](docs/en/reference/SPEC.md)).

### Überblick

PQKeep ist **eine Rust-Crate** mit einer Bibliothek (`src/lib.rs`) und zwei Programmen, dazu die
kleine Plattform-Crate `platform/pqkeep-platform` und angepasste Kopien von Abhängigkeiten in
`vendor/`. Alle Kryptografie, Formate und Dateiverarbeitung liegen in der Bibliothek; die Programme
lesen nur Eingaben, fragen Geheimnisse ab und rufen die Bibliothek auf (Diagramm in der [englischen Fassung](ARCHITECTURE.md#big-picture)).

### Was liegt wo

| Pfad | Aufgabe | Einstieg |
|---|---|---|
| `src/crypto/` | ML-KEM, ML-DSA (RustCrypto-Crates), AES-256-GCM, Argon2id, STREAM-Konstruktion, Einpacken von Schlüsseln, Faktordatei, v2-Ableitung, Geheimnis-Typen, Zufall vom Betriebssystem | `mod.rs`, `secret.rs`, `stream.rs` |
| `src/envelope/` | Schlüsseldateien (`*.key.json`, v1 und v2) und öffentliche Schlüssel: strenges JSON-Parsen, Metadaten, Zeitstempel, Größengrenzen, Rechteprüfung | `mod.rs`, `keyfile.rs`, `parse.rs` |
| `src/files/` | Verschlüsselte Dateien und Ordner (`.pqkf`): Binär-Header v1/v2, Zugänge, Archivformat, Pfadregeln, Einlesen der Quelle, sichere Ausgabe, `check` | `mod.rs`, `encrypt.rs`, `decrypt.rs`, `format.rs` |
| `src/sign/` | Abgesetzte ML-DSA-87-Signaturen (`.pqsig`) über SHA3-512 | `mod.rs`, `format.rs` |
| `src/security/` | Passphrase-Stärke (NFKC, Muster, Wortlisten, Entropie), Generator | `mod.rs`, `policy.rs` |
| `src/hardening/` | Speichersperre, Core-Dump-Sperre, Linux-Sandbox (Landlock + Seccomp, Profile und Systemaufruf-Listen) | `mod.rs`, `sandbox/mod.rs` |
| `src/api/` | REST-API (`pqkeep serve`, Feature `api`): Token, Rate-Limit, Schutzschichten, Endpunkte | `mod.rs` |
| `src/cli/` | Alles, was Nutzer sehen: Argumente, Befehle, Menü, geführte Abläufe (`guide/`), Kontextmenü und Fenster (`context*`, `dialog/`), `integrate` (Dateimanager-Einträge), Texte DE/EN, `--json` | `mod.rs`, `args.rs`, `files_cmd.rs` |
| `src/fsutil.rs`, `src/fs_identity.rs`, `src/error.rs` | Schreiben und Veröffentlichen über Handles ohne Ersetzen (Linux `O_TMPFILE`/`linkat`, Windows Umbenennen per Handle), Identitätsprüfung für Quellen und Ausgaben; zentraler Fehlertyp ohne Geheimnisse | `fsutil.rs` |
| `platform/pqkeep-platform/` | Einziger Ort mit Windows-FFI (Konsole, Dateiidentität, Umbenennen/Löschen per Handle, geschützte Ordner); jeder `unsafe`-Block hat einen `SAFETY`-Kommentar, die Hauptcrate bleibt `forbid(unsafe_code)` | `src/lib.rs` |
| `vendor/` | 21 eng angepasste Kopien fremder Crates (RustCrypto, hyper, axum, serde_json, region) für Speicherhärtung; Algorithmen unverändert. Auf crates.io als `pqkeep-<Name>` veröffentlicht ([alle Forks](https://crates.io/users/SpecterAoD)) | `vendor/README.md` |
| `tests/` | Integrationstests nach Präfix: `crypto_*`, `envelope_*`, `files_*`, `sign_*`, `security_*`, `hardening_*`, `sandbox_*`, `api_*`, `cli_*`; Testvektoren in `tests/kat/` | `tests/common/mod.rs` |
| `fuzz/` | `cargo-fuzz`-Ziele für alle Parser (Schlüsseldateien, öffentliche Schlüssel, `.pqkf`-Header v1/v2, Archivpfade, Stream-Manipulation, Passphrasen, API-Anfragen) | |
| `scripts/` | Zeilenlimit-Prüfung, Workflow-Regeln, Release-Pakete und -Prüfungen, v2-Referenz in Python | `check_limits.sh` |
| `docs/` | Formate, Bedrohungsmodell, Sandbox, API, Release, CI-Sicherheit | siehe Tabelle in der README |

Unit-Tests interner Funktionen liegen neben dem Modul als `<modul>_tests.rs`; Produktionsdateien
enthalten kein `#[test]`.

### Wie ein Befehl abläuft

1. `main.rs` → `cli::run()`: zuerst Prozesshärtung (`hardening::harden_process`: keine Core-Dumps,
   unter Linux „nicht dumpbar“), Warnung bei root. Speicher mit Geheimnissen wird je Geheimnis
   gesperrt (`hardening/memlock.rs`).
2. Ohne Argumente im Terminal startet das **Menü**. Jede Menü-Aktion läuft als **eigener
   `pqkeep`-Prozess** – der Menü-Prozess selbst verarbeitet nie Passphrasen oder Schlüssel.
3. Mit Argumenten: `clap` parst (`cli/args.rs`). Geführte Abläufe (fehlende Angaben im Terminal)
   starten ebenfalls eigene Prozesse.
4. **Sandbox vor jeder Eingabe:** `cli/access.rs` bestimmt genau die Pfade dieses Befehls;
   `hardening/sandbox` setzt Landlock und Seccomp. Ab hier kann der Prozess keine anderen Dateien
   öffnen, keine Programme starten und nicht ins Netz (Linux).
5. Geheimnisse werden gelesen (`cli/io.rs`, `cli/unlock.rs`): verdeckte Eingabe,
   `--passphrase-stdin` oder `--passphrase-file` – nie Argumente oder Umgebungsvariablen.
6. Die Bibliothek arbeitet, z. B. `files::encrypt`: Quelle einlesen → Archiv → STREAM
   (AES-256-GCM, 64-KiB-Blöcke) → temporäre Datei → Umbenennen erst nach Erfolg; nie überschreiben.
7. Ausgabe als Text oder als ein JSON-Objekt (`--json`, `docs/de/user/JSON.md`) mit festen Exit-Codes 0–7.

Das **Kontextmenü** (`integrate`) startet `pqkeep context …` (Linux) bzw. `pqkeepw.exe` (Windows);
das Passwortfenster (zenity/kdialog bzw. PowerShell) gibt die Passphrase per Pipe an einen
Kindprozess mit voller Sandbox (`docs/de/user/INTEGRATION.md`).

Die **API** (`pqkeep serve`) öffnet Token-Datei und Socket vor der Sandbox und darf danach nur noch
auf diesem Socket `accept` aufrufen; sie bietet Schlüsselerzeugung und Passphrase-Prüfung, nie
Dateiverschlüsselung (`docs/de/user/API.md`).

### Vertrauensgrenzen

Nicht vertrauenswürdig sind alle Eingaben: `.pqkf`-Dateien (jeder mit einem öffentlichen Schlüssel
kann sie erzeugen), Schlüssel- und Signaturdateien, API-Anfragen, Argumente und Pfade. Sie gehen
nur durch strenge Parser mit Grenzen. Geheimnisse (Passphrase, Faktordatei, private Schlüssel,
Dateischlüssel) kommen nur über Eingabeaufforderung, stdin, Datei oder Pipe herein und liegen in
gesperrtem, nach Gebrauch genulltem Speicher. Ausgaben werden atomar geschrieben, nie
überschrieben. Diagramm und STRIDE-Tabelle stehen in der [englischen Fassung](ARCHITECTURE.md#trust-boundaries); vollständiges
Bedrohungsmodell: [`docs/de/reference/THREAT_MODEL.md`](docs/de/reference/THREAT_MODEL.md), CI und Release:
[`docs/de/security/CI_SECURITY.md`](docs/de/security/CI_SECURITY.md).

| STRIDE | Beispiel | Wichtigste Maßnahmen |
|---|---|---|
| Vortäuschen | fremder öffentlicher Schlüssel, gefälschter API-Client | Fingerabdruck auf zweitem Weg prüfen; API-Token (nur Hash, Vergleich in konstanter Zeit, Sperre) |
| Manipulation | veränderte `.pqkf`-, Schlüssel- oder Signaturdatei | AEAD mit ganzem Header als AAD, STREAM, strenge Parser, Downgrade-Prüfung |
| Abstreiten | wer hat signiert? | ML-DSA-Signatur mit Schlüssel-ID; keine eIDAS-Signatur |
| Preisgabe | Geheimnisse in Logs, Swap, Argumenten | keine Geheimnisse in Fehlern/Logs/argv/env, Speichersperre, Nullen (best effort) |
| Überlastung | riesige Header, Argon2-Parameter, API-Flut | Obergrenzen beim Lesen, API-Grenzen und Speicherbudget |
| Rechteausweitung | Lücke in einem Parser | Linux-Sandbox je Befehl, kein `unsafe`, Fuzzing |

### Regeln bei Änderungen am Code

- **Kein `unsafe`** (`#![forbid(unsafe_code)]`), kein `unwrap`/`expect` im Produktionscode.
- **Geheimnisse** nur in den Geheimnis-Typen (`crypto/secret.rs`); nie in `Debug`, Fehlern, Logs,
  Argumenten oder Umgebungsvariablen.
- **Neuer Dateizugriff oder Systemaufruf?** `cli/access.rs` bzw. die Listen in
  `hardening/sandbox/syscalls.rs` anpassen – sonst scheitert der Befehl unter Linux in der Sandbox.
  Wie die Listen entstehen, steht in `docs/de/user/SANDBOX.md`.
- **Formate** sind versioniert: Leser haben Obergrenzen und lehnen unbekannte Versionen ab;
  vorhandene Dateien bleiben lesbar (v1 wird weiter geschrieben, wenn es genügt).
- **Ausgabe** atomar, nie überschreiben (`fsutil.rs`, `files/output.rs`).
- **Grenzen:** Produktionsdateien ≤ 300 Zeilen, Funktionen ≤ 50, Testdateien ≤ 400
  (`scripts/check_limits.sh`); Kommentare und Texte DE/EN (externe Beiträge: Englisch genügt).

### Geplante Änderungen (Risiko und Übergang)

| Änderung | Issue | Risiko | Wie Kompatibilität erhalten bleibt |
|---|---|---|---|
| Versionierte Core-API | #98 | Aufrufer brechen | zuerst Adapter über die vorhandenen Funktionen |
| Kern als eigene Crate | #99 | crates.io-Nutzer, Build | gleiche Formate und Schlüsselsemantik; CLI über Adapter |
| Optionaler lokaler Daemon und IPC | #100, #101 | neue Angriffsfläche | eigenes Programm, opt-in, Unix-Socket/Named Pipe mit Prüfung der Gegenseite |
| Absender-Signatur in `.pqkf` | #44 | Formatänderung | neue Formatversion mit Downgrade-Schutz; unsignierte Dateien unverändert |
| Strom-Modus (`--stdin`) | #83 | Abschneiden | neuer Inhaltstyp; Entschlüsseln nur in Dateien |
