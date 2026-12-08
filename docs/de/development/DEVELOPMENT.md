# Entwickleranleitung

[English](../../en/development/DEVELOPMENT.md) | **Deutsch**

Wie man eine Änderung lokal baut, testet und prüft – so wie die CI. Regeln und Arbeitsweise stehen
in [`CONTRIBUTING.md`](../../../CONTRIBUTING.de.md), der Wegweiser durch den Code in
[`ARCHITECTURE.md`](../../../ARCHITECTURE.de.md). Fragen: [GitHub Discussions (Q&A)](https://github.com/SpecterAoD/pqkeep/discussions/categories/q-a).

### Einrichtung

- Rust stable (das Repository legt in `rust-toolchain.toml` `stable` mit `rustfmt` und `clippy`
  fest); Mindestversion 1.88.
- Python 3 (nur Standardbibliothek) für die Skripttests.
- Hauptplattform ist Linux; unter Windows funktioniert alles außer der Sandbox.

### Dieselben Prüfungen wie die CI

```
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --features secret-alloc --locked -- -D warnings
cargo test --locked
cargo test --locked --no-default-features --features secret-alloc
cargo test --locked --no-default-features --lib allocator_tests
bash scripts/check_limits.sh
python3 -m unittest discover -s tests -p 'test_*.py'
cargo deny check                     # vorher: cargo install --locked cargo-deny
python3 scripts/check_attack_matrix.py --summary
python3 -m unittest discover -s tests -p 'test_attack_matrix.py' -v
```

Clippy läuft mit `pedantic`-Warnungen; `unwrap`, `expect`, `panic`, `todo`, `dbg!` sind im
Produktionscode verboten (in Tests erlaubt). Funktionen über 50 Codezeilen scheitern an
`too_many_lines`. Die CI prüft zusätzlich MSRV, das gehärtete Release-Programm
(`scripts/check_binary.py`), Geheimnisse (gitleaks), CodeQL und die Workflow-Dateien
(`scripts/check_actions_policy.py`, actionlint, zizmor) – siehe
[`docs/de/security/CI_SECURITY.md`](../security/CI_SECURITY.md).

### Tests gezielt ausführen

Der freigegebene [Fault-/Recovery-Entwurf](../security/FAULT_RECOVERY.md) (#152) beschreibt Punkte,
Invarianten und Prozesscrash-/Stromausfallgrenze. Freigegebener Schritt B ergänzt Scoped-
cfg(test)-Envelope-Tests und normale STREAM-Write-Adapter, erkannt durch bestehendes cargo test/CI.
Freigegebenes C ergänzt Faktor-/Archiv-/Decrypt-/Cleanup- und Unix-Eltern-sync-Fälle sowie native
Windows-Sharing-Locktests. Freigegebenes D ergänzt bestätigte Kill-/Neustart-/Mehrstufentests.
Keine OS-/Stromausfallgarantie oder produktiver Hook. Zwei ignorierte private Child-Einstiege
werden explizit von Parent-Tests gestartet, nicht als bestandene Skips gezählt. Fristen sind Fehler.
[Native Ausführung und Rücksetzprobe](../security/FAULT_RECOVERY_EVIDENCE.md) erfassen die Testrevision.

[Angriffskatalog und Baseline](../security/ATTACK_TEST_MATRIX.md) trennen Assertions und Ausführung.
Fall-/Test-/CI-Verweise gemeinsam pflegen; Nachweise benötigen Quell-SHA, Plattform/Features und
Run/Job/Attempt. Der Validator arbeitet offline und führt keine gespeicherten Kommandos aus.
Die CI prüft ihn auf vier Plattformen; No-default-Runtime läuft auf Ubuntu latest und Windows latest,
Ubuntu 22.04/ARM64 kompilieren No-default zusätzlich mit Clippy.

```
cargo test --locked --test cli_files            # eine Integrationstest-Datei
cargo test --locked --test cli_files passphrase # Tests, deren Name „passphrase“ enthält
cargo test --locked --lib files::               # Unit-Tests eines Moduls
cargo test --locked --lib fault_                # Envelope/Faktor/Archiv/I/O (#152)
cargo test --locked --lib files_recovery_tests  # Decrypt/Cleanup und spätes Tampering
cargo test --locked --lib crash_                # Parent-Tests starten isolierte Kinder
cargo test --locked --test files_recovery       # normale CLI/Core mit alten Temps
cargo test --locked --test windows_storage_locks # nur natives Windows; 0 auf Linux
cargo test --locked --test crypto_stream_faults # normale STREAM-I/O-Fehler
cargo test --locked --no-default-features --features secret-alloc # ohne REST-API
```

- Integrationstests liegen in `tests/`, nach Präfix gruppiert (`crypto_*`, `files_*`, `cli_*`, …);
  Unit-Tests liegen neben dem Modul als `<modul>_tests.rs`, eingebunden mit einer Zeile
  `#[cfg(test)] mod …;`.
- Tests erzeugen Schlüssel und Passphrasen zur Laufzeit mit kleinen Argon2-Parametern
  (`tests/common/mod.rs`); nie echte Geheimnisse oder verschlüsselte Dateien einchecken.
- Langsamer sind die Known-Answer-Tests (`tests/kat/`, große JSON-Dateien) und alles mit dem echten
  Argon2-Profil. Abhängigkeiten werden auch im Debug-Build optimiert; ein vollständiges
  `cargo test` dauert wenige Minuten.
- CLI-Tests starten das echte Programm (`common::pqkeep`) mit einem temporären Arbeitsordner.

### Snapshots für Compilerfehler

Die Diagnosen mit Stable-Rust unter Ubuntu x86_64 und Windows x86_64 vergleichen, den Plattformen
des verbindlichen CI-Schritts (`ubuntu-latest`, `windows-latest`). Normale Testläufe ignorieren beide
Snapshot-Tests.

```bash
cargo +stable test --locked --test compile_fail_tests -- --ignored
cargo +stable test --locked --no-default-features --features secret-alloc --test compile_fail_tests -- --ignored
cargo +stable test --locked -p pqkeep-platform --all-features --test compile_fail_tests -- --ignored
```

Nach einem Stable-Rust-Upgrade den ersten und dritten Befehl mit `TRYBUILD=overwrite`
unter Ubuntu x86_64 ausführen, um beide Snapshot-Sätze zu aktualisieren. Jede geänderte
`.stderr`-Datei ausdrücklich prüfen: Jeder Testfall muss weiterhin an der vorgesehenen
Trait-Schranke, fehlenden Methode oder Typabweichung scheitern. Sachfremde Fehler ablehnen.
Danach alle drei Befehle ohne `TRYBUILD=overwrite` unter Linux und Windows erneut ausführen. Die
Snapshots erst nach erfolgreichem Vergleich auf beiden übernehmen.

### Die Sandbox (Linux)

Jeder Befehl schränkt sich vor der ersten Eingabe selbst ein (Landlock für Pfade, Seccomp für
Systemaufrufe; [`docs/de/user/SANDBOX.md`](../user/SANDBOX.md)). Typische Fallen:

- **„Permission denied“ bei einem neuen Dateizugriff:** Der Pfad fehlt in der Liste des Befehls.
  In `src/cli/access.rs` ergänzen – nur, was der Befehl wirklich braucht.
- **Prozess endet mit `SIGSYS` (bad system call):** Ein neuer Codepfad oder eine Abhängigkeit nutzt
  einen nicht erlaubten Systemaufruf. Mit `strace -f pqkeep …` finden und im passenden Profil in
  `src/hardening/sandbox/syscalls.rs` ergänzen, mit Begründung als Kommentar.
- `pqkeep --no-sandbox …` trennt Sandbox-Probleme von anderen Fehlern – nur zur Fehlersuche.
- `pqkeep --verbose …` zeigt den Zustand (z. B. `landlock=full seccomp=full`; `partial` bei älteren Kerneln).
- Die Tests `sandbox_cli`, `sandbox_api` und `cli_sandbox` laufen unter Linux mit aktiver Sandbox.

### Grenzen und Konventionen

- Produktionsdateien ≤ 300 Zeilen, Funktionen ≤ 50, Testdateien ≤ 400
  (`scripts/check_limits.sh`). Lieber früh aufteilen als gegen die Grenze kämpfen.
- Kommentare in der Form `// DE: …` / `// EN: …`. Für externe Beiträge genügt Englisch – den Pull
  Request mit „needs translation“ kennzeichnen.
- CLI-Texte: `src/cli/text_de.rs` und `src/cli/text_en.rs` (der Compiler verlangt beide).
- Keine neue Abhängigkeit ohne kurze Begründung (Wartung, Lizenz, Advisories); `deny.toml` lässt
  nur Apache-2.0-kompatible Lizenzen zu.

### Fuzzing

```
cargo +nightly install --locked cargo-fuzz
cd fuzz && cargo +nightly fuzz run pqkf_header -- -max_total_time=60
```

Ziele: `fuzz/fuzz_targets/` (Schlüsseldateien, öffentliche Schlüssel, `.pqkf`-Header v1/v2,
Archivpfade, Stream-Manipulation, Passphrasen, API-Anfragen). Der wöchentliche Workflow `fuzz.yml`
führt alle aus.

### Mutationstests

Mutationstests (`cargo-mutants`, #413) prüfen, ob die Tests des Schutzcodes absichtliche Codeänderungen
bemerken (SPEC Abschnitt 8a Regel 7). Die Bereiche (Paket, Dateien, Plattform, gebaute Testziele) stehen
fest in `scripts/mutants_run.py`; der Workflow `mutants.yml` führt sie wöchentlich (Nacht zu Dienstag,
01:17 UTC) und auf Anforderung aus, aufgeteilt auf parallele Jobs unter Linux x86_64, Linux aarch64 und
Windows. `scripts/mutants_report.py` fasst zusammen: Eine Mutante gilt nur als überlebt, wenn sie auf jeder
Plattform überlebt, auf der ihr Code übersetzt wurde; ist sie irgendwo nicht übersetzbar und nirgends
erkannt, gilt sie als nicht übersetzbar („überlebt“ anderswo heißt dort nur „nicht übersetzt“). Ein
fehlender oder unvollständiger Teil lässt den Lauf scheitern. Das Ergebnis steht als Kommentar im
Sammel-Issue #425.

Plattform-Code wird vor allem von Tests des Haupt-Crates geprüft (Rückstandstests mit Positivkontrolle,
Härtung). Die Bereiche `platform-linux-root`, `platform-windows-root` und `residue-windows-root` mutieren
daher `pqkeep-platform` und führen die genannten `pqkeep`-Tests aus (`--test-package=pqkeep`, ein
Test-Thread). `cargo-mutants` würde den Basislauf nur mit dem mutierten Paket bauen; er wird deshalb
übersprungen, und `mutants_run.py` führt vorher dieselben Tests ohne Mutante aus – eine rote Basis lässt
den Teil scheitern (#425).

```
cargo install --locked cargo-mutants --version 27.1.0
python3 scripts/mutants_run.py main-crypto 0/4 /tmp/mutants-crypto   # ein Teil lokal (Linux)
```

**Lokale Läufe verändern den Checkout.** Das Skript nutzt `--in-place`: Ein abgebrochener Lauf kann eine
Mutation im Arbeitsverzeichnis hinterlassen. Lokal nur in einem Wegwerf-Checkout laufen lassen (z. B.
`git worktree add --detach …`), dort während des Laufs nichts ändern oder committen und danach `git status`
prüfen. Die CI läuft auf Wegwerf-Rechnern.

Jede überlebte Mutante ist entweder eine Testlücke (Test ergänzen, der mit der Mutante scheitert und ohne
sie besteht) oder eine gleichwertige Mutante: Ausschluss in `.cargo/mutants.toml` nur mit schriftlicher
Begründung in #425 und Freigabe des Maintainers. Code unter `tests/` (z. B. den Linux-Rückstandsscanner)
mutiert `cargo-mutants` nicht; dort bleiben Mutationen von Hand.

Eine überlebte Mutante in Code, den die Plattform des Laufs nicht übersetzt (`cfg`-Zweig einer anderen
Plattform), ist weder Testlücke noch gleichwertig: Sie braucht einen Lauf auf einer Plattform, die den Code
übersetzt. Die Hauptcrate-Bereiche laufen deshalb auch unter Windows. Code, den keine unterstützte Plattform
übersetzt, überlebt immer. Solcher Code wird entfernt statt ausgeschlossen: Nicht unterstützte Ziele verweigern
den Bau (#404); der frühere Rückfall in `clear_regs.rs` für andere Architekturen ist seit #428 ein
`compile_error!` (Entscheidung in #425).

### Pull Requests

Klein, ein Thema, englischer Titel. Die CI muss grün sein; Review-Kommentare werden vor dem Merge
geklärt (Squash-Merge). Bei Unsicherheit über den Ansatz zuerst eine Discussion eröffnen oder im
Issue kommentieren.
