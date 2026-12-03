# Contributing

[English](CONTRIBUTING.md) | **Deutsch**

Beiträge sind willkommen – Code, Tests, Dokumentation, Übersetzungen, Reviews und gut
beschriebene Fehlermeldungen. Mit einem Beitrag erklärst du, dass er unter der
[Apache License 2.0](LICENSE) steht und **keinen proprietären Code** enthält. Bitte den
[Verhaltenskodex](CODE_OF_CONDUCT.md) beachten.

### Einstieg

1. Issue aussuchen: [good first issues](https://github.com/SpecterAoD/pqkeep/labels/good%20first%20issue),
   [help wanted](https://github.com/SpecterAoD/pqkeep/labels/help%20wanted) oder die
   [Meilensteine](https://github.com/SpecterAoD/pqkeep/milestones) für den Überblick. Vor dem
   Start kurz im Issue kommentieren, damit nichts doppelt gemacht wird.
2. Bauen und testen (Rust ≥ 1.88; Einzelheiten, gezielte Tests, Sandbox-Fallen und alle CI-Prüfungen:
   [`docs/de/development/DEVELOPMENT.md`](docs/de/development/DEVELOPMENT.md); Fragen: [Discussions](https://github.com/SpecterAoD/pqkeep/discussions)):
   ```
   cargo build --locked
   cargo test --locked
   ```
3. Bei größeren Änderungen zuerst den Ansatz im Issue beschreiben (Dateien, Tests, Risiken) und
   Rückmeldung abwarten. Die Spezifikation ([Deutsch](docs/de/reference/SPEC.md), [Englisch](docs/en/reference/SPEC.md)) ist verbindlich; die
   [Arbeitsregeln für KI-gestützte Entwicklung](CLAUDE.md) gelten für alle.

Wegweiser durch den Code: [`ARCHITECTURE.md`](ARCHITECTURE.de.md).

### Sprachen

Englisch ist die führende Sprache der Dokumentation (`README.md`, `docs/en/`). Deutsche Übersetzungen
(`README.de.md`, `docs/de/`) dürfen nachlaufen; weitere Sprachen sind willkommen (`docs/<Sprache>/` mit
derselben Gliederung wie `docs/en/` und `X.<Sprache>.md` neben den Dateien im Wurzelordner).

- **Für deinen Beitrag genügt Englisch.** Deutsch ist keine Pflicht. Ändert dein Beitrag die englische
  Doku inhaltlich und hinkt die deutsche Fassung hinterher, legt nach dem Merge ein Workflow ein Issue
  „Update German translation: …“ an (Label `needs translation`); du kannst die Übersetzung auch im
  selben Pull Request anpassen. Für Änderungen ohne Übersetzungsbedarf (Tippfehler, Links) die Zeile
  `Translation: not needed` in die Commit-Nachricht schreiben.
- **Übersetzungen sind als eigene Beiträge willkommen** – ein neuer Sprachordner oder Verbesserungen
  bestehender Übersetzungen (Issues mit `needs translation`; es gibt eine Issue-Vorlage).
- Code-Kommentare und CLI-Hilfetexte bleiben zweisprachig. CLI-Meldungen stehen in
  `src/cli/text_de.rs` und `src/cli/text_en.rs`; der Compiler verlangt beide. Wer nur Englisch
  schreibt, trägt den englischen Text in beide Dateien ein und erwähnt das im Pull Request.
- Titel von Issues und Pull Requests auf Englisch; Beschreibung auf Englisch, Deutsch oder beidem.
- Bezeichner im Code auf Englisch.

### Regeln

- Ein Pull Request pro Thema, kleine Commits; bitte signieren (`git commit -S`). Pull Requests
  werden per Squash übernommen, `main` bleibt dadurch immer signiert.
- Dateilimits: Produktion ≤ 300 Zeilen, Funktionen ≤ 50, Tests ≤ 400; Tests in eigenen Dateien
  (`tests/` oder `*_tests.rs`).
- `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` (mit und ohne
  `--no-default-features --features secret-alloc`), `cargo test --locked`, `scripts/check_limits.sh` und
  `cargo deny check` müssen grün sein; die CI prüft alles.
- Kein `unsafe`, kein `unwrap()`/`expect()` im Produktionscode.
- **Testpflicht:** Neue oder geänderte Funktionen kommen mit Tests im selben Pull Request –
  Erfolgsfälle sowie Negativ- und Grenzfälle (Definition of Done: [`docs/de/reference/SPEC.md`](docs/de/reference/SPEC.md), Abschnitt 8).
- Niemals Geheimnisse, Schlüssel oder Container-Dateien einchecken; Tests erzeugen sie zur
  Laufzeit (fest nur veröffentlichte Testvektoren und Fuzz-Startwerte, siehe SPEC Abschnitt 8a Regel 10).
- Neue Abhängigkeiten begründen (Wartung, Lizenz, Advisories).
- Entwicklungsregeln für Sicherheit (unterstützte Plattformen, gleicher Schutz unter Linux und Windows,
  fail-closed, Funde per Test bestätigt, Code-Behebung rot → grün, Mutationstests, Review-Regeln, Nachweis-Matrix): [`docs/de/reference/SPEC.md`](docs/de/reference/SPEC.md), Abschnitt 8a.
- Sicherheitslücken nicht öffentlich melden, siehe [`SECURITY.md`](SECURITY.de.md).

### KI-Unterstützung

PQKeep selbst wird mit einem KI-Assistenten (Claude von Anthropic) nach Vorgabe des Maintainers
entwickelt; solche Commits tragen einen `Co-Authored-By`-Vermerk. Mit KI-Werkzeugen erstellte
Beiträge sind unter denselben Regeln willkommen: Du verantwortest jede eingereichte Zeile, hast sie
geprüft und getestet und erwähnst die Unterstützung im Pull Request.
