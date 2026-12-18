# Angriffstest-Matrix und Baseline

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/security/ATTACK_TEST_MATRIX.md) | **Deutsch**

### Umfang und Freigabe

Issue [#151](https://github.com/SpecterAoD/pqkeep/issues/151), QA-1. Der Maintainer hat den Plan mit
13 Dateien am 16.11.2026 vor Umsetzung freigegeben: versionierter Katalog und Ausführungsnachweise,
Offline-Validator, zwei Replay-Verhaltenstests, bestehende CI und zweisprachige Dokumentation.
Keine Änderung von Produktivcode, Kryptografie, Formaten oder Abhängigkeiten. Der separate
[Roadmap-Draft #247](https://github.com/SpecterAoD/pqkeep/pull/247) bleibt eigenständig.

Der Katalog erfasst vorhandene Assertions und fehlende Nachweise; er bescheinigt keine vollständige
Angriffsabwehr. [v2-Katalog](../reference/V2_TESTS.md), [Bedrohungsmodell](../reference/THREAT_MODEL.md) und
[CI-Regeln](CI_SECURITY.md) werden wiederverwendet. #147–#150 bleiben offene Härtung.
#152 übernimmt deterministische Fault-/Crash-/Recovery-Injektion, #153 Parser-/IPC-/Permissions-
Fuzzing und Sanitizer-Ausbau, #154 reproduzierbare Builds, unabhängigen Audit und Release-Gate.
Freigegebenes #152-A–E finalisiert 1.1.0: 59 Fälle; zwölf neue begrenzte Fälle sind nativ belegt.
1.2.0 ergänzt QA1-FMT-010 (#44, Absender-Signatur in `.pqkf`, Format v3): 60 Fälle; der
CI-Nachweis folgt mit dem nächsten Baseline-Lauf.
1.3.0 ergänzt QA1-FMT-011 (#316/#83, Kern Format v4/Strom): 61 Fälle; CI-Nachweis folgt ebenso.
1.4.0 ergänzt QA1-FMT-012 (#316, Füllung nach PADMÉ): 62 Fälle; CI-Nachweis folgt ebenso.
1.5.0 ergänzt QA1-FMT-013 (#316/#340, anonyme Empfänger, experimentell, teilweise): 63 Fälle.
1.6.0 ergänzt QA1-FMT-014 (#316, verborgener Absender): 64 Fälle.
1.7.0 ergänzt QA1-FMT-015 (#335, Integritätsmatrix der Container); QA1-FMT-003 abgedeckt, QA1-REC-003 teilweise (Kill-Test, Grenze L1 → #338): 65 Fälle.
1.8.0: QA1-FS-008 teilweise (#338, deterministische Race-Tests; Lücken nachgestellt, Behebung in PR 2–4): 65 Fälle.
1.9.0: QA1-FS-008 – Linux behoben (GHSA-9vh5-2vch-2r68, handlebasierte Ausgabe); Windows und Quellen offen: 65 Fälle.
1.10.0: QA1-REC-003 – Linux: Datei-/Stromziele namenlos (O_TMPFILE), kein Rest nach Kill: 65 Fälle.
1.11.0: QA1-FS-008 – auch Windows behoben (GHSA-9vh5-2vch-2r68, handlebasierte Ausgabe); Quellen offen: 65 Fälle.
1.12.0: QA1-FS-008 abgedeckt – auch Quellen race-sicher (#338 PR 4): 65 Fälle.
1.13.0: QA1-REC-003 – benannte Reste beim nächsten Lauf erkannt, nur nach Rückfrage entfernt (#338 PR 5): 65 Fälle.
2.0.0 (#405 A1): Schema 2 ergänzt Schutzaussagen, Funde und Kann-scheitern-Belege. Die bisher
43 abgedeckten Fälle sind bis zu einer Negativkontrolle oder Mutation mit Laufnachweis teilweise.
QA1-FS-008 nennt zusätzlich die bestätigten Rennen aus #338. Historische Baseline-Erfolge werten
Fälle unter Schema 2 nicht automatisch zu `covered` auf.
2.1.0 (#404, #428): erste Schutzaussage QA1-CLAIM-001 – die Registerlöschung verweigert auf nicht
unterstützten Architekturen den Bau, wenn das Modul gebaut wird (riscv64-Test `tests/test_unsupported_arch.py`,
Negativkontrolle belegt); Status `partial`, **unbelegt**, bis ein Mutationsergebnis vorliegt (SPEC 8a Regel 7).
[Ausführungsnachweise](FAULT_RECOVERY_EVIDENCE.md) verknüpfen Quelle/CI; breite Altlücken bleiben offen.

### Dateien, Status und Ausführung

[attack-matrix.json](../../en/security/attack-matrix.json) ist die einzige Fallquelle, anfangs 47 Fälle;
[attack-baseline.json](../../en/security/attack-baseline.json) enthält separat versionierte Ausführungsnachweise.
Vom Repository-Root `python3 scripts/check_attack_matrix.py --summary` für eine DE/EN-Tabelle
aufrufen, ohne `--summary` nur zur Prüfung. Validator-Tests:
`python3 -m unittest discover -s tests -p 'test_attack_matrix.py' -v`.
`python3 scripts/evidence_matrix.py --check` prüft die erzeugte [Nachweis-Sicht](EVIDENCE_MATRIX.md).
`python3 scripts/run_expected_failures.py` führt alle passenden erwarteten Fehlschläge aus.

| Teststatus | Bedeutung |
|---|---|
| `covered` | Automatische Assertions und Kann-scheitern-Laufnachweis decken den eng beschriebenen Fall ab |
| `partial` | Varianten, Voraussetzungen oder Nachweise fehlen teilweise |
| `missing` | Kein dedizierter Test/Nachweis, auch bei nicht angebotener Schutzgarantie |
| `manual` | Kontrollierte manuelle Prüfung nötig; Dokumentation führt sie nicht aus |
| `not-applicable` | Mechanismus/Komponente betrifft diese Plattform bzw. das aktuelle Produkt nicht; Begründung zwingend |

`implementation_state` unterscheidet unabhängig `implemented`, `documented-only`,
`not-implemented`, `not-applicable`; `automation` unterscheidet `automated`, `automatable`,
`manual`, `not-applicable`. Beides belegt keine erfolgreiche Ausführung. In der Baseline stehen
`passed`, `failed`, `skipped`, `not-run`, `unknown`. Dokumentation, Kompilierung und grüne Elternjobs
sind keine bestandenen Sicherheitsassertions. Leere Nachweisverweise bedeuten keine erfasste Ausführung.

### Datenvertrag, Version 2

Beide Dokumente verlangen Integer `schema_version: 2`; unbekannte Felder und doppelte JSON-Schlüssel
scheitern. Matrix: SemVer `matrix_version`, volle `reviewed_source_commit`-SHA, `cases`.
Baseline: eigene SemVer `baseline_version`, passende `matrix_version`, `evidence`.

Die Fallfelder aus der englischen Tabelle gelten identisch: stabile ID `QA1-<Bereich>-NNN`, Kategorie,
Komponentendateien; `scenario`, `expected_behavior`, `boundary`, `preconditions` mit nichtleeren,
gleichwertigen DE/EN-Texten; unabhängige Implementierungs-/Abdeckungs-/Automationszustände;
OS/Architektur-/Featurebedingungen; konkrete Testpfade/Symbole; Workflow-/Job-/Runner-/Gatezuordnung;
P1–P3, Issues, v2-IDs und Nachweisverweise; offene Variante und nächster Nachweis; Stilllegung/Ersatz.
`gap`/`next_evidence` sind nur bei covered null. `retired` erhält alte IDs; Ersatz muss existieren.
Pflichtfeld `kind` ist `attack`, `claim` oder `finding`; neue IDs heißen `QA1-CLAIM-NNN` bzw.
`QA1-FIND-NNN`. Nur Claims haben `claim_sources`: nichtleere Liste aus `{type, ref}` mit Typ
`doc` (`docs/...#Anker`), `issue` (`#123`) oder `advisory` (`GHSA-...`). Jeder Fall hat die Liste
`can_fail_evidence` mit `{type: mutation|negative-control, ref, run}`. `covered` verlangt einen
vorhandenen automatischen Test und mindestens einen solchen Laufbeleg; nur `covered` ist im Sinne
von SPEC 8a Regel 9 *verifiziert*. Alle anderen Status bleiben ungeprüft.
Ein aktiver Fund braucht ein Issue und einen vorhandenen Integrationstest mit Stufe `expected-failure`
und `expected_message`. Stillgelegte Funde behalten ID und Historie, haben aber keinen aktiven
Fehlschlagtest und werden vom Runner übersprungen. Funde dürfen nicht das ununterstützte Windows ARM64
betreffen. Der Runner startet jeden aktiven Nachstelltest einzeln mit `cargo test --locked --test <Ziel>
<Symbol> -- --ignored --exact`. Erfolgreiche, fehlende oder anders scheiternde Tests lassen CI
fehlschlagen; die erwartete Meldung muss in der ersten Zeile der Panic-Meldung oder der
Rückgabefehler-Zeile genau dieses Tests stehen. Jede genannte
Feature-Konfiguration läuft einzeln: `default`, `no-default`
(`--no-default-features --features secret-alloc`) und `api` (`--no-default-features --features
api,secret-alloc`). Nachstelltests für Sicherheitslücken erscheinen erst mit der Behebung (#405).
Die zweisprachige erzeugte Nachweis-Sicht zeigt nur `claim` und `finding`; Lebenszyklus und Ersatz
stehen getrennt vom Abdeckungsstatus. A1 enthält noch keine Fälle dieser Arten.

Testarten: `rust-integration`, `rust-unit`, `doctest`, `python`, `fuzz`, `manual`.
Test- und CI-Verweise unterscheiden `existing`/`planned`; Testverweise zusätzlich
`expected-failure`. Geplante Verweise belegen weder covered
noch passed. Der Validator prüft Dateipfade und Symbolpräsenz, keinen Sprachparser, kompilierte
Attribute, Aussagekraft von Assertions oder Wahrheit eines CI-Ergebnisses. Kein Import referenzierter
Dateien, kein Ausführen gespeicherter Kommandos und kein Netz. Absolute/Traversal-Pfade und aus dem
Repository führende Symlinks scheitern. Workflowprüfung erkennt die vorhandene eingerückte Jobform;
actionlint und bestehende Workflow-Regeln bleiben zuständig. `required-except-arm64` bezeichnet die
drei bestehenden Pflicht-Runnerchecks plus optionales natives ARM64; keine Regel wird geändert.

Jeder Nachweis nennt ID, Quell-SHA, UTC-Beobachtungszeit, Quelle local/ci, Ergebnis, Plattform,
Runner, Features, beobachtete Umgebung, konkrete Fälle/Testverweise und DE/EN-Grenzen. CI verlangt
positive Run-/Job-/Attempt-IDs und passende URL; lokal sind CI-IDs/URL null. Nicht beobachtete Kernel-,
Seiten- oder Toolchainwerte bleiben unknown. Verweise sind wechselseitig; ein Teilnachweis schließt
fehlende Varianten nicht. Historische Läufe gelten nicht als aktuelle Ausführung.

### Pflege und Reproduktion

IDs nie wiederverwenden. Neue Fälle erhöhen MINOR, Text-/Verweiskorrekturen ohne geänderte Erwartung
PATCH, inkompatibler Vertrag oder geänderte Sicherheitssemantik MAJOR mit Review. Baseline hat eigene
Version und bindet die Matrixversion. Stillgelegte Fälle mit Grund/Ersatz erhalten; Git bewahrt alte
Stände. Versionsanhebung und historische ID-Kontinuität im PR prüfen; ein Offline-Validator kann das
nicht aus einem flachen Checkout erschließen.

Nur tatsächliche Ausführung mit SHA, Plattform/Features, UTC-Beobachtungszeit, Run/Job/Attempt und
Assertion-Scope eintragen. Verlorene Logs als unknown kennzeichnen; Erfolg nicht rekonstruieren.
Bereinigte Auszüge/Hashes bei Bedarf außerhalb Git sichern; keine erzeugten Schlüssel, Archive,
rohen Korpora oder Secret-Logs einchecken. Ein reiner Berichtscommit darf auf den geprüften Commit
folgen: beide Stände nachvollziehen und relevante Code-/Test-/Workflowpfade auf Gleichheit prüfen.

Die Befehle der [englischen Fassung](../../en/security/ATTACK_TEST_MATRIX.md) gelten unverändert; vollständige lokale Checks siehe
[DEVELOPMENT.md](../development/DEVELOPMENT.md). Neue Tests verwenden bestehende Helfer, Laufzeit-Schlüssel und
kleine synthetische Dateien. Linux-Sandbox-Nachweise benötigen Kernel-/Landlock-Fähigkeiten und
Prüfung bedingter Auslassungen; Helper kapseln Ausgabe teils auch mit `--nocapture`. Keine Schutzmaßnahmen
für Tests abschalten.

### Baseline und Plattformgrenzen

B1: [main-CI 43879233746](https://github.com/SpecterAoD/pqkeep/actions/runs/43879233746),
`4e34468d5dafacdaed994b9e29def2afa53be72a`. Gesichtet: 524 Rust-Tests Ubuntu latest x86_64,
524 natives Ubuntu 22.04 ARM64, 460 Windows x86_64, einschließlich Doctests/Probe-Einstiegen.
Null ignored zählt weder cfg-Ausnahmen noch interne Rücksprünge. Nur sichtbare Tests referenzieren;
keine aktive Landlock-Abwehr oder gescheitertes Locking aus dem grünen Elternjob ableiten.
Windows-Prozesshärtung meldet unsupported; Linux-only ist kein Windows-Nachweis.

B2: [Fuzz-Lauf 43667929295](https://github.com/SpecterAoD/pqkeep/actions/runs/43667929295) auf
`a52353d062db29ae9d56721a65e9d99ffad1499f`, acht grüne Jobs, zwei detaillierte Nachweise
(v2-Header, Stream-Tamper). Relevante Quell-/Fuzz-/Lock-/Konfigurationspfade zwischen B2 und B1
unverändert; dennoch historischer Lauf. Feste Nightly, Seed und begrenzte Zeit/RSS/Eingabelänge
beschreiben die Kampagne, garantieren keine identischen Durchläufe auf anderer Hardware.

`ci.yml:test` prüft Katalog, erzeugte Sicht und Python-Tests und führt erwartete Fehlschläge auf
vier nativen Runnern aus. Deren Liste ist in A1 leer. Default-Rust läuft auf Ubuntu
latest, Ubuntu 22.04, Ubuntu 22.04 ARM64 und Windows latest. No-default-Runtime zusätzlich je einmal
Ubuntu latest und Windows latest; Ubuntu 22.04/ARM64 behalten No-default-Clippy. Kein neuer Workflow;
der erwartete Fehlschlag ist ein neuer Pflichtschritt im bestehenden Testjob. Fuzz-Auslöser/Budgets
unverändert; Katalogänderung allein startet kein Fuzzing.

Grenzen in jedem Fall: gültiges Replay wird akzeptiert, kein Frischeregister/globaler Versionsboden.
Versionsumschreiben, schwache KDF und Slot-Manipulation werden im konkreten Testscope abgewiesen.
Alte Kopien bleiben nach Empfängerwechsel lesbar. Windows ohne gleichwertige Sandbox (#130); Zugriffslisten gelesener
Geheimdateien werden seit #129 geprüft; WER-Sperre nicht garantiert. Sperren zwingend (siehe LOCKED_SECRETS.md); Zeroize mit Compiler-/OS-Grenzen; Abort ohne Drop. Normales Cleanup
beweist keine SIGKILL-/OOM-/Stromausfall-Recovery. Source-/Publish-/FAT-Rennen dokumentiert.
STREAM-Puffer begrenzt, Gesamtprozess mit Source-/Pfadlisten und Argon2 nicht konstant im Speicher.
ARM64 nur 4-KiB-Seiten belegt; 64 KiB benötigt Sonderprüfung. Windows ARM64 kein aktuelles CI-/Releaseziel.
64-KiB-Header-Fuzzinput erreicht nicht jeden zulässigen Header. Der Katalog führt diese Grenzen offen.

### Rückweg

**Umsetzungsnachweise (16.11.2026):** [CI 43947063245](https://github.com/SpecterAoD/pqkeep/actions/runs/43947063245)
mit zehn grünen Jobs auf Checkout `c817c4464fc668238394231ca97028e3cba42019`, bytegleich zum
signierten Branch `e735edb83559214c85d5de491f267a4a659f93fe` vor diesem Berichtsupdate.
Linux Default je 526 Tests; No-default Ubuntu latest 491; Windows 462/429.
25 Validator-Tests bestanden; Windows überspringt die Unix-Symlink-Probe. Zusätzliche No-default-
Schritte: 96 s Linux, 148 s Windows; Katalogschritte <1 s Linux, 4 s Windows.
Lokal alle Checks bestanden, einschließlich beider Rust-Featuresuiten und 105 Python-Tests ohne
Auslassungen. Praktische Rücknahme der zwei Implementierungscommits im eigenen Arbeitsbaum ergibt
exakt die dokumentierte Basis; fmt/Limits/Smoke sowie erneutes Prüfen/Entschlüsseln bestanden,
erzeugte Schlüssel-/Archivhashes unverändert. Keine Produktivdaten, kein Merge/Deployment.
Baseline 1.0.1 verknüpft konkrete neue Assertions; folgender Berichtscommit ohne Code-/Test-/CI-Änderung.

Isolierten Implementierungs-PR über signierten, geprüften Revert-PR zurücknehmen, Referenzen und CI
prüfen, insbesondere bei späteren abhängigen Änderungen. Keine Schlüssel-/Archivmigration.
Praktische Probe vor Merge: eigener temporärer Arbeitsbaum, nur #151 zurücknehmen, Baum gegen
Basis vergleichen, vorhandene Checks/Smoke-Tests ausführen und erzeugte Schlüssel-/Archivhashes
vor/nach vergleichen. Nutzerarbeit/Nachweise erhalten; kein Force-Push, keine Abschaltung von
Schutzregeln, kein Merge ohne Freigabe.
