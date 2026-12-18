# Testkatalog v2

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/reference/V2_TESTS.md) | **Deutsch**

Übergreifende Angriffs-/Plattformnachweise und offene Grenzen: [QA-Matrix](../security/ATTACK_TEST_MATRIX.md).
Die V/C/U-IDs bleiben hier maßgeblich; kein dokumentierter Fall gilt allein deshalb als ausgeführt.

Zu [V2_DRAFT.md](V2_DRAFT.md). `reference` = ausführbare Python-Referenz in `tests/test_v2_*.py`
(läuft in der CI auf Linux und Windows); `core` = im Rust-Core umgesetzt und in `tests/*.rs` geprüft
oder – bei den U-Fällen – über die Kommandozeile; `planned` = **noch nicht umgesetzt**, gehört zum genannten Folge-Issue. Referenztests prüfen Kodierung und Regeln, nicht die Sicherheit einer Rust-Umsetzung.

| ID | Fall | Soll | Phase | Status |
|---|---|---|---|---|
| V01 | Zugänge: Passphrase mit/ohne Faktor, Empfänger 512/768/1024, ungültige Werte | exakte Bytes, Ablehnung | #39 | reference |
| V02 | Header M mit einem Zugang | exakte Bytes | #39 | reference |
| V03 | 0 Zugänge, 2× Passphrase, Passphrase nicht zuerst, unsortiert, doppelt, Typ 3/4/unbekannt | Ablehnung | #39 | reference |
| V04 | 64/65 Empfänger, Headergrenze 256 KiB inklusive, Hüllenzahl falsch | Grenze inklusive, sonst Ablehnung | #39 | reference |
| V05 | Hüllen-AAD: Index, Domäne, jedes Byte von M | jeweils andere AAD | #39 | reference |
| V06 | Strom-AAD: jedes Byte jeder Hülle | jeweils andere AAD | #39 | reference |
| V07 | HKDF-SHA3-256 Passphrase (file/key × Faktor 0/1) und Empfänger | unabhängige Sollwerte | #39 | reference |
| V08 | Argon2-AD ≤ 32 Byte, Domänen getrennt von v1, alle Info-Werte verschieden | erfüllt | #39 | reference |
| V09 | Faktordatei 0/31/32/33/4096 Byte | nur genau 32 | #39 | reference |
| V10 | Katalog eindeutig, jede `reference`-Zeile hat einen Test, Links gültig | erfüllt | #39 | reference |
| C01 | Argon2id mit Secret F und AD, echte Mindestparameter | unabhängiger Vektor (argon2pure) + RFC 9106 | #40 | core |
| C02 | Hüllen und Inhalt: AES-256-GCM-Vektoren inkl. AAD | unabhängige Vektoren, nicht nur Rundlauf | #40 | core |
| C03 | Faktordatei fehlt/falsch/zu groß/Link/Gerät/zu offene Rechte (D4) | Fehler vor Argon2id, nie neu erzeugt | #40 | core |
| C04 | jedes Header-/Hüllen-/Strom-Byte verändert, Zugang entfernt/vertauscht | Öffnen scheitert, keine Ausgabe | #40/#46 | core |
| C05 | Kürzen an jeder Headerposition, Längen bis u32::MAX, 256-KiB-Budget | begrenzter Parser, keine Panik | #40/#46 | core |
| C06 | v1↔v2-Matrix, Downgrade-Versuche, D3 (v1 wenn möglich) | wie Kompatibilitätstabelle | #40 | core |
| C07 | Schlüsseldatei v2: alle Algorithmen, falscher Faktor, jedes Feld verändert, Version umgeschrieben | Seed unverändert, unabhängiger Vektor, Öffnen scheitert | #40 | core |
| C08 | 1/2/64 Empfänger gemischter KEM-Stufen, eigener Schlüssel fehlt | jeder öffnet, klare Meldung | #46 | core |
| C09 | Fuzzing JSON-/Binärparser v2 | keine Panik, begrenzter Speicher | #40/#46 | core |
| U01 | CLI: `--factor-file`, Faktordatei erzeugen (`pqkeep factor`), `--to` mehrfach, DE/EN-Hilfe | eindeutige Bedienung | #41/#47 | core |
| U02 | Sandbox: Faktordatei lesbar, sonst nichts zusätzlich | Landlock-Freigaben minimal | #41 | core |
| U03 | Geheimnisse nicht in argv/Umgebung/Logs, API lehnt v2-Optionen ab | keine Offenlegung | #41 | core |

## Ausführung

```sh
python3 -m unittest discover -s tests -p 'test_v2_*.py' -v
```

V07-Sollwerte wurden unabhängig mit `cryptography` 41.0.7 berechnet; die Tests nutzen nur die
Standardbibliothek. C01: Sollwerte in `tests/kat/v2_argon2id.json`, einmalig erzeugt mit
`scripts/v2_argon2_vectors.py` (`argon2pure`, nicht Teil der CI); geprüft in `tests/crypto_v2_kat.rs`,
die HKDF-Schritte zusätzlich in `src/crypto/v2_tests.rs`. C02: unabhängige Hülle in
`tests/crypto_v2_kat.rs` und eine ganze, ohne den Rust-Code gebaute v2-Datei (`tests/kat/v2_content.json`
aus `scripts/v2_content_vector.py`, Python `cryptography`), die `tests/files_v2_kat.rs` öffnen muss. C03:
`tests/crypto_factor.rs`. C04: `tests/files_v2_tamper.rs`; C06 und C08: `tests/files_v2_roundtrip.rs`
(Ver-/Entschlüsseln im Core, noch ohne CLI). C07 und C06 für die Schlüsseldatei: `tests/envelope_v2.rs` sowie eine ohne den Rust-Code gebaute
`*.key.json` v2 (`tests/kat/v2_keyfile.json` aus `scripts/v2_keyfile_vector.py`), die `tests/envelope_v2_kat.rs` entsperren und bytegleich wieder
ausgeben muss; Header und AAD zusätzlich in der Python-Referenz (`test_C07_…`). Dass die veröffentlichten v1-Leser v2 ablehnen, ist nicht
automatisch geprüft (siehe V2_DRAFT.md: Meldung „ungültiges JSON“). Der Header (V01–V06) ist im Rust-Core bytegenau nachgebaut
(`tests/files_v2_header.rs`, gemeinsame Sollwerte mit `test_V02_shared_digests`); C05:
`tests/files_v2_header_limits.rs`. C09: Fuzz-Ziele `pqkf_header_v2` (Binärparser) und `keyfile_parse` (JSON, Version 1 und 2) in der CI, dazu
ein fester Durchlauf (jede Kürzung, Einzelbyte-Änderungen) in `tests/envelope_v2_kat.rs`. Keine echten Geheimnisse im Repository; der C02-Vektor enthält
wie der C07-Vektor nur öffentliche Testbytes. U01 (Teil Faktordatei: `pqkeep factor`, `--factor-file`, Meldungen, Hilfe DE/EN), U02 und U03:
`tests/cli_factor.rs`; U02 zusätzlich die Freigabeliste selbst in `src/cli/access_tests.rs`; U03 zusätzlich `tests/api_generate.rs` (die API lehnt
unbekannte Felder wie `factor_file` ab). Menü, geführter Ablauf und Kontextmenü (U01): welche Fragen gestellt und welche Argumente
weitergegeben werden, prüfen `src/cli/factor_ui_tests.rs`, `src/cli/guide/keygen_tests.rs` und `src/cli/guide/mod_tests.rs`; die Fenster
selbst werden von Hand geprüft. U01 (Teil `--to` mehrfach, #47: 2 und 64 Empfänger, fremder Schlüssel, Doppel, 65, falscher
Schlüsseltyp, v1 bei einem Empfänger, `--with-passphrase` mit Faktordatei, `--each`, Hilfe DE/EN): `tests/cli_recipients.rs`,
dazu `src/cli/recipients_tests.rs` und die Sandbox-Freigaben in `src/cli/access_tests.rs`; Menü und Kontextmenü: Sammelschleife in
`src/cli/recipients_ui_tests.rs`, Fenster mit zwei Empfängern in `tests/cli_context_dialog.rs`.
