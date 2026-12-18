# Container-Integrität

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/security/CONTAINER_INTEGRITY_AUDIT.md) | **Deutsch**


**Stand:** 27.11.2026, Quelle `main` nach #353. **Art:** Audit (Code-Lesen) und Abgleich mit
vorhandenen Tests; keine Produktänderung. **Ergebnis:** kein ausnutzbarer Befund; Testlücken
G1–G7 werden in einem zweiten PR geschlossen, Grenzen L1–L3 bleiben dokumentiert.

## Umfang

Alle produktiven Lesepfade für `.pqkf`: `decrypt` (Datei, Ordner, Strom), `decrypt
--original-name` (`files::decrypt_original`), `check`, `list` und `inspect` – über alle Formate:
v1, v2 (mehrere Zugänge, Faktordatei), v3 (sichtbare Absender-Signatur), v4 (Strom, Füllung `PAD`,
anonyme Empfänger `ANON` – experimentell, verborgener Absender `HIDDEN_SENDER`). Nicht Teil:
Datei-Races beim Öffnen und Veröffentlichen (#338), Ressourcengrenzen und Fuzzing (#153),
Geheimnis-Lebensdauer im Speicher (#147).

## Bausteine und Belege

| Eigenschaft | Umsetzung (Code) | Beleg (Tests, Matrix) |
|---|---|---|
| Frischer Dateischlüssel je Datei | `aead::generate_key()` je Aufruf in `files/encrypt.rs` (`write_archive`, auch je Quelle bei `--each`) und `files/stream_v4.rs` | `crypto_stream::same_input_gives_different_ciphertext_with_new_key` (nur Ebene STREAM) → **G4** |
| Eindeutige Nonce | `crypto/stream.rs`: 7 Byte Zufallspräfix je Datei ‖ Zähler u32 (big endian) ‖ Kennung „letzter Block“; Zähler nur über `checked_add` | `crypto_stream::wrong_key_prefix_or_aad`; Grenze nur Code → **G7** |
| Zählergrenze | Nach Block 2^32 − 1 bricht `advance` mit `Error::Crypto` ab (Ver- wie Entschlüsseln), nie Wiederholung; Obergrenze ≈ 256 TiB | nur Code-Lesen (**G7**) |
| Hüllen der Zugänge | v1/v2: je Zugang zufällige 96-Bit-Nonce unter einmaligem KEK (Salz bzw. KEM-Chiffrat je Datei); v4 eigene Domäne `PQKeep/file/v4\0`; anonyme Zugänge eigener HKDF-Info | `files_v2_tamper::c04_*`, `files_anonymous`, QA1-FMT-004/-013 |
| Header als AAD | Strom-AAD = SHA3-256 des **neu kodierten** Headers (`FileHeader::stream_aad`, `HeaderV2::stream_aad`); daher muss der Parser kanonisch sein | v2: Fuzzer `pqkf_header_v2` verlangt `encode == gelesene Bytes`; v1: Fuzzer `pqkf_header` prüft nur erneutes Kodieren → **G1**; Byte-Kippen v1/v2 in `files_tamper_keys`, `files_v2_tamper` (teils Stichproben, QA1-FMT-003) → **G2** |
| Schlüsselbindung | v3 `commit` im Absenderblock, v4 `commit` in jedem Header, geprüft vor dem Strom (`check_commit`, `check_commit_v4`) | `files_signed`, `files_stream_v4`, QA1-FMT-010/-011 |
| Abschluss | STREAM: letzter Block mit Kennung 1, Leser erkennt ihn per Vorauslesen (`stream_io::refill`), Datei mit exakter Blockvielfacher-Länge endet mit leerem letzten Block; Archiv: Ende-Eintrag mit Eintragszahl, danach nichts (`DecryptReader::finish`); v4: Trailer `U64 ‖ U64 ‖ PQKFEND\0`, Füllung nur Nullbytes, kanonische Länge, ggf. Absenderblock | `crypto_stream::{truncated_and_appended, exact_multiple_cannot_be_cut_at_boundary, swapped_and_removed_chunks}`, `tail_v4_tests`, QA1-REC-001 |
| Prüfsumme je Datei im Archiv | SHA3-256 je Eintrag (`ArchiveReader::copy_file`), zusätzlich zur AEAD | QA1-REC-001 |
| Veröffentlichung erst nach voller Prüfung | Datei: `write_file` → Archivende, `finish`, Signatur (`verify`) → `TempOutput::publish`; Ordner: `fill_dir` → `finish` → `verify` → `publish`; Strom: `copy_payload` (Trailer, ggf. verborgener Absender) → kürzen → `verify` → `publish`; Originalname: gleiche Funktionen, dann `publish_child` | QA1-REC-007/-008/-012, `files_output`, `files_original` |
| Keine Ausgabe bei Fehler | `TempOutput` entfernt bei `Drop` nur die eigene Temporärausgabe (`.name.tmp-…`, Linux 0600); das Ziel erscheint nie | QA1-REC-008/-009/-010 |
| `check`/`list` | `scan::read` liest vollständig wie `decrypt` (Archivende, Trailer, Signatur); `list` gibt Einträge nur nach Erfolg zurück | `files_check`, `files_list`, QA1-REC-004 |
| Signatur v3 / verborgener Absender | v3: Hash über Header ‖ Chiffrat, Signatur am Dateiende, Prüfung vor dem Veröffentlichen; v4 verborgen: Hash über Klartext in gesperrtem Speicher, Prüfung im Trailer vor dem Veröffentlichen | `files_signed`, `files_hidden_sender`, QA1-FMT-010/-014 |

## Matrix Format × Pfad

✔ = Schutz im Code und Test vorhanden; ◐ = Schutz im Code, Test lückenhaft (Lücke in Klammern);
— = Pfad gibt es für dieses Format nicht.

| Format | decrypt Datei/Ordner | decrypt Strom | --original-name | check | list |
|---|---|---|---|---|---|
| v1 | ✔ (G1) | — | ✔ | ✔ | ✔ |
| v2 | ✔ | — | ✔ | ✔ | ✔ |
| v3 | ◐ (G2, G3) | — | ◐ (G2) | ✔ | ◐ (G2) |
| v4 Datei/Ordner (PAD/ANON/HIDDEN) | ◐ (G2, G3, G5) | — | ◐ (G2) | ✔ | ◐ (G2) |
| v4 Strom (auch PAD/HIDDEN) | — | ◐ (G3, G5) | abgewiesen ✔ | ✔ | nur Bytes ✔ |

Alle Pfade: Abbruch durch Kill (G6), Frische (G4), Zählergrenze (G7).

## Lücken und Stand

Stand nach PR 2 (#335): **G1–G6 geschlossen, ohne Befund** – alle Varianten werden abgewiesen, nie
eine Ausgabe. Belege: `fuzz/fuzz_targets/pqkf_header.rs` (G1, verlangt `encode == gelesene Bytes`;
lokal 5,8 Mio. Läufe mit echten v1-Headern als Startdaten), `tests/integrity_headers.rs` (G2, jedes
Header-Byte aller acht Formatvarianten mit `decrypt`, reihum `check`/`list`/`--original-name`),
`tests/integrity_chunks.rs` (G3, G4), `src/files/recovery_v4_tests.rs` (G5),
`tests/integrity_kill.rs` (G6, Linux). Offen: **G7** (nach #147). Angriffsmatrix 1.7.0:
QA1-FMT-003 abgedeckt, QA1-REC-003 teilweise (Grenze L1), neu QA1-FMT-015.

- **G1** v1-Header-Fuzzer prüft nur, dass erneutes Kodieren stabil ist, nicht `encode == gelesene
  Bytes` wie bei v2. Da die AAD aus dem neu kodierten Header entsteht, soll auch v1 strikt
  kanonisch belegt sein (Fuzz-Ziel und Test).
- **G2** Jedes Header-Byte kippen ist für v1 (`check`) belegt, für v2 teils Stichproben, für v3/v4
  nicht vollständig – und nicht für alle Pfade (`decrypt`, `check`, `list`, `--original-name`).
- **G3** Blöcke tauschen, doppeln, entfernen und an jeder Blockgrenze abschneiden ist nur auf
  Ebene STREAM getestet; auf Dateiebene fehlen Archiv und Strom mit Füllung bzw. verborgenem
  Absender, Abschneiden **im** Trailer und ein Block aus einer zweiten Datei.
- **G4** Frische nur auf Ebene STREAM: zweimal dieselbe Quelle soll auch auf Dateiebene anderen
  Präfix, andere Schlüsselbindung und anderes Chiffrat ergeben (v1–v4).
- **G5** Fehlerpläne beim Entschlüsseln (QA1-REC-008) decken v1/v2 ab; v4-Strom und v4-Archiv mit
  Füllung bzw. verborgenem Absender fehlen.
- **G6** Kill während `decrypt` (QA1-REC-003): Ziel darf nie erscheinen; ein Temporärrest muss
  beim nächsten Lauf erkannt werden (Linux).
- **G7** Zählergrenze nur durch Code-Lesen belegt; ein Test bräuchte einen Test-Zugang in
  `src/crypto` – erst nach #147, um dessen Umbau nicht zu stören.

## Hinweis (kein Befund)

- `fill_dir` summiert `report.bytes` ohne `checked_add`, `scan::directory` mit. Ein Überlauf
  bräuchte 2^64 tatsächlich gelesene Bytes, ist also nicht erreichbar; Angleichen optional (eigene
  Freigabe, Produktivcode).

## Grenzen (bleiben)

- **L1** Nach Kill, Absturz oder Stromausfall kann **temporärer Klartext** (versteckter Name,
  Linux 0600) bleiben; es gibt keine sichere Löschung. Er wird nie unter dem Zielnamen
  veröffentlicht. **Stand #338:** Datei- und Stromziele sind unter Linux namenlos (`O_TMPFILE`) –
  nach Kill kein benannter Rest (`tests/integrity_kill.rs`); offen bleiben Ordnerziele, Windows,
  Dateisysteme ohne `O_TMPFILE` und physische Reste nach Stromausfall. Seit #366 meldet die
  Kommandozeile Reste früherer Läufe neben dem Ziel und entfernt sie auf Wunsch.
- **L2** Veröffentlichung von Ordnern sowie der Weg ohne Hardlinks (z. B. FAT) sind „prüfen und
  umbenennen“, nicht atomar → #338.
- **L3** Ältere, schon veröffentlichte Programmversionen werden nicht ausgeführt (QA1-FMT-008);
  sie melden neue Formate laut Code als „nicht unterstützt“.
