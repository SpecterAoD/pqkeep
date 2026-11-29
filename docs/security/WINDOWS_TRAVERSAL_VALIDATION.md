# Protected Windows traversal / Geschützte Windows-Traversierung

DE: M1/M2/M3-Teil im gemeinsamen Draft355. Der produktive Windows-Walker nutzt
jetzt den zuvor separat nativ abgenommenen synchronen NT-Caller. Dieser Schritt
schließt nicht die übrigen R7/R8-Verträge. Cross-Clippy allein ist keine native
Abnahme; den tatsächlichen Stand unten anhand des exakten Heads prüfen.
EN: Reuse the existing protected native-name arena and shared Linux/Windows
walker. No new dependency, platform FFI or root unsafe block. Existing R6 and
Linux sandbox behavior remain required.

## Ownership and semantics / Eigentum und Semantik

DE: Tatsächlicher SDK-Reader, IO-Status, ausgerichteter u32-Kernelpuffer samt
Descriptor, NT-Recordgeometrie und aktueller UTF16-Name liegen vor Befüllung in
gesperrten Ownern. Record-Header auf Überlauf, Ausrichtung, Nichtleerheit, gerade
UTF16-Länge, Puffergrenzen, überlappende Folgeoffsets und vollständige Folgeheader
prüfen. Keine unsichere Slice-Umdeutung und kein privates Zwischenarray. Nur
nachgeprüfte Recordbytes übernehmen; abgeschnittene oder fehlerhafte Records
beenden die Operation mit Fehler. Punktnamen des Kernels ausfiltern.
EN: The previously verified SDK reader owns only its private synchronous
non-inherited handle. No pending asynchronous request may outlive a borrowed
output. Native error/overflow is never accepted as EOF or a partial directory.

DE: Native Namensrecords, Verzeichnisflags, Permutation, Wachstums-/Sortiercursor
und tatsächlicher Traversierungscursor verwenden die vorhandenen geschützten
Arenen. Für Windows kommt ein direkt gesperrt erzeugter WTF8-Schlüssel hinzu:
gültige Surrogatpaare zusammenfassen, einzelne Surrogate als WTF8 erhalten und
als Nicht-UTF8 markieren. Nicht nach UTF16 oder Ersatzzeichen sortieren:
OsString vergleicht seine WTF8-Bytes; sonst ändern sich Reihenfolge und
Gleichheit ungültiger Namen. Stabile Gleichnamensortierung über Originalindizes.
EN: Growth copies native paths and keys fallibly between already protected
destinations; clear partially populated slots on failure. Keep the original
collection intact if copying fails. Valid names borrow UTF8 directly from the
protected key, invalid names use the protected UTF16 replacement writer.

DE: Blattnamen direkt an gesperrte native UTF16-Pfade anfügen. Laufwerksrelative
Pfade, UNC und Verbatim-Präfixe behalten die std-Semantik. Verbatim-Parent-
Komponenten wie std beim Anfügen neu zusammensetzen: mehrfache Backslashes
entfallen, bestehende Punktkomponenten bleiben erhalten. Kein gewöhnlicher
privater Komponenten-Vec oder PathBuf. Konkreter Aufbau-/Kopiercursor vor
privater Geometrie gesperrt; terminierendes NUL ausdrücklich schreiben.
EN: Source collectors copy protected native paths directly through the same
fallible slot initializer. Actual no-follow metadata is queried into protected
records. Process all direct children before alphabetical directory descent,
preserving portable validation, maximum depth and global source ordering.

## Tests and acceptance / Tests und Abnahme

DE: Öffentliche native Fixtures prüfen rohe UTF16-Ausgabe gegen std, einschließlich
einzelner Surrogate. Physische Windows-Seitensperren von tatsächlichem Reader,
Kernelpuffer, aktuellem Namen, Namensarenen, Schlüsseln und Cursor beobachten.
65 Einträge erzwingen Arena-Wachstum; Vergleich mit stabiler std-WTF8-Sortierung,
Verzeichnisflags, rewind, abgewiesene Namen und Erhalt alter Records.
EN: All65536 single UTF16 units plus paired/unpaired/random public sequences
are checked against std OsString encoding and UTF8 validity. Protected path
joining is compared with std drive/UNC/verbatim/unpaired-unit fixtures.

DE: Echter vollständiger Windows-Baum mit gültigen Dateien/Unterverzeichnissen,
Nicht-UTF8-Namen und zwei portabel ungültigen Unicode-Namen prüft Dateigrößen,
globale Reihenfolge und Skip-Gründe/-Reihenfolge. Tiefengrenze verhindert den
Abstieg in das nächste unzulässige Verzeichnis. Begrenztes eigenes Kind prüft
Erfolg, Consumer-Fehler, Unwind und fehlende/falsche Quelle; danach exakt eigene
Handle-Zahl und registrierte gesperrte Seiten wie vorher. Kein fremder Prozess,
kein Speicherlesen und keine Rechte-/Token-/Hoständerung für diese Tests.
EN: Three malformed NT-parser groups also execute locally on Linux, exercising
real protected cursor/output ownership rather than only a type name. Existing
Linux actual mid-read/growth denial and cleanup cases remain mandatory.

DE: Vollständiger lokaler Quellencheckpoint windows-traversal-v1 bestanden:
918 unveränderte Rust-/Manifest-Hashes über16 erfolgreiche Kommandos, sechs
strenge Lints, je110 Dateigruppen mit/ohne API und69 Integrationsfälle. Tatsächliche
Linux-Verweigerungs-/Unwindkinder ausgeführt;14 explizite Kind-/Race-Einstiege
bleiben sichtbar ignoriert. Native Windows-Produktionsabnahme steht noch aus. Der vorherige
Adapter-Head aae9a ist separat abgenommen: alle25 Checks; Linux22/ARM je988,
latest1897, Windows1708 erfolgreiche Tests. Seine sechs tatsächlichen Windows-
SDK-Elternfälle liefen in beiden Featurekonfigurationen; das ersetzt nicht die
Abnahme des hier angebundenen Produktionswalkers.
EN: Full logs, exact source hashes and native results must be retained before
claiming acceptance. Root stays forbid(unsafe_code).

## Remaining boundaries / Verbleibende Grenzen

DE: Quelle-Race338 bleibt offen: no-follow am Verzeichnisblatt allein bindet
nicht jeden Vorfahren und späteren Datei-Open. Ziel-/Temp-/Cleanup-/Handle-/
Identitätsrecords, Reports/CLI/Transport und vollständige Prozess-/native
Passworthelper-/Bibliothekshost-Verträge sind weiterhin erforderlich. OS-
Namensraum und Compiler-/Registerskalare sind explizite Grenzen; gewöhnliche
interne App-Puffer werden dadurch nicht nachträglich zu Caller-Speicher erklärt.
EN: No whole R7/R8 closure, partial Main merge, wire/JSON change or weakened gate.

Sources / Quellen:
- Existing pinned windows-sys0.61.2 FileNamesInformation/NtQueryDirectoryFile declarations.
- Rust std `path.rs::_push`, `sys/path/windows_prefix.rs`, WTF8 OsString representation;
  local toolchain sources reviewed, native/MSRV checks still required.


## Native correction / Native Korrektur

DE: Erster nativer Windows-Lauf am8913f5c:300 Tests bestanden, ein echter
std-Referenzvergleich fehlgeschlagen. Konkreter Fehler: bare `\\?\C:` wurde wie
gewöhnliches laufwerksrelatives `C:` behandelt. std::Prefix::is_drive gilt jedoch
nur für Disk, nicht VerbatimDisk. Verbatim-Rekonstruktion braucht deshalb nach
jedem Präfix ohne folgenden physischen Root-Trenner einen Trenner. Ungültige
Compiler-/Cross-Abnahme nicht als native Vollabnahme gezählt.
EN: Remove the incorrect protected drive flag; retain the exact failing std
oracle and all other cases unchanged. No weaker assertion, removed fixture,
new unsafe, fallback or privilege change. Original complete failure log retained;
corrected source-bound cross-lints and full native rerun remain required.


DE: Native Wiederholung c03f8fd bestätigt barem Verbatim-C:-Fix, zeigt jedoch
weiteren unveränderten Oracle-Fehler bei öffentlicher Fixture mit Slash nach dem
Verbatim-Laufwerk. Alle300 anderen Librarytests bestehen; keine Gesamtfreigabe.
EN: Collect all mismatching public fixtures with actual/expected UTF16 units and
std components, preserving exactly the same equality requirement and every
fixture. Only synthetic public data is formatted in this cfg(test) diagnostic.
Run this native oracle early in the existing Windows CI job, retain all prior
checks, readonly permissions and pinned checkout, and print actual rustc version.
No test success or production correction is claimed from diagnostic changes.


DE: Vollständige öffentliche Diagnose am13f2cb4 zeigt genau zwei Abweichungen
(dieselbe Slash-Parent-Fixture mit zwei Blattnamen). Tatsächliches MSVC rustc
1.100.0/0ef1bc386 behandelt C:/a/b/ als ganzes Verbatim-Präfix; MSRV1.88 und
lokales1.99 erkennen dort noch einen Verbatim-Datenträger. Daher keine private
Pfadkopie an std und kein starres Versionsraten: zwei öffentliche konstante
Präfixproben lesen die tatsächlich eingebundene std-Semantik. Native UTF16-
Parser verwenden ausschließlich diese öffentlichen Laufzeitregeln; private
Einheiten/Recordowner bleiben vor Befüllung gesperrt.
EN: Public-only std component probes adapt drive/UNC slash recognition across
supported compiler versions. No private data enters std components/PathBuf;
no unsafe, new dependency, OS call, policy/privilege change or weakened oracle.
Exact original fixtures and equality requirement remain. Source-bound cross-
checks and corrected full native acceptance still required.


Versioned primary sources / Versionierte Primärquellen:
- https://github.com/rust-lang/rust/blob/1.88.0/library/std/src/sys/path/windows.rs
- https://github.com/rust-lang/rust/blob/1.100.0/library/std/src/sys/path/windows_prefix.rs

## Integrated native acceptance / Integrierte native Abnahme

DE: Korrigierter Windows-Produktionswalker einschließlich Main359–361 am signierten
feb4e2ea53430f27f1fdab066c50661e233dac95 vollständig abgenommen. Alle25 Checks
erfolgreich, einschließlich acht Fuzz-Zielen, MSRV, Audit-/Historienprüfung und
genehmigter eigener Windows-Zugriffsprobe. Vier vollständige native Rust-Logs
mit exaktem Job-Head und SHA-256 geprüft: Linux22/ARM je992 Tests/121 Gruppen,
latest1905/240, Windows1733/243, null Fehler. Windows-Zahl enthält das zusätzliche
frühe Pfadorakel; Kind-Einstiege bleiben sichtbar ignoriert und zählen nicht als
erfolgreiche Tests. Tatsächliche UTF16/WTF8-/Namens-/Pfad-/NT-/Walkerfälle und
begrenztes Cleanup-/Unwind-Kind in beiden Featurekonfigurationen ausgeführt.
EN: Original failures remain evidence. Public-only prefix policy preserves the
unchanged native std oracle under Rust1.100; no private path passed to std prefix
parsing. Exact integrated source has six strict lints and local17-command Main
acceptance plus five final policy checks. This accepts production traversal,
not all M1/M3 or process/helper/host/transport rows; source-race338 remains open.
Evidence: windows-main361-feb4-native-summary, four complete logs/job manifests,
final-checks and independent bundle restore/full strict fsck/tree/blob-mode proof.
