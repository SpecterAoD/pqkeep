# Protected listing text / Geschützte Listing-Textausgabe

DE: M5-Folgebaustein im gemeinsamen Draft355 auf nativ geprüftem JSON-Head968684f.
Listing-Text verwendet denselben vorab gesperrten Cursor und Encoder, einschließlich
Zahlen, Pfad-Zitierung und Berichtszählern. Kein privates to_string(), gewöhnliches
Format-Argumentpaket oder Debug-Expansionsarray in diesem erfolgreichen Aufrufer.
EN: Preserve the existing text bytes in both languages, authenticated-before-output
and bounded listing contracts. This does not close all CLI/API/host/helper rows.

## Public properties, private state / Öffentliche Eigenschaften, privater Zustand

DE: Bisheriges str-Debug verwendet Unicode-Escaperegeln mit aktivierter Graphem-
Erweiterer-Prüfung; Anführungszeichen escapen, Apostroph nicht. Vor Auswahl die
tatsächlichen installierten core/src/fmt/mod.rs und char/methods.rs gelesen und
gehasht. Zur Buildzeit ausschließlich alle öffentlichen Unicode-Skalare durch
char::escape_debug schicken und Unicode-Escapebereiche kompakt zusammenfassen.
Keine privaten Nutzereingaben im Generator und keine feste Unicodeversionsannahme.
EN: The table derives from the compiler's own standard library, like the existing
public lowercase table. Runtime does not send private paths through std Debug or
EscapeDebug. ASCII quote/backslash/NUL/newline/tab/carriage-return use public
constant spellings; other required escapes use the already prelocked hex scratch.

DE: Konkreten CharIndices-Iterator, Quellborrow, aktuellen Index/Skalar, Rohbereich
und Suchpositionen inline im vollständigen Encoder-State vor Befüllung sperren.
Kein privater UTF8-Expansionsarray: unveränderte druckbare Quellbereiche direkt
ausleihen. Aktuellen Index/Skalar vor jedem Folgeschritt zeroizen; Quelle/Iterator
und alle Positionen nach Erfolg zurücksetzen. Fehler vergiften den Writer, dessen
volle Allokation einschließlich Padding vor Unlock/Free gelöscht wird.
EN: Scalar ABI/compiler copies remain explicit limits. Source ownership must
outlive this writer, including after errors; the Rust lifetime enforces that
borrow rather than retaining a dangling iterator. External sink policy remains
the caller's responsibility; the real CLI uses the existing unbuffered adapter.

DE: build.rs und neuer Helper bleiben sicherer Rust-Code; Buildcrate erhält
zusätzlich forbid(unsafe_code). Cargo-Paketliste nimmt den benötigten Helper auf.
Keine Abhängigkeits-, Provider-, Plattform- oder Kryptoänderung, kein neues Format.
EN: Packaging changes only the include list. Cargo.lock and dependency versions,
sources, checksums, features and code remain unchanged.

## Actual caller / Tatsächlicher Aufrufer

DE: Sämtliche Pfad-Borrows vor der ersten Textausgabe prüfen; Cursor und vollständigen
Encoder vorher sperren. Verifiziert-Header, lokalisierte Datei-/Ordnerlabels, Tab-
Trenner, Größen/null als bisheriges Minus, Debug-Zitate und vollständige Zähler
bytegleich erhalten. Source/Entry/Report werden nur ausgeliehen; keine gewöhnliche
Summary oder gesammelte Ausgabeliste. Flush-/Schreibfehler bleiben Fehler.
EN: Both text and JSON refusal tests use independent bounded own children, lower
only the child's soft lock limit, retain cursors until actual MemoryLock and then
invoke the same real output function. Require zero Write/Flush callbacks, unchanged
report, exact registry cleanup and unchanged parent limits; do not infer failure
merely from a numeric zero budget.

## Verification / Prüfung

DE: Erster gezielter Lauf besteht sechs tatsächliche CLI-Gruppen einschließlich
exakter Textbytes in beiden Sprachen und beider tatsächlicher Verweigerungskinder.
Zehn Encodergruppen bestehen: sämtliche Unicode-Skalare gegen tatsächliches
str-Debug, leere/wiederholte/Quote-/Kontroll-/Graphem-/Emoji-Eingaben, alte JSON- und
Zahlenoracles, Fehler und echte Ressourcenverweigerung. Physische Sperre des
vollständigen lebenden States auch während tatsächlicher Sink-Callbacks geprüft;
kein unzulässiges Rust-Aliasing oder Lesen freigegebener Bytes zur Beobachtung.
EN: A test assertion spelling failed strict lint and was corrected without an
allow exception; original log retained. Integrated17-command acceptance passes
on929 unchanged Rust/manifest hashes after Main362/363 integration: four strict root lints, six CLI output
groups, ten encoder groups and119 file tests per feature configuration, plus15
listing integrations in four groups. Actual package membership includes both
build entry/helper and runtime module; analysis/workflow/scripts stay excluded.
DE: Neuer Quellenabgleich nach Main362/363 besteht alle17 Befehle bei929
unveränderten Rust-/Manifest-Hashes. Main-Abnahme separat20/20 erfolgreich;
Windows-Dateisystemschutz und beta7-Vorbereitung unverändert übernommen.
EN: Exact final-head Windows/Linux/ARM64 native acceptance remains mandatory;
local cross-checks do not substitute for actual native execution.

## Remaining / Weiter offen

DE/EN: Outer Listing/collection ownership, other CLI/report/check/files JSON,
context/progress, API serialization/transport, target/temp/cleanup/identity and
full verified process/native-helper/library-host contracts remain open. Preserve
source-race338 and whole R7/R8 status; no partial Main merge, release, installation,
branch/file deletion or host/Registry/account change.

## Native checkpoint595112a / Nativer Checkpoint595112a

DE: Alle25 Checks erfolgreich. Vier vollstaendige native Rust-Protokolle mit
Job-Head/Hash geprueft: Linux22/ARM/latest je1947 Tests/240 Gruppen,
Windows1774/243, null Fehler. Beide Featurekonfigurationen ueberall erfolgreich;
tatsaechliche Unicode-/Text-/Physik-/Fehler-/Verweigerungsfaelle ausgefuehrt.
EN: Ignored child entry points are not counted as passed tests. Complete bundle
independently restored; strict fsck/all blobs/modes and isolated reverse index
restore exact Main363 tree. Evidence protected-list-text-5951-native-summary,
full logs/job manifests/final-checks and independent-proof. Whole R7/R8 remains open.
