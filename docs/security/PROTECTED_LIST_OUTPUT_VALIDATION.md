# Protected listing output / Geschützte Listing-Ausgabe

DE: M5-Teil des gemeinsamen R7/R8-Draft355. Der tatsächliche erfolgreiche
JSON-Listing-Aufrufer verwendet keine gewöhnlichen Summary-/Entry-Serialize-
Records und keinen privaten itoa-/JSON-Escape-Scratch mehr. Das ist kein
Gesamtabschluss von Listing/Text/CLI/API/Prozess-/Helper-/Host-Verträgen.
EN: Protect reached internal formatter retention, not merely borrowed source
path bytes. Preserve the existing pqkeep-list/1 bytes and authentication gate.

## Actual ownership / Tatsächliches Eigentum

DE: DisclosureWriter sperrt den vollständigen leeren State, bevor Zielwriter,
private Zahl oder Cursor übernommen werden. Zielborrow, Quotient, Positionen,
20 Dezimalstellen, sechs Escape-Bytes und Fehlerstatus gemeinsam in SecretState.
Nur öffentliche None-/Nullwerte vor der Sperre; niemals private Daten in einen
gewöhnlichen Puffer schreiben und ihn erst danach sperren.
EN: The existing output adapter supplies an owned unbuffered Unix stdout handle
or the verified locked Windows Unicode/redirected output path. Generic callers
must separately own their input and sink policy; this helper cannot protect an
external BufWriter, caller allocation, OS queue or kernel memory retrospectively.

DE: Dezimalziffern ausschließlich in gesperrten Scratch schreiben, danach löschen.
JSON-UTF8 direkt ausleihen; Anführungszeichen, Backslash und ASCII-Steuerzeichen
ohne privaten String oder Stack-Escapearray kodieren. UTF8 jenseits der ASCII-
Steuerzeichen unverändert ausleihen. Keine neue Normalisierung oder Decoderlogik.
EN: Actual formatter arrays and cursor records stay locked throughout output.
Scalar ABI/compiler copies remain explicit boundaries; ordinary retained
application records are not renamed as compiler temporaries.

DE: Vor jedem Write/Flush Fehlerstatus setzen und erst nach Erfolg zurücksetzen.
Fehler oder Unwind vergiften diesen Writer; nachfolgende Write-/Flush-Aufrufe
verweigern ohne erneuten Sink-Callback. Drop löscht alle Scratch-/Cursorfelder
und den Borrow; SecretState löscht die vollständige Allokation samt Padding
vor Unlock/Free. Bei Lockfehler erfolgt kein Zielcallback.
EN: External I/O may fail after already authorized bytes were delivered. The
operation returns that failure and does not attempt a second JSON envelope.

## Actual listing caller / Tatsächlicher Listing-Aufrufer

DE: ConfidentialEntries::try_iter() sperrt den konkreten Quellborrow und die
laufende Position vor Nutzung; rewind() benötigt keine neue Allokation. Alter
Deref-/Borrow-Vertrag bleibt für externe Rust-Caller kompatibel. Der interne
JSON-Aufrufer verwendet den geschützten Cursor, prüft sämtliche Pfad-Borrows
vorab und sperrt auch den Encoder vor der ersten Ausgabe. Erster Eintrag und
Restiteration vermeiden einen zusätzlichen gewöhnlichen privaten Kommazähler.
EN: Serialize borrowed entry fields and report getters directly. No ordinary
Summary/Entry struct, Value tree, output collection or serializer scratch is
created in this successful listing path. Preserve null sizes, full-width u64,
field order, source, authentication marker, schema and the terminating newline.

DE: ConfidentialText::from_os_lossy() verwendet die vorhandene geschützte
OS-Text-Konvertierung statt to_string_lossy()-Cow. Windows: vorhandenen vorab
gesperrten EncodeWide-/Pending-Surrogate-Zustand wiederverwenden; kein privater
UTF16-Vec oder gewöhnlicher Verlusttext. Quell-ArgMatches/PathBuf sind dadurch
nicht nachträglich geschützt und bleiben Teil des offenen CLI-Ingress-Vertrags.
EN: This is an additive fallible Rust API, with no CLI/JSON/archive schema change.
Existing root unsafe prohibition and provider/platform/dependency bytes remain.

## Verification / Prüfung

DE: Öffentliche Referenzfixtures vergleichen sämtliche u16-Zahlen, Zehnergrenzen,
u64::MAX und10.000 vollständige u64-Stichproben exakt mit std-Dezimalbytes. Alle
Unicode-Skalare einschließlich sämtlicher ASCII-Kontrollzeichen exakt gegen
serde_json escapen und wieder decodieren. Keine privaten Nutzerwerte im Oracle.
EN: Actual record/field/page observations, move, explicit locked wipe, writer
failure/flush/panic poison and bounded own-child cleanup/denial are required.
Retain allocations until real MemoryLock rather than inferring denial from a
zero budget. Parent limits stay unchanged; no privilege or host-policy increase.

DE: Echte CLI-Ausgabe prüft exakte Schema-Bytes für Ordner/null, u64-Maxima und
Steuerzeichen. Eigenes begrenztes Kind ruft denselben list_json::write unter
nachgewiesener Sperrverweigerung auf: kein Write/Flush-Callback und unveränderter
Bericht, anschließend exakte Registry-Baseline. Pfad-/Iterator-/Writer-Unwind
und reale Kernel-Baselines zusätzlich im Bibliothekstest prüfen.
EN: Existing late-authentication/tamper/no-partial-list, both languages, sandbox,
write/flush/broken-pipe, source access and listing limits remain acceptance gates.

DE: Integrierter protected-disclosure-integrated-v2 besteht alle15 Kommandos
auf924 unveränderten Rust-/Manifest-Hashes: vier strenge Root-Lints für Linux/
Windows mit/ohne API, fünf echte CLI-Ausgabegruppen, je sechs Encodergruppen
und119 Dateigruppen pro Featurekonfiguration sowie15 Integrationen in vier
Gruppen. Tatsächliche Zero-output-Verweigerung und maximale Listengrenzen
bestanden; explizite Kind-Einstiege bleiben sichtbar ignoriert. Test-Formlints
ohne neue Allow-Ausnahme korrigiert und fehlgeschlagene Protokolle behalten.
Noch keine vollständige native Encoder-/Caller-Abnahme behauptet.
EN: Full Windows/Linux/ARM64 native acceptance and exact source-bound strict
lint/format/limits/audit checks remain required before accepting this component.

## Still open / Weiter offen

DE/EN: Listing text/Debug formatting, general CLI/context/progress/check/files
JSON, API serialization/transport and outer listing ownership; other source
ingress, target/temp/cleanup/identity and full platform/native-helper/library-
host contracts remain open. Source-race338 and final joint R7/R8 acceptance
remain open. No partial Main merge, release/install/deletion or host change.

DE: Bestehenden No-API-Laufzeitschritt auf alle vier nativen CI-Plattformen
erweitert, bisher nur latest/Windows. Keine Rechte-/Pinning-/Budgetänderung.
Eigene Workflow-Regeln, Regeltests und vorhandene Runner-Tests bestehen drei
quellgebundene Prüfungen; erster falscher Python-Importaufruf erhalten und
durch den vorgesehenen Discovery-Aufruf ersetzt, keine Code-/Regelabschwächung.
EN: Full native acceptance now requires both feature configurations on Ubuntu22,
ARM64, latest and Windows; keep the scoped own Linux-CI2GiB memlock allowance.

## Native JSON acceptance / Native JSON-Abnahme

DE: Signierter968684f311fd5645f78ad90bd5aac96700c4ba7c besteht alle25 Checks.
Vier vollständige native Rust-Logs mit tatsächlichem Job-Head/Hash geprüft:
Linux22/ARM/latest je1937 Tests/240 Gruppen, Windows1757/243, null Fehler.
API- und No-API-Schritt auf jeder Plattform tatsächlich erfolgreich, nicht
übersprungen. Pro Linux-Log zwölf Encoder-/sechs Cursorfälle, Windows zehn/vier;
tatsächliche CLI-Ausgabe-/Null-/Max-/Schema-/Write-/Flushfälle geprüft. Echte
Linux-Verweigerung und eigene begrenzte Kinder laufen über ihre Eltern; ignorierte
Kind-Einstiege zählen nicht als erfolgreiche Tests. Acht Fuzz-Ziele erfolgreich.
EN: Exact full source/tree/signature/parent proofs retained. Independent complete
bundle restore, strict fsck, all blob/mode comparisons and isolated reverse index
restore exact Main361 tree9959b2be. No working file or branch deleted.
Evidence: protected-list-9686-native-summary/final-checks, four full logs/manifests,
protected-list-9686-independent-proof and retained reverse patch.

DE/EN: A subsequent local text implementation is described separately in
PROTECTED_LIST_TEXT_VALIDATION; JSON native acceptance does not retroactively
accept the changed formatter layout or text caller. Whole M5/R7/R8 stays open.
