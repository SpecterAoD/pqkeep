# Protected restored root name / Geschuetzter wiederhergestellter Wurzelname

DE: M3-Folgebaustein im gemeinsamen Draft355. Der beim Entschluesseln eines
Originalordners behaltene Wurzelname lag in Option<String>. Ein gesperrter
Root-State haelt jetzt Namen-Owner und Praesenz gemeinsam vor Archivdaten;
ConfidentialText haelt Zeichen und Laenge gesperrt. Kein to_owned/String-Staging
fuer diesen Namen. Direkte gesperrte Kopie, danach Vergleich/Ausgabe als Borrow.
EN: Existing first-directory and common-root rules are preserved exactly; paths
still pass existing archive validation. No extra plaintext path clone, new unsafe,
dependency, platform FFI, crypto or public Rust signature change in this delta.

DE: decrypt_original bereitet den vollstaendigen leeren State vor open() vor,
auch fuer Datei-/Stream-Erkennung. Reale Sperrverweigerung ist ein Fehler vor
Quellzugriff, Zielwahl oder Ausgabe. Erste Namenskopie muss vollstaendig
erfolgreich sein, bevor Praesenz gesetzt wird. Fehler duerfen den vorhandenen
Wurzelnamen nicht veraendern; fremde Wurzeln und reine Praefixe bleiben ungueltig.
EN: RootState zeroizes nested name and presence; SecretState then wipes the
complete former allocation including padding before unlock/free. Moves only
move the opaque owner. No descriptor or presence field is kept in ordinary
Option<String> state. ABI/compiler scalar copies remain an explicit limit.

## Tests and acceptance / Tests und Abnahme

DE: Vier gezielte Gruppen bestehen: tatsaechliche State-/Feld-/Namenssperre
vor/nach Befuellung, Move und Wipe; exakte erste/gemeinsame Wurzelregeln ohne
Mutation bei Fehler; begrenztes Unwind-/Cleanupkind mit exakter Kernelbaseline;
echte Factory-Verweigerung im eigenen Kind bei unveraendertem Elternlimit.
Windows muss die lebenden State-Seiten nativ abfragen, nicht aus einem Typnamen
auf Sperre schliessen. Ignorierte Kindeinstiege nicht als Pass zaehlen.
EN: Retain successful empty roots until actual MemoryLock, not merely numeric
limit zero. The real decrypt_original() entry point under denial refuses an
absent source before archive ingress and makes zero target-choice callbacks.
The original populated root remains locked and unchanged; exact cleanup after
dropping retained allocations. Native final-head acceptance remains required.

## Deliberately still open / Ausdruecklich weiter offen

DE/EN: Base/target joins, ChooseTarget caller/returned PathBuf, temp/publish/
cleanup/identity/OS-adapter buffers remain M3 obligations; the actual filesystem
namespace is an explicit OS disclosure boundary, not an excuse for application
staging. Other CLI/API/report/context/transport and verified process/helper/host
rows remain open. No whole M3/R7/R8 completion or partial Main merge.

DE: Integrierter17-Kommandos-Checkpoint auf932 unveraenderten Rust-/Manifest-
Hashes besteht: vier strenge Linux/Windows-Lints mit/ohne API, sechs CLI-
gruppen, zehn Encoder- und127 Dateigruppen je Featurekonfiguration,24
Listing-/Malicious-/Originalname-Integrationen in sechs Gruppen. Fmt/Limits/
Vendor/Matrix/Diff und echte Paketmitgliedschaft der neuen Module erfolgreich.
EN: Native acceptance at 8f313fd2972990964c5f400ad8705744a67ae87b is complete:
all25 checks, Linux22/ARM/latest1963 tests each and Windows1786, both feature
configurations on all four platforms, zero failures. Actual original-root cases
execute eight times per Linux platform and six on Windows; ignored child entry
points are not counted as passes. Full logs bind job/head/hash; independent bundle
restore, strict fsck and exact Main363 reverse-tree restoration pass.
DE: Diese Abnahme betrifft den behaltenen Wurzelnamen. Gewoehnliche Ziel-/Join-/
ChooseTarget-/Temp-Puffer werden dadurch nicht nachtraeglich geschuetzt und
bleiben Teil des gemeinsamen Abschlussauftrags.
