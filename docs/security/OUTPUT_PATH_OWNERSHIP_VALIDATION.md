# Output path ownership / Gesperrte Ausgabepfade

DE: Umsetzung innerhalb des gemeinsamen Draft355 zu #147. Dieser Patch schliesst
gewoehnliche interne Temp-/Zielpfadbesitzer und die hier genannten Anlegeadapter;
vollstaendige M3-/R7-/R8-Abnahme bleibt erforderlich.
EN: Protected identity capture and Linux/Windows rename adapters are implemented below;
recursive cleanup, Windows security/hard-link buffers, target-selection
callbacks, general CLI paths and verified password helpers remain open.

## Actual owners / Tatsaechliche Besitzer

DE: ConfidentialPath sperrt den vollstaendigen leeren Record und die gesamte
native Encoding-Allokation vor privater Befuellung. Keine Clone-/Display-/Serialize-
Schnittstelle; Debug bleibt redigiert, Duplikation ist fallibel. Die versiegelte
Plattformdarstellung importiert ausschliesslich vollstaendige lokale OsStr-Bytes
und gueltiges UTF8; keine beliebige rohe Byteeingabe. Unter Unix ist die Pfadleihe
safe. Unter Windows begruendet genau eine Encoding-Leihe ihr unsafe durch dieselbe
Rust-Version/Plattform und ASCII-Grenzen zwischen getrennten OsStr-Eingaben. So
koennen unabhaengige Surrogathaelften nicht versehentlich verschmelzen.
EN: Root forbid(unsafe_code) remains. No transmute, foreign layout reconstruction,
unchecked private capacity growth or after-fill locking is introduced. Used bytes
and complete spare capacity are wiped before releasing their allocation lock.

DE: Tatsachliche std-Komponenteniteratoren fuer Join/Eltern-/Blattansichten bleiben
in vorab gesperrten Records. Windows-Verbatim-Join wird ohne normale Komponenten-
Vec nachgebildet und gegen std geprueft. Temporärnamen entstehen unmittelbar aus
gesperrtem Quell-/Eltern-/Blattzustand, gesperrter Zufallsnonce und Hexposition;
Form .name.tmp-[tag]random und native, auch nicht-Unicode-Namen bleiben erhalten.
EN: TempOutput's complete state is prelocked before target/name population and
filesystem creation. Nested paths remain protected and cleanup runs before wipe,
including unwind. Existing race-protection ownership rules are retained.

## Native creation / Native Erzeugung

DE: Linux-Dateien werden mit rustix openat CREATE/EXCL/CLOEXEC und 0600 aus einem
vorab gesperrten CStr-Ziel angelegt. Windows CreateFileW erhaelt direkt geschuetztes
UTF16, CREATE_NEW, DELETE-Zugriff und Read/Write-Sharing ohne Delete-Sharing.
FILE_FLAG_OPEN_REPARSE_POINT erhaelt die create_new-Semantik von std. Keine
Vererbung und keine neuen Rechte oder Hosteinstellungen.
EN: Recursive directories retain the actual ancestor iterator and every borrowed
ancestor slot in locked storage before use. No recursive private stack/PathBuf
collection. Linux mkdirat keeps 0700; Windows CreateDirectoryW consumes protected
UTF16, retaining inherited ACLs for nested directories and the existing private
owner/SYSTEM descriptor for temporary roots. Existing directory links and parent
components preserve their semantics. Follow/no-follow metadata stays explicit,
with actual native output records prelocked. MemoryLock is never a successful
absence/existing-directory fallback.

## Acceptance and boundaries / Abnahme und Grenzen

DE: Eigene begrenzte Kinder pruefen echte Kernelverweigerung vor Erzeugung,
unveraenderte Elternlimits, lebende Record-/Payloadsperren, Move/Wipe und Unwind.
Positive Anlege-, Exklusivitaets-, Link-/Unicode-/Surrogat-/Verbatim-/Kompatibilitaets-
und Fehlerfaelle gehoeren zur nativen Linux-/Windows-Abnahme. Cross-Clippy ersetzt
keine Windows-Ausfuehrung. Main365-Quellschutz ist lokal integriert; seine
gesamte plattformuebergreifende Abnahme bleibt erforderlich.
EN: OS filesystem names and caller-owned incoming memory are explicit boundaries;
ordinary internal application buffers are not reclassified as external. Remaining
Windows security/hard-link publication buffers, recursive cleanup and general
target-selection/CLI/API paths still require actual caller audits and remediation.
Full final-head V1/V2 remains mandatory before Main merge.

## Source identity and publication / Quellidentitaet und Veroeffentlichen

DE: Der echte SDK-Identitaetsrecord wird vor fstat/Win32-Abfragen gesperrt.
Keine Copy-/Clone-/Eq-Schnittstelle; ein leerer Record gleicht keiner Identitaet.
Fallible Duplikation kopiert nur Identitaetsfelder in ein vorher gesperrtes Ziel.
Quelltyp, Groesse und Identitaet stammen aus derselben Abfrage. Wachstum der
Quell- und Namensarenen erhaelt diesen Snapshot, ohne normale Metadatenkopie.
EN: Main365 no-follow/nonblocking source opening compares the actual opened
object and size against that snapshot. Linux enumeration and child metadata
use the verified open directory, including after a rename. Windows checks the
actual NT reader identity before callbacks and retains directory handles in
prelocked growing slots until traversal ends. Native Windows execution remains
required; cross-compilation alone is no acceptance.

DE: Linux O_TMPFILE, linkat, renameat/renameat2, unlinkat und Elternordner-Sync
verwenden vor privater Befuellung gesperrte native Pfade. MemoryLock propagiert
auch durch Handle-Link- und namenlose Fallback-Pfade. Fehlendes atomares
RENAME_NOREPLACE ist Unsupported statt pruefen-und-ersetzen; ein konkurrierendes
Ziel darf niemals durch diesen Fallback verloren gehen. IO beim Ordner-Sync
bleibt wie bisher best effort; eine notwendige Speichersperre darf nicht scheitern
und dennoch als Erfolg erscheinen.
EN: Successful publication followed by a later failure can leave the verified
output in place; cleanup never removes an unverified foreign target. These
adapters introduce no new unsafe boundary or dependency. Existing fault/race
tests and actual kernel lock-denial tests cover the reached operations. Remaining
recursive cleanup and Windows security descriptor buffers are not closed
by this Linux component.

DE: Lokaler Zwischenstand: 152 Datei-Tests des integrierten Main365-Stands
bestanden, danach neue echte Quellhandle-/Move-/Unwind- und Linux-Publish-/
Sperrverweigerungsfaelle gezielt erfolgreich. Die quellgebundene Gesamtabnahme
des erweiterten Stands und native Windows-/ARM-Laeufe stehen noch aus.
EN: This records local implementation and targeted observations, not final
joint R7/R8 acceptance.

## Main368 continuation / Fortsetzung auf Main368

DE: Der eingefrorene Main365-Quellenstand besteht alle16 quellgebundenen Pruefungen:
970 unveraenderte Rust-/Cargo-Dateien, sechs strenge Root-/Plattform-Lints,
11 native Plattformtests, je Featurekonfiguration159 Dateitests,
sieben Identitaetstests und27 echte Integrationstests. Ignorierte Kindeinstiege
werden nicht als bestandene Faelle gezaehlt. Neuere Main366-Resteerkennung und
Main368-Dokumentation sind in einem getrennten lokalen Arbeitsbaum integriert;
fallible Berichte und begrenzte eigene Kinder/Reader bleiben erhalten.
EN: The additional Windows rename caller prelocks the actual SDK request record,
its complete typed workspace and UTF16 target before private fill. Header/tail
alignment and bounds are checked; handle ownership remains with the caller.
The existing legacy wrapper reuses this one SDK/FFI implementation; root no
longer routes private output names through its ordinary absolute-path/Vec staging.
No new dependency or root unsafe; two old duplicate unsafe blocks are replaced
by the two individually documented narrow SDK boundaries. Their native Windows
fixtures still require actual execution, not just successful cross-Clippy.

DE: Der fuer Originalnamen-Resteerkennung behaltene Quellname ist ein fallibler
ConfidentialPath; vor Entschluesselung sperren, nur nach Erfolg uebernehmen.
Die allgemeine Restesuche/Anzeige/rekursive Loeschung verwendet noch gewoehnliche
Puffer und bleibt offen. SDK-/Bereinigungs-/Helper-/Hostzeilen bleiben gemeinsam
abzunehmen; kein R7/R8-Abschluss.
EN: CI also runs the identical existing jobs on pushes to the single owned draft
branch while Git ancestry/conflicts are unresolved. This is head-source evidence,
not Main merge approval. Main stays untouched; final ancestry/merge-head acceptance
is still required. The draft's existing CHECKLIST file is retained without deletion;
Main368's authoritative SPEC/RELEASE documentation stays intact on Main.

Sources / Quellen:
- [Microsoft FILE_RENAME_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info)
- [Microsoft SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)

## Native failure and correction / Nativer Fehler und Korrektur

DE: Signierter541cceb besteht alle22 lokalen Quellenpruefungen auf977
unveraenderten Rust-/Cargo-Dateien, alle acht Fuzz-Ziele, CodeQL, die genehmigte
eigene Prozessprobe sowie drei vollstaendige native Linux-/ARM-Jobs. Windows
meldet einen echten Fehler im vertraulichen Join: `\\?\C:` plus `leaf` verlor
den impliziten Wurzeltrenner. Der fehlgeschlagene Gesamtlauf bleibt erhalten;
ein erneuter Lauf ohne Codekorrektur ist keine Behebung.
EN: Production prefix handling now treats only Disk as drive-relative;
VerbatimDisk requires the root separator, matching the existing native-path
adapter and std. The original failing oracle is unchanged; an additional
explicit drive-relative/verbatim-drive regression fixes the exact expected
bytes and checks actual protected storage. No unsafe/fallback/exception added.
New current-head native acceptance is pending.

DE: Die tatsaechlichen Windows-Rename-/SDK-Layout-/Wipe-/Fremdziel-/Unwind- und
Quellhandle-Wachstumstests bestanden bereits im fehlgeschlagenen541c-Lauf.
Das ersetzt nicht die noch ausstehende gesamte Windows-Abnahme in beiden
Featurekonfigurationen.
EN: [Retained failing native job](https://github.com/SpecterAoD/pqkeep/actions/runs/46329693819/job/141556407797).

## Native acceptance d02153c / Native Abnahme d02153c

DE: Der VerbatimDisk-Joinfehler541cceb ist am signierten d02153c korrigiert.
Vier vollstaendige native Rust-Protokolle: beide Featurekonfigurationen auf
Linux22/ARM/latest und Windows erfolgreich, null Fehler. Acht tatsaechliche
Fuzz-Ziele je601s erfolgreich; CodeQL/eigene freigegebene Prozessprobe ebenfalls.
EN: Exact head-source CI46364237861 and fuzz46364550640 accepted. PR graph and
PR-only final security/dependency reviews remain pending; no whole R7/R8 closure.
New original-target selection scope and separate acceptance:
[CONFIDENTIAL_TARGET_SELECTION.md](CONFIDENTIAL_TARGET_SELECTION.md).
