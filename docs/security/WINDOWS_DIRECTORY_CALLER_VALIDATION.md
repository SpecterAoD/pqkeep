# Direct Windows directory caller / Direkter Windows-Verzeichniscaller

DE: Weiterer M1/M3-Teil im gemeinsamen Draft355; zunächst eigenständiger
Plattformadapter und tatsächliche Root-Caller-Fixtures. Der produktive Windows-
Walker war am Adapter-Head aae9a noch nicht migriert. Die Folgeimplementierung
steht in WINDOWS_TRAVERSAL_VALIDATION.md. Cross-Kompilierung ist keine native Abnahme.
EN: Existing windows-sys0.61.2 features extended, no package version/source or
new provider changed. Native Linux traversal and prior acceptance retained.

DE: DirectoryRead besitzt ausschließlich einen selbst mit CreateFileW geöffneten
synchronen privaten File-Handle: null Security/Template, SHARE_ALL, Directory-
List-/Synchronize-Zugriff, BACKUP_SEMANTICS/OPEN_REPARSE_POINT und kein
OVERLAPPED. File weder exportieren/klonen noch fremden/asynchronen File annehmen.
Den tatsächlich geöffneten Handle zusätzlich über den vorhandenen gesperrten
SourceMetadata-Handle-Query prüfen; reguläre Dateien und namensumleitende Reparse-
Blätter vor der ersten Verzeichnisabfrage verweigern. Kein erneutes Pfad-Open.
Dadurch kann sichere Rust-Nutzung die synchrone Borrow-Lebensdauer nicht durch
Einschleusen eines asynchronen Handles verletzen. Owner vor Öffnung gesperrt.
EN: NtQueryDirectoryFile uses no event/APC and writes FileNamesInformation
straight into exclusive prelocked aligned u32 storage. The actual SDK
IO_STATUS_BLOCK is also inside the prelocked owner. This avoids relying solely
on unspecified Find-handle/user-space buffering for directory-name retention.
It is not an empirical claim about a specific closed-source OS implementation.

DE: Nur vollständiger STATUS_SUCCESS mit geprüftem nichtleerem Information-
Bereich liefert Daten; EOF ausschließlich STATUS_NO_MORE_FILES. Overflow,
native Fehler, Success-mit-Null und unvollständige Geometrie sind Fehler, keine
stille Teilauflistung. Nach Fehler kein weiterer erfolgreicher Capture auf
diesem Objekt: auch Capture-vor-Open, ungültiger Puffer und erneutes Open sperren
den Zustand dauerhaft; kein versehentlicher Rückgriff auf einen alten Handle. Private synchrone Handle-Konstruktion ist die notwendige
Lebensdauergrundlage: keine asynchrone IO darf geliehene Daten nach Return nutzen.
EN: Four necessary production platform unsafe blocks: CreateFileW, sole File
ownership transfer, synchronous NtQueryDirectoryFile and documented scalar
RtlNtStatusToDosError. SDK Default/union-zero call sites use safe Rust (the pinned SDK Default
implementation contains inherited unsafe, not a new project block);
fieldwise volatile counters plus complete Root allocation/padding wipe.
No root unsafe, new syscall numbers, privilege or host-policy change.

DE: Optionale native-memory-fixture ergänzt eine ausschließlich lesende eigene
Handle-Zählung mit einem begründeten FFI-Block. Keine Speicherinhalte, fremden
Prozesse oder Rechteänderungen. Neues u32-Workspace-Marker nutzt dieselbe
vorhandene primitive vollständige Wipe-/Unlock-Implementierung; tatsächlicher
Owner-/Move-/Zeroize-Test erweitert, kein Klartext-Vec-Fallback.
EN: Fixtures use actual native names, including an unpaired UTF16 surrogate,
public std reference names, physically observed protected SDK/output pages,
empty/missing/NUL/regular-file/reparse-leaf, poisoned caller state and a genuinely
too-small kernel buffer. Errors
must never become EOF or resumable success. A bounded own Windows child checks
exact own handle/locked-page cleanup after success, native failure and unwind.
These are public fixtures, not a plaintext export path for production metadata.

## Remaining / Noch offen

DE: Vollständige native Fixture-Abnahme, kontrollierter Packed-Record-Parser,
geschützter UTF16/WTF8-Sortier-/Skip-Pfad und tatsächliche Windows-Walker-Caller
müssen noch folgen. Kein M1/M3-/R7/R8-Abschluss. CLI-/JSON-/Wire-Verträge, ganze
Prozess-/Dump-/Helper-/Host-Verträge und restliche Metadaten weiter erforderlich.
EN: OS namespace/service internals and compiler/register boundaries stay explicit;
known ordinary application buffers are not relabelled external. No partial merge.

Sources / Quellen:
- https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
- https://learn.microsoft.com/en-us/windows/win32/fileio/synchronous-and-asynchronous-i-o
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerydirectoryfile
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_names_information
- Existing pinned windows-sys0.61.2 declarations and SDK record defaults.

## Local checkpoint / Lokaler Checkpoint

DE: windows-directory-v4 besteht14 Kommandos bei908 unveränderten Rust-/Manifest-
Hashes: zwei strenge Plattform-Lints, vier Root-Lints mit/ohne API für Linux und
Windows-GNU; je8 tatsächliche Workspace-Gruppen samt echten Verweigerungskindern.
Fmt/Dateilimits/Provider-/Angriffsmatrix-/Diff-Gates unverändert bestanden.
EN: All168 locked package entries and full Cargo.lock are byte-identical to8ca6fb7.
Actual opened-handle metadata reuses the previously verified protected SDK query,
with no extra FFI block or second path open. Directory access requests only
LIST_DIRECTORY|SYNCHRONIZE. Native aae9a full logs pass: Linux22/ARM988 tests each,
latest1897 and Windows1708, zero failures. All six actual Windows SDK parent
cases execute in both feature configurations; all25 checks pass. Production
traversal is a separate follow-up: WINDOWS_TRAVERSAL_VALIDATION.md. No whole
R7/R8 acceptance is claimed.
