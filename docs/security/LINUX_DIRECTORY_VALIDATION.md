# Protected Linux source traversal / Gesperrte Linux-Quelltraversierung

DE: M1/M2/M3-Teil im gemeinsamen Draft355. Die tatsächlich benutzte Linux-
Traversierung liest nicht mehr über std::read_dir/DirEntry/file_name oder einen
gewöhnlichen PathBuf-/Vec-Stack. Vorhandenes rustix1.1.6 RawDir liest Kernel-
Records direkt in einen vorab gesperrten Caller-Puffer. Pufferdescriptor, konkreter
RawDir einschließlich FD/Offset/Geometrie und konkreter RawDirEntry werden jeweils
vor privater Befüllung gesperrt. Leere öffentliche Initialisierung ist fallibel;
keine nachträgliche Sperre bereits privater Daten, keine neue eigene unsafe-Stelle.
EN: Existing SecretWorkspace<MaybeUninit<u8>> avoids a large stack array without
casts or new FFI. Buffer capacity covers u16 d_reclen plus Rustix alignment;
actual errors propagate instead of silently truncating. Existing getdents64/
openat sandbox rules stay unchanged. RawDir's inherited kernel/unsafe contract
is explicitly reviewed, not claimed to be newly unsafe-free transitively.

DE: Native Blattnamen, Verzeichnisflags, Permutation, Wachstums-/Sortierzustand
und tatsächlicher Traversierungscursor in geschützten Arenen; feldweise fallible
Kopien zwischen gesperrten Zielen, alte Sammlung bei Fehler erhalten. Indizes
anstatt privater Record-Scratcharrays sortieren, gleiche Namen stabil. Native
Bytes einschließlich Nicht-UTF8 exakt erhalten. Pfade direkt gesperrt anfügen;
Unix-Path-Views nur ausleihen, keine OsString-/PathBuf-Kopie. Relative gültige
Namen und verlustbehaftete Skip-Namen über vorhandene ConfidentialText-Owner.
EN: Reuse the existing protected index-heapsort pattern with native byte keys.
Kernel dot entries are filtered. Inspect actual no-follow metadata, preserving
file/directory/symlink/special classification. Process all direct children before
alphabetical depth-first recursion, then globally sort source records as before.
Existing portable length/depth/entry bounds remain. Recursion owns protected
collections, with no ordinary collection of private traversal records.

DE: Native Verzeichnisöffnung verweigert Symlink-Blätter mit O_NOFOLLOW. Das
ist kein vollständiger Quelle-Race338-Abschluss: Vorfahren-/Leaf-Bindung und der
spätere Datei-Open müssen weiterhin gemeinsam abgesichert werden. Windows
verwendet noch den bisherigen Walker und braucht einen eigenen verifizierten
SDK-Pfad. Private CLI-Argument-/Ziel-/Report-/Transport- und Helper-/Hostverträge
sind nicht durch diese Linux-Teilbehebung geschlossen.
EN: OS filesystem namespace and compiler/register/temporary scalar borrows are
explicit boundaries. No private std internal buffer is relabelled caller-owned.
No public wire/JSON schema, package dependency, privilege or host policy changes.

## Actual tests / Tatsächliche Tests

DE: Tatsächliche Kernel-Namen gegen öffentliche std-Fixtures vergleichen;
lebende Puffer-/Owner-/Iterator-/Record-Sperren einschließlich Kernel-smaps.
65-Namen-Grenzen, Byte-/stabile Gleichnamensortierung, Verzeichnisflags, rewind,
NUL-/Slash-Verweigerung und Wiederverwendung. Echte eigene begrenzte Kinder:
Consumer-Fehler, Panic/Unwind, reale Namensarena-Verweigerung nach erstem
übernommenen Kernel-Eintrag, Verweigerung vor Ingress und partielle Wachstumskopie.
Registry-Seiten, Kernel-VmLck und eigene FD-Zahl nach Drop exakt Baseline;
Elternlimit unverändert. Keine Verweigerung nur aus einem Budgetwert ableiten:
kleine neue Owner dürfen bereits gesperrte Seiten teilen, ohne einen neuen
Kernel-Lock zu brauchen. Ursprüngliche fehlgeschlagene Testannahme bleibt erhalten.
EN: The corrected test requires actual MemoryLock, an already retained first
entry and complete cleanup. Actual file/directory/dangling-link/FIFO/non-UTF8/
invalid-name tree, original skip order and maximum64-component boundary pass.
NUL directory inputs preserve Io(InvalidInput), not an undocumented API change.
Source-bound linux-directory-v1:16 commands and906 unchanged Rust/manifest
hashes pass; four strict root/two platform lints,107 file groups per feature
configuration and69 selected integration cases. All actual own-child calls
execute through their parents;14 explicit child/race entries remain ignored.
Root/platform fmt, limits, vendor/matrix and diff pass. Native8ca6fb7 full Rust logs pass: Linux22/ARM988 tests each, latest1897,
Windows1696; zero failures. Actual new Linux parents/depth cases run on both
architectures; Windows is compatibility-only. Complete hashed logs retained.

Sources / Quellen:
- Existing pinned rustix1.1.6 src/fs/raw_dir.rs and backend getdents implementation.
- Existing pinned zeroize1.9.2 MaybeUninit/slice volatile zeroization.
- https://man7.org/linux/man-pages/man2/getdents.2.html
