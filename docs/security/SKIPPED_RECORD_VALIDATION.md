# Protected skipped records / Geschützte Skip-Records

DE: M1/M5-Teil im gemeinsamen R7/R8-Draft355, kein Abschluss der gesamten Zeilen.
Gewöhnliche Vec<Skipped>-Records und path:String durch begrenzte gesperrte Arena
ersetzen. Konkreter Arenaowner, verwendete Länge, Wachstumscursor und tatsächlicher
Iterator vor privater Befüllung sperren; Pfade sind ConfidentialText. Feldweise
fallible Wachstumskopien zwischen gesperrten Zielen; Fehler erhalten alte Records.
Record/Arenapadding und Cursor vor Unlock löschen, auch bei Fehler/Unwind.
EN: No populated whole-record move, infallible clone, default Serialize or private
Debug. Report Debug is redacted. Existing summary counters and transports still
need separate protection; redaction alone is not complete M5 acceptance.

DE: Ungültige native Namen ohne Cow/String/format!-Zwischenspeicher direkt in
SecretBytes konvertieren. UTF8-Ersatzgrenzen wie std; Windows-Unpaired-Surrogates
wie OsStr::to_string_lossy, nicht wie ungültige UTF8-Bytes. Konkreter EncodeWide-
Iterator samt pending low surrogate vor dem ersten next sperren. Kein privater
decode_utf16-Zwischeniterator. NativePath verwendet denselben gesperrten Encoder.
EN: Valid original bytes, lossy replacement semantics, ordering and skip reasons
stay compatible. std read_dir/DirEntry/file_name/PathBuf and traversal stacks are
still actual internal ordinary buffers; this change does not relabel them external.

## Rust migration / Rust-Migration

DE: Report.skipped ist SkippedEntries statt Vec<Skipped>. len()/is_empty() bleiben;
get(index) und try_iter() liefern Result. Iterator-Items sind Result<&Skipped>;
path() leiht Result<&str>, reason() liefert Result<SkipReason>. Kein Indexzugriff,
Clone oder frei kopierbares path-Feld. CLI-Caller prüfen Records vor erster
Berichtsausgabe und verwenden den bereits gesperrten Cursor nochmals per rewind.
EN: Propagate memory/index/internal errors rather than silently truncate. Tests
copy only public fixture output explicitly. File formats and JSON schemas remain
unchanged. Terminal control escaping and all plain report/stdio/JSON workspaces
remain separate open M5 work; output() is an explicit disclosure, not a claim
that downstream application or OS buffers are locked.

## Verification / Prüfung

DE: Tatsächliches Wachstum über mehrere Arenen, Reihenfolge/rewind, lebende
Record-/Leaf-/Cursor-Sperren und reale Dateisystem-Skips. Linux-Kind verweigert
Wachstum und Iterator-Allokation bei echtem Nullbudget; alte Records erhalten,
Elternlimit unverändert, Registry- und Kernel-VmLck-Baseline nach Unwind exakt.
Windows-SDK-Seitenprüfung beobachtet Arena/Cursor und echten pending surrogate.
EN: Public std oracles cover every byte, malformed/truncated UTF8, deterministic
mixed byte sequences, all unpaired UTF16 surrogate units and actual pairs.
Source-bound skipped-records-v1:16 commands and899 unchanged Rust/manifest hashes
pass. Four strict root and two platform lints;97 file groups per feature config,
69 actual selected integration cases. Nativebd8dfc5 full logs pass: Linux22/ARM978 tests each, latest1877,
Windows1696. Actual physical owner/arena/cursor/pending-surrogate and every
unpaired-surrogate oracle execute. All25 checks pass, including8 fuzz targets
and own reduced Windows access probe. No new unsafe or
package dependency. Mandatory root-forbid, authentication-before-output,
resource limits and previous accepted provider behavior stay intact.
