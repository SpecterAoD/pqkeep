# Protected report retention / Geschützte Berichtsretention

DE: Lokaler M5-Teil des gemeinsamen R7/R8-Draft355. Keine Gesamtfreigabe:
CLI-/JSON-/Format-/Transportpuffer und übrige Prozess-/Helper-/Host-Verträge
bleiben ausdrücklich erforderlich. Implementierung und Abnahme unterscheiden.
EN: Protect the actual retained report, not only its nested identity/path bytes.
Root forbid(unsafe_code), wire bytes, CLI text and JSON schemas remain required.

## Actual record / Tatsächlicher Record

DE: Dateizahl, Ordnerzahl, Bytezahl, geprüfte Rechenscratchfelder, konkrete
Skip-Sammlung und Option des Absenders gemeinsam vor privater Befüllung in
SecretState sperren. Außen bleibt ein opaker Owner. Auch die Absenderpräsenz
und der Skip-Descriptor dürfen nicht als gewöhnlicher Report-Record verbleiben.
Keine frei kopierbaren Felder, kein Clone und kein infallibles Default.
EN: Construct only the public-empty State before locking. Fallible empty()
allocates no private record first. with_counts() copies caller-provided scalar
counts only after empty() succeeds; it does not prove authentication. Explicit
files()/directories()/bytes()/skipped()/signer() getters disclose metadata.
Scalar ABI/compiler copies remain explicit; known retained buffers are not
relabelled compiler temporaries.

DE: Rechenüberläufe fehlschlagen lassen, bevor sichtbare bisherige Zähler geändert
werden. Beide Dateizähl-/Summenergebnisse in geschützten Scratchfeldern prüfen.
Zeroize löscht Zähler/Scratch und verschachtelte private Owner; SecretState
löscht danach die volle frühere Allokation einschließlich Padding vor Unlock.
Debug bleibt redigiert. Ein Move verschiebt nur den opaken Owner.
EN: Report allocation happens before producer output, not after publish/flush.
Encryption, extraction, authenticated scan/check/list and stream producers migrate
together. The stream's ordinary retained total is replaced by the protected
report count. No change to algorithms, KDF parameters or archive formats.

## Rust migration / Rust-Migration

DE: Report::default() und Struct-Literale ersetzen durch Report::empty()? bzw.
Report::with_counts(files, directories, bytes)?. Feldzugriffe durch obige Getter
ersetzen; signer() liefert Option<&SignedBy>, skipped() leiht die Sammlung aus.
Vorhandene Aufrufer/Tests einschließlich mehrzeiliger Methodenkaskaden gemeinsam
abgleichen. Diese fallible Metadaten-Typmigration ist Teil des freigegebenen Plans.
EN: CLI callers preserve the same JSON field names, numeric values, null signer
and text counts. They still require separate protected formatting/escaping and
transport workspaces. Copying a count into an ordinary serialization Summary or
serde_json::Value is not declared safe by protecting its source report.

## Evidence still required / Noch erforderliche Nachweise

DE: Neue Tests prüfen den tatsächlichen vollständigen Record und seine Felder,
Move, bewusstes Ausleihen, redigiertes Debug, Gleichheit, Überläufe und expliziten
Wipe während lebender Sperre. Begrenzte eigene Kinder prüfen Unwind/Cleanup und
exakte Sperr-/Linux-Kernel-Baseline. Reale Linux-Factory-Verweigerung durch nur
im eigenen Kind gesenktes Memlock-Limit; keine Verweigerung bloß aus Limit0
ableiten, da kleine Owner bereits gesperrte Seiten teilen können. Erfolgreiche
leere Owner bis zu tatsächlichem MemoryLock halten, alten privaten Bericht
weiter geschützt/inhaltlich unverändert prüfen, danach Baseline wieder erreichen.
EN: Parent limits remain unchanged. Windows tests must physically observe the
actual report allocation, not infer a lock from a wrapper type. Native Linux,
Windows and ARM64 and both feature configurations remain mandatory.

DE: Isolierter protected-report-focused-v3 besteht8 Kommandos mit910
unveränderten Rust-/Manifest-Hashes: fünf tatsächliche Reportgruppen samt beiden
begrenzten Kindern, vier strenge Root-Lints für Linux/Windows mit/ohne API,
Fmt/Limits/Diff. Reale Stream-API unter echter Sperrverweigerung aufgerufen:
kein Source-Read, Target-Write oder Flush, Standard-KDF-Parameter unverändert.
Vorherige Lintfehler in Testaufrufern ohne neue Allow-Ausnahmen behoben und
Fehlerprotokolle behalten. Integrierte Gesamt-/native Abnahme steht aus; noch
nicht veröffentlicht. Kein R7/R8-Gesamtabschluss.
EN: No new dependency, unsafe, privileged test, installation or Main merge.

DE: Integrierter protected-report-integrated-v1 besteht alle17 Kommandos auf920
unveränderten Rust-/Manifest-Hashes nach konfliktfreiem Main361-/Windows-Abgleich:
sechs strenge Lints, acht Plattformtests, je116 Dateitests mit/ohne API und70
Integrationen in16 Gruppen. Tatsächlicher Kill-/No-leftover-Test erfolgreich;
16 explizite Kind-/Race-Einstiege pro Dateilauf bleiben sichtbar ignoriert,
ihre vorgesehenen Eltern führen die eigenen begrenzten Kinder tatsächlich aus.
Vendor-/Angriffsmatrix-/Lizenzprüfer, Format/Limits/Diff erfolgreich.
EN: Three actual list output unit tests also pass: borrowed schema/escaping,
terminal quoting and write/flush failures. Additional list/check/stream acceptance passes27 integrations in seven groups
on the same920 unchanged source hashes. Both source-bound commands pass.
Complete native report acceptance remains pending.
