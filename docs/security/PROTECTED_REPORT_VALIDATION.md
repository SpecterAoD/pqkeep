# Protected report retention / Geschützte Berichtsretention

DE: M5-Teil des gemeinsamen R7/R8-Draft355. Keine Gesamtfreigabe:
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

## Checks and local evidence / Prüfungen und lokale Nachweise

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
Fehlerprotokolle behalten. Die folgenden Abschnitte ersetzen diesen lokalen
Zwischenstand durch integrierte/native Nachweise. Kein R7/R8-Gesamtabschluss.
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
The following section records the native acceptance of this component.

## Native acceptance / Native Abnahme

DE: Signierter dd36dc57cf707de04da3c5a36e81cb1eed21a269 besteht alle25 Checks,
einschließlich acht Fuzz-Zielen, MSRV, Audit-/Historienprüfung und genehmigter
eigener Windows-Zugriffsprobe. Vier vollständige native Logs mit Job-Head und
SHA-256 geprüft: Linux22/ARM je997 Tests/121 Gruppen, latest1915/240,
Windows1741/243, null Fehler. Tatsächliche Reportfälle: Linux22/ARM je fünf
im Default-Lauf, latest zehn in beiden Konfigurationen und Windows acht in
beiden Konfigurationen; dort ist die Linux-Verweigerung nicht ausführbar.
EN: Physical Windows record/field/page observations, move/disclosure, checked
overflow, locked wipe and bounded own cleanup/unwind actually run in both
configurations. Ignored child entries are not counted as passed tests. Real
Linux factory denial and zero-I/O stream refusal execute through their parent.
Full CLI/JSON/transport and joint R7/R8 acceptance remain open.

DE: Vollständiges dd36-Bundle unabhängig wiederhergestellt: strict fsck und
komplette Head-/Main-Baum-/Blob-/Modusvergleiche erfolgreich. Separater Reverse-
Index stellt exakt Main361-Baum9959b2be wieder her; keine Arbeitsdatei gelöscht.
EN: protected-report-dd36-independent-restore-proof and retained reverse patch
record the practical code rollback; no production revert or partial Main merge.
