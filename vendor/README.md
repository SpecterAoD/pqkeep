# Pinned provider patches / Gepinnte Provider-Anpassungen

DE: Alle Pakete hier erscheinen auf crates.io als `pqkeep-<Name>` ([Übersicht](https://crates.io/users/SpecterAoD));
der Quelltext liegt ausschließlich in diesem Repository.
EN: All packages here are published on crates.io as `pqkeep-<name>` ([overview](https://crates.io/users/SpecterAoD));
the source lives only in this repository.

DE: Ausgangspunkt sind exakt die bereits verwendeten Cargo-Versionen. Die SHA-256-Werte
aller unveränderten Ausgangsdateien stehen in `upstream-sha256.json`; vollständige Original-
Lizenztexte bleiben erhalten. Keine Algorithmen, Konstanten oder Formatbytes wurden geändert.
Die Änderungen sind Teil des Sicherheitsreviews und werden nicht als unveränderte Upstream-
Artefakte ausgegeben. SBOM/Cargo-Metadaten kennzeichnen diese Pakete als lokale Pfadquellen.

EN: These are the exact previously used Cargo versions. Original source hashes and complete
license texts are retained. These reviewed local path packages are explicitly modified providers,
not pristine upstream artifacts. Algorithms, constants and file-format bytes are unchanged.

| Package | Upstream | Narrow patch / begrenzte Änderung |
|---|---|---|
| [`pqkeep-hmac`](https://crates.io/crates/pqkeep-hmac) 0.13.0 | RustCrypto/MACs, MIT OR Apache-2.0 | In-place rekey/finalize using caller-provided scratch; restore the inner keyed state after in-place finalize; zeroize opad on Drop and keyed state on explicit wipe. Existing API preserved. |
| [`pqkeep-hkdf`](https://crates.io/crates/pqkeep-hkdf) 0.13.0 | RustCrypto/KDFs, MIT OR Apache-2.0 | Allocation-free first HKDF block over caller-owned HMAC/PRK/output. Same extract/expand steps; no hidden PRK or cloned keyed state. Existing API preserved. |
| [`pqkeep-argon2`](https://crates.io/crates/pqkeep-argon2) 0.6.0 | RustCrypto/password-hashes, MIT OR Apache-2.0 | Borrowed complete operation storage and one prelocked worker per lane; final block/byte scratch wiped before return, including error/unwind; original parallel scheduler and AVX2 dispatch retained. |
| [`pqkeep-blake2`](https://crates.io/crates/pqkeep-blake2) 0.11.0 | RustCrypto/hashes, MIT OR Apache-2.0 | Inline compression/message scratch, borrowed vector operations and lazy buffered output; ordinary APIs preserved. |
| [`pqkeep-base64ct`](https://crates.io/crates/pqkeep-base64ct) 1.8.3 | RustCrypto/formats, MIT OR Apache-2.0 | Borrowed remainder scratch for private token encoding; shared original alphabet/padding, safe UTF-8 view, ordinary APIs preserved. |

DE: Der Token-Einstieg leiht exakt sieben vorab gesperrte SecretBytes an Base64.
Quelldaten und Ausgabe sind ebenfalls gesperrt. Löschen erfolgt vor Unlock/Free,
auch bei Fehler/Unwind; Sperrfehler verweigern ohne gewöhnlichen Encoder-Fallback.
Die gewöhnlichen Base64-APIs bleiben für öffentliche Hüllfelder/Skripte erhalten.
EN: Complete production modules/licenses come from the checksum-verified1.8.3 archive.
The inherited decode/string unsafe remains outside the protected token path; one
inherited encode UTF-8 cast is removed. No newly authored unsafe. Registry copies
of the same version still serve unchanged transitive password-hash/DER APIs; Root
never uses those APIs for private seed/token encoding. No global patch assumption.

DE: Das aktuelle Format braucht genau 32 HKDF-Bytes = einen SHA3-256-Block. Der neue
HKDF-Einstieg ist ausdrücklich darauf begrenzt, kein neuer allgemeiner KDF-Baukasten.
HMAC-Zustand und Scratch/PRK/Ausgabe liegen in typisierten gesperrten SecretBuffer-Instanzen.
Provider-Hashzustände verwenden aktiviertes SHA3-zeroize. Die Herkunft ist die Cargo-Registry
der Versionsnummern aus dem Ausgangs-Lockfile; dessen Checksummen bleiben im Git-Verlauf.

EN: Current formats need exactly one 32-byte SHA3-256 HKDF block. The added entry point is
limited to that operation. HMAC state, scratch, PRK and output use locked typed SecretBuffer
storage. SHA3 zeroize is enabled. Source originates from the versions in the baseline lockfile.

DE: Tests vergleichen gegen die unveränderte Upstream-API an HMAC-Blockgrenzen und gegen
bestehende unabhängige v2-KATs. Vollständige Linux-/Windows-Regressionsprüfungen und das
Lizenzinventar sind vor Merge erforderlich. Kein Test darf eine fehlgeschlagene Sperre umgehen.
EN: Test against unchanged upstream APIs at HMAC boundaries and existing independent v2 KATs;
require full Linux/Windows regressions and license inventory before merge. Never bypass failed locks.

DE: Direkte versionierte Pfadabhängigkeiten gelten auch für externe Consumer und den
separaten Fuzz-Workspace; kein nur im Root wirksames Cargo-Patch. Das Projekt bleibt
`publish = false`. Vor einer Crates.io-Veröffentlichung (#71) müssen diese Provider
über einen gesondert geprüften Veröffentlichungsweg verfügbar sein.
EN: Direct versioned path dependencies also apply to external consumers and the separate
fuzz workspace. Publishing remains disabled; #71 requires a reviewed provider publication path.

DE: Für den unveränderten Sonar-Duplikationsgrenzwert wurden die byteidentischen
BSD-Protection-Flag-Abbildungen samt identischen Tests einmalig in `bsd_protection.rs`
zusammengeführt. Beide OS-Module inkludieren exakt denselben bisherigen Code; keine neue
FFI, keine geänderte Abbildung, kein Linux-/Windows-Laufzeitpfad. Die Gleichheit beider
ursprünglichen Kopien wurde vor der Extraktion geprüft. Native BSD-Abnahme wird nicht behauptet.
EN: Consolidate byte-identical BSD protection mappings/tests into a shared include, preserving
code and the unchanged duplication threshold. No new FFI, mapping or Linux/Windows behavior;
verify both original copies identical before extraction. No native BSD test claim.

#147 protected ingress / geschützter Eingang:
- DE: Additive SliceRead-Vorbereitung: Host sperrt öffentlichen leeren Parser vor
  Scratch-Reservierung; erst nach vollem Payload-Schutz wird Quelle direkt gebunden.
  EN: In-place one-shot protected parser binding; no scratch Vec escape, unchanged
  ordinary algorithms and diagnostics. Private positions discarded before retention.
  DE/EN: SliceRead and iterative IgnoredAny scratch are bounded by input length,
  not recursion128. Extended numeric modes and disabled recursion limits are refused.
- [`pqkeep-serde_json`](https://crates.io/crates/pqkeep-serde_json) 1.0.157: opt-in caller-locked bounded SliceRead scratch with a wipe-before-
  release callback. No parser/escape/algorithm replacement. Extended numeric modes are
  rejected by this entry point; even rejected pre-populated scratch is wiped before protection
  release. The ordinary upstream API stays available for public data.

DE: Originalarchive gegen Ausgangs-Cargo.lock-Prüfsummen verifiziert. Original-Lizenztexte
MIT OR Apache-2.0 (serde_json) bleiben unverändert erhalten.
Alle Originaldateien in upstream-sha256.json, jede konkrete Abweichung/Zusatzdatei in
patches-sha256.json. Protokoll-/Speicherprüfungen und native CI vor Abnahme erforderlich;
keine Root-only-Ausnahme, Scanner-Unterdrückung oder neue Privilegien.
EN: Preserve original licenses and per-file provenance; actual native validation remains
required. Package versions and parsing algorithms are unchanged. These are modified local
providers and remain subject to the separate publication-route issue71, not crates.io releases.
DE: Der synchrone geschützte serde_json-Eingang redigiert nun auch Fehler, bevor ein
Display-Wert in einen normalen Fehler-String formatiert werden könnte. Threadgebundener
RAII-Scope wird bei Erfolg/Fehler/Unwind wiederhergestellt; normale Parseraufrufe behalten
ihre bisherigen Fehlermeldungen. Kein beweglicher/async gespeicherter Schutz-Scope.
EN: Protected parsing prevents pre-sanitization error-message copies; formatter probes
and ordinary-error restoration tests exercise the actual provider error constructor.

## Private Argon2 storage / Private Argon2-Flächen

DE: Beide Subsets enthalten alle Produktionsmodule und Original-Lizenzen; nur
Dev-/Test-/Bench-Targets und zwei reine Argon2-Inline-Test-Suffixe fehlen. Root
sperrt Blockspeicher, vollständigen Operationszustand und sämtliche Lane-Worker
vor privater Verarbeitung. AD wird direkt geliehen, nicht mehr privat in Params
kopiert. BLAKE2b Initial-/Final-/long-Hash, Erst-/Schlussblöcke und R/Ergebnis sind
feste Inline-Flächen. Private Byte-/Vektorkonvertierungen geben keine Arrays zurück.
EN: Shared original arithmetic uses borrowed scalar/vector destinations. Compression
message words, four working vectors and the gathered message vector are inline.
Little-endian word framing writes directly into the prelocked lazy buffer. Default
state/constructors contain public IV/zero values; ordinary APIs remain compatible.

DE: Der originale Segment-Scheduler und seine Bounds-/Alias-Prüfungen bleiben
byteidentisch. Exklusive Worker-Slice-Leihe und eigener Inline-Mutex je Lane
bewahren die bisherige Parallelität; keine globale Serialisierung oder kleinere
Parameter. Belegung/Gift werden verweigert, Giftzustand nur gelöscht. Fortschritt
und tatsächliche AVX2-Auswahl können ohne private Inhalte validiert werden.
EN: Two existing AVX2 unsafe sites accept borrowed R/output instead of returning
a private Block. The same feature detection and target-feature boundary remain;
no additional unsafe boundary. New protected modules and Root add no unsafe code.
Inherited allocator/segment unsafe remains for existing APIs. This is not a formal
soundness proof or an unsafe-free dependency claim. Native acceptance is required.

DE: Aktueller R6-Gesamtstand: [Provider-Abnahmematrix](../docs/en/security/archive/PROVIDER_LIFETIME_VALIDATION.md).
Frühere OPEN-/Teilnachweise hier sind historische Zwischenstände.
EN: The current complete matrix supersedes earlier scoped provider status,
without asserting complete R7/R8 or whole-issue147 remediation.
