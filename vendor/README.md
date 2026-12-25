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
