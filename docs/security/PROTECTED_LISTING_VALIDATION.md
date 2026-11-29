# Protected listing owner / Geschuetzter Listing-Owner

DE: M5-Teil im gemeinsamen Draft355, kein Gesamtabschluss von R7/R8. Der
tatsaechliche aeussere Listing-State enthaelt die konkrete Sammlungs-/Berichts-
praesenz, das kumulierte UTF8-Pfadbytebudget und dessen geprueften Rechenscratch.
Alle Felder gemeinsam vor privater Befuellung in SecretState sperren. Aussen
bleibt nur der opake stabile Owner; kein Default, Clone oder oeffentliches Feld.
EN: Existing inner record/name/report storage stays protected. Protecting an
inner allocation never justified leaving its private outer descriptor or budget
in ordinary retained state. Scalar ABI/compiler temporaries remain explicit.

## Actual producer and callers / Tatsaechlicher Produzent und Aufrufer

DE: list() bereitet den vollstaendigen leeren Owner vor scan::read und jedem
Quellzugriff vor. Scan fuellt die Eintraege direkt ueber den gesperrten State,
prueft Byte-/Eintragsgrenzen und veraendert das sichtbare Budget erst nach
erfolgreicher Slotkopie. Kein gewoehnlicher Pending oder lokaler total-Zaehler.
Bericht nach vollstaendiger Pruefung als opaken Owner in den gesperrten State
uebernehmen; kein Teilergebnis bei Fehler. Bestehende v1/v2-Authentisierung,
Grenzen, Sortierung und No-extraction-Vertrag unveraendert.
EN: Listing::empty() is fallible. Listing::from_parts(entries, report) locks
a public-empty destination before taking caller-owned handles; caller source
allocations remain the caller's responsibility. This constructor makes no
authentication claim. Explicit entries()/report() getters borrow existing
protected owners. CLI text/JSON and all integration callers migrate together.

DE: Beim Loeschen verschachtelte Sammlung freigeben und Bericht an Ort und
Stelle zuruecksetzen; keine fallible Ersatzallokation im Destruktor. Budget
und Scratch zeroizen. SecretState loescht danach die gesamte Allokation samt
Padding vor Unlock/Free. Redigiertes Debug; Gleichheit bleibt inhaltsbezogen.
EN: No new unsafe, dependency, platform FFI or cryptographic change. No wire,
CLI text or JSON schema migration; this is the approved fallible Rust API change.

## Tests and acceptance / Tests und Abnahme

DE: Physische Sperre des kompletten States und seiner Felder vor/nach Befuellung
und Move pruefen; Windows fragt die tatsaechlichen lebenden Seiten ab. Explizites
Zeroize loescht Sammlungs-/Berichtsinhalt und beide Budgetfelder bei bestehender
Sperre. Bestehende exakte Eintrags-/UTF8-Budgets und Ueberlaeufe bleiben getestet.
EN: A bounded own child verifies unwind and exact registry/kernel-lock cleanup.
Another own Linux child lowers only its soft memlock limit and retains successful
empty owners until actual MemoryLock. Existing populated listing stays unchanged;
the actual list() entry point refuses even an absent source with MemoryLock
before filesystem ingress. No inference from numeric zero budget; parent limits
remain unchanged. Ignored child entry points are not counted as passed tests.

DE: Erster Fokuslauf: neun Gruppen erfolgreich, darunter vier neue Owner-/
Verweigerungs-/Wipe-/Unwindfaelle und fuenf vorhandene Budget-/Arenafaelle.
Integrierter17-Kommandos-Lauf auf930 unveraenderten Rust-/Manifest-Hashes
erfolgreich: vier strenge Root-Lints Linux/Windows mit/ohne API, sechs CLI-
gruppen, zehn Encoder- und123 Dateigruppen je Konfiguration sowie20
Listing-/Malicious-Integrationen in fuenf Gruppen, Fmt/Limits/Vendor/Matrix/
Diff und echte Paketmitgliedschaft. Exakte native Abnahme noch ausstehend.
EN: Local focused success and cross-compilation do not replace final native
Linux/Windows/ARM64, both feature configurations, MSRV/audit/history/eight fuzz
targets. Keep joint R7/R8 and all other rows open until actual acceptance.

## Remaining / Weiter offen

DE/EN: Other CLI/check/report/context/progress/API transport, source ingress,
target/temp/cleanup/identity, full verified process/native password helpers
and explicit library-host contracts remain OPEN. ConfidentialEntries supplied
independently by external callers still has an explicit source-owner contract.
Source-race338 remains open; no partial Main merge or host/Registry/account change.

## Native checkpoint4ffcd05 / Nativer Checkpoint4ffcd05

DE: Alle25 Checks erfolgreich. Vollstaendige vier native Rust-Protokolle mit
Job-Head/Hash geprueft: Linux22/ARM/latest je1955 Tests/240 Gruppen,
Windows1780/243, null Fehler. Beide Featurekonfigurationen ueberall erfolgreich;
tatsaechliche Listing-Owner-Faelle achtmal je Linux-Plattform und sechsmal auf
Windows ausgefuehrt, ignorierte Kind-Einstiege nicht als Pass gezaehlt.
EN: Full independent bundle restore, strict fsck/all blobs/modes and isolated
reverse index restore exact Main363 tree. Evidence protected-listing-owner-4ffc-
native-summary, full logs/job manifests/final-checks and independent-proof.
Other M3/M5/M7 and full process/helper/host rows remain open; no joint closure.
