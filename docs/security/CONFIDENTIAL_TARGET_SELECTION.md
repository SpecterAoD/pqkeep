# Confidential original-target selection / Vertrauliche Originalzielwahl

DE: Folgebaustein M3 im gemeinsamen Draft #355 zu #147. Kein Gesamtabschluss
von R7/R8. Keine neuen Abhaengigkeiten, unsafe-Bloecke oder Plattformprivilegien.
EN: M3 follow-up in the joint draft; no whole R7/R8 closure or platform policy change.

## Actual owners / Tatsaechliche Besitzer

DE: `original::Targets` sperrt den vollstaendigen Basis-/Vorschlags-/Auswahlrecord
vor privater Befuellung. Quelle, Elternordner, Dateiname, Basis, vorgeschlagenes
und gewaeltes Ziel verwenden `ConfidentialPath`. Die Auswahlclosure wird nur
geliehen; ihr externer Capture-Speicher wird dadurch nicht nachtraeglich gesperrt.
EN: The actual target record is prelocked before private population. Protected
native owners replace ordinary PathBuf joins and retained target copies. External
callback captures and caller-owned source paths remain the caller's responsibility.

DE: `files::choose_free_target` prueft das Originalziel und danach Nummern2–99.
Konkreter Suchrecord, Nummer/Ziffern und UTF8-Formatpuffer werden vor Befuellung
gesperrt. Metadaten stammen aus dem vorab gesperrten nativen No-follow-Adapter.
Nur NotFound bedeutet frei; Sperr-/IO-Fehler bleiben Fehler. Auch ein haengender
Link ist belegt. Die Wahl reserviert keinen Namen: die bestehende atomare
No-replace-Publikation muss konkurrierende Anlegeversuche weiterhin abweisen.
EN: Selection does not create or reserve a file. Existing atomic no-replace
publication remains the race boundary; selection is never overwrite permission.
Extension numbering and non-Unicode free original paths are retained. Occupied
non-Unicode leaf names have no numbered alternative. Numbered components must
satisfy the existing portable component and protected path-size limits.

## Necessary Rust migration / Erforderliche Rust-Migration

DE: `ChooseTarget` liefert jetzt `Result<Option<ConfidentialPath>>` statt
`Option<PathBuf>`. `decrypt_original` liefert `(ConfidentialPath, Report)`.
EN: For an unchanged selection use
`|path| ConfidentialPath::from_path(path).map(Some)`; for numbered selection use
`files::choose_free_target`. Return `Ok(None)` for no candidate, and propagate
actual errors. Borrow `target.expose()` for filesystem/disclosure calls rather
than creating a new ordinary PathBuf. Use `try_duplicate()?` only when another
protected owner is required. Debug stays redacted; no Clone/Display/Serialize.

DE: CLI-Einzel-/Mehrfach-/JSON-Aufrufer sind gemeinsam migriert. Das geschuetzte
Originalziel wird direkt geliehen, ohne PathBuf-Bruecke. Explizite CLI-/JSON-
Ausgabe und v1–v4-Dateiformate bleiben kompatibel. Die bestehenden allgemeinen
serde/JSON-Ausgabepuffer werden hierdurch noch nicht geschuetzt (M5 bleibt offen).
EN: Callback errors are not converted into absence, a free candidate or a
successful empty path. Existing authentication/publication timing is preserved.

## Verification and remaining scope / Pruefung und Grenzen

DE: Neue Tests pruefen echte Records/Payloads vor/nach Befuellung und Move/Wipe,
unabhaengige Ziffern-/Endungsorakel, alle98 Kollisionen, No-follow-Links,
tatsaechliche Kernel-Sperrverweigerung sowie begrenzte eigene Unwind-Kinder.
Datei- und Ordnerarchive pruefen Callbackfehler/Unwind durch decrypt_original:
keine Klartext-/Temp-Reste, vorhandene Daten unveraendert. Linux-smaps und native
Windows-Abfragen kontrollieren tatsaechliche Seiten; Cross-Clippy ist kein
nativer Windows-Nachweis. Aktuelle Abnahmestufe wird im PR dokumentiert.
EN: General random/default/regular CLI target producers, argument retention,
recursive cleanup, Windows security/hard-link buffers, context/progress/JSON/API
transport and full process/host/native-helper rows remain open. The earlier
output/identity d02153c head passed four full native logs, both feature modes and
eight actual601-second fuzz runs; that evidence does not accept this newer delta.

DE/EN: No partial Main merge. Preserve all source/bundle evidence; final joint
acceptance must use the actual integrated Main ancestry and exact source head.

DE: Lokaler integrierter Quellencheckpoint confidential-targets-integrated-v1:
alle19 Kommandos auf983 unveraenderten Rust-/Cargo-Dateien erfolgreich. Vier
strenge Linux-/Windows-Cross-Lints, beide Featurekonfigurationen: je13 gezielte
Owner-/Fehler-/Unwindfaelle,145 CLI-Tests und25 Integrationsfaelle in sieben
Gruppen. Ignorierte Kind-Einstiege nicht separat als Pass gezaehlt. Native
Windows-/ARM-/Vollabnahme dieses neuen Deltas steht noch aus.
EN: Main documentation through a7c88b0 was merged into these source docs;
all11 v2 documentation/spec tests pass. No Rust/Cargo source changed after
the integrated19-command acceptance. Git ancestry still needs final integration.
