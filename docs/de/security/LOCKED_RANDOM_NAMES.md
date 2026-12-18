# Gesperrte Zufallsnamenerzeugung (#147 R8)

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

Dieser kleine Patch extrahiert ausschließlich die Zufallsnamenerzeugung aus dem
freigegebenen R7/R8-Plan. Bestehende SecretState-, SecretBytes- und ConfidentialText-
Besitzer werden verwendet; keine neuen Abhängigkeiten, unsafe-Stellen,
Hosteinstellungen oder Änderungen an CLI und Dateiformat.

Der gesamte Entropie-/Base32-Akkumulator-/Bitzähler-/Cursor-Record wird vor dem
CSPRNG-Eingang gesperrt. Die Kodierung schreibt direkt in gesperrte SecretBytes,
ohne gewöhnlichen Array-Rückgabewert, String oder format-Zwischenpuffer.
Bestehende Destruktoren löschen Arbeitszustand und Ausgabe vor dem Entsperren.
Öffentliche Nullinitialisierung bereitet nur leeren Speicher vor und ersetzt
niemals die Sperre.

Rust-Aufrufer erhalten von `random_name()` jetzt `Result<ConfidentialText>` und
leihen Text ausdrücklich mit `.expose()?`. Diese fallible API-Migration gehört
zum freigegebenen R7/R8-Vertrag. 128 Zufallsbits, kleingeschriebenes RFC4648-Base32,
Endbits und Endung `.pqkf` bleiben unverändert.

`random_target()` liefert in diesem begrenzten Patch weiterhin PathBuf. Nur ein
NotFound-Ergebnis des Betriebssystems bedeutet einen freien Kandidaten; alle
anderen Metadatenfehler werden weitergegeben. Die Wahl reserviert nichts:
Atomare Veröffentlichung ohne Überschreiben bleibt zwingend. Bestehende Symlinks
gelten als belegt. Die Klassifizierung von Pfadfehlern bleibt eine OS-Grenze;
eine allgemeine Race-Freiheit oder vertrauliche Pfadverwaltung ist nicht behauptet.

Tests prüfen bisherige Kodierungsvektoren, Form/Eindeutigkeit, gesperrte Records/Payloads (unter Linux einschließlich OS-Mapping-Abfrage), begrenzte eigene Unwind-Kinder, echte Linux-Sperrverweigerung bei
unverändertem Elternlimit und Dateisystemfehler ohne Ausgabeerzeugung. Native
Windows-/Linux-Abnahme wird im PR nachgewiesen und hier nicht vorausgesetzt.

Offen bleiben gesperrte Kandidaten-/Eltern-/Suchpfade, übrige CLI-/Kontext-/JSON-/
Transport-/Cleanup-Puffer, verifizierte native Helper, vollständiger Windows-
Prozess-/Hostschutz und gemeinsame R7/R8-Endabnahme. #147 bleibt In Bearbeitung.
