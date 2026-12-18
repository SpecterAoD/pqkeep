# Gesperrte native Pfadowner (#147 R8)

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

Dieser begrenzte Vorbereitungspatch übernimmt den grundlegenden Pfadowner aus dem
freigegebenen gemeinsamen R7/R8-Plan. Er stellt keine produktiven Pfadverbraucher
um und schließt R7/R8 nicht ab.

`ConfidentialPath::from_path()` bereitet nur öffentlichen leeren Zustand vor,
sperrt den gesamten stabilen Owner mit SecretState, allokiert einen genullten
Puffer in nativer Kodierung und sperrt dessen volle tatsächliche Kapazität vor der
Kopie der geliehenen Quelle. Der Sperrrecord wird direkt im gesperrten Owner
befüllt. Allokationsfehler oder unvollständige Sperren führen vor privater Befüllung
zum Fehler; es gibt keinen ungesperrten Ersatzpfad. Die Quelle bleibt Verantwortung
des Aufrufers. Die maximale kodierte Pfadlänge beträgt 1 MiB.

Der Typ implementiert weder Clone noch Display oder Serialisierung.
`try_duplicate()` benötigt ein getrennt gesperrtes Ziel; `expose()` leiht den nativen
Path ausdrücklich aus. Debug ist redigiert. Der Wipe löscht den ganzen Puffer,
Reservekapazität und Kodiercursor vor dem Entsperren. SecretState hält die
Ownersperre über Destruktor und vollständigen Record-Wipe hinweg. Explizites
Zeroize hinterlässt einen gültigen leeren Pfad.

Der Plattformadapter akzeptiert nur vollständige lokale OsStr-Kodierungen oder
UTF-8, keinen beliebigen kodierten Byteimport. Unix leiht sicher über
OsStrExt::from_bytes aus. Auf Nicht-Unix-Systemen ist genau ein isolierter unsafe-
Aufruf von from_encoded_bytes_unchecked erforderlich: Der private Puffer bewahrt
die Kodierungsherkunft derselben Rust-Version/Zielplattform, vollständige
Quellgrenzen und eine ASCII-Grenze vor getrennt kodierten OsStr-Anfügungen. Dadurch
verschmelzen getrennte Windows-Surrogathälften nicht. Die Ausleihdauer verhindert
Mutation/Freigabe. Zeroize setzt die sichtbare Länge vor dem Wipe zurück. Die
Root-Crate behält forbid(unsafe_code). Diese Grenze ist sicherheitsrelevant:
Künftiger Rohbyteimport oder veränderliche Herausgabe erfordern eine neue
Sicherheitsprüfung. Die Abhängigkeit verwendet die bereits gesperrte zeroize-
Version; keine Paketversion oder Vendor-Quelle wird geändert.

Tests prüfen Owner-/Allokationssperren vor Befüllung, Adressstabilität, getrennte
Kopien, Überlänge, leere/gewipte Pfade, begrenzte Unwind-Bereinigung im eigenen Kind,
nicht Unicode-fähige Unix-/Windows-Pfade, Allokations-/Anfügefehler sowie alle
65.536 einzelnen Windows-UTF-16-Einheiten. Linux liest zusätzlich tatsächliche
Sperrflags eigener Mappings zurück. Windows-Ownerprüfungen verwenden derzeit das
bestehende Sperrregister, keine neue Kernel-Rückleseprobe. Die Plattformfixtures
enthalten nur öffentliche Testdaten. Native Abnahme wird im PR dokumentiert;
Cross-Kompilierung ist keine native Ausführung.

Offen bleiben: Pfadverknüpfungen und temporäre Pfaderzeugung, tatsächliche Zufalls-/
Temporärpfadverbraucher, native Metadaten-/Abfragepuffer, CLI-Quellpfade, Helper-/
Prozessunterstützung und integrierte R7/R8-Endabnahme. Kernel-/Compiler-/Register-/
Stackkopien erfasst dieser Owner nicht. #147 bleibt In Bearbeitung.
