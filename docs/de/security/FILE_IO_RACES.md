# Datei-Races (#338)

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/security/FILE_IO_RACES.md) | **Deutsch**

**Stand (11.12.2026):** Alle vier Teile von #338 sind gemergt (#434, #440, #445, #447). Vorarbeiten:
Race-Tests und Bedrohungsmodell (#357), handlebasierte Ausgabe unter Linux und Windows (#358, #361,
#362, behoben GHSA-9vh5-2vch-2r68 in beta.6/beta.7), race-sichere Quellen und Reste-Erkennung (#365,
#366). Die in der Gesamtprüfung #405 bestätigten Rennen werden als GHSA-6j9f-7455-2j72 geführt.

## Bedrohungsmodell

In einen *vertrauenswürdigen* Ordner schreibt nur der Benutzer; Rennen dort sind eine Frage der
Robustheit, keine Angriffsfläche. In einem *fremd beschreibbaren* Ordner kann ein anderes lokales
Konto im Quell- oder Zielordner Einträge anlegen, löschen und umbenennen (geteilte, synchronisierte
oder Austauschordner). Root, Administratoren und andere Prozesse unter dem eigenen Konto liegen
außerhalb.

Ziele: (1) nie etwas anderes als die geprüfte Quelle lesen und verschlüsseln; (2) nie ein fremdes
Ziel überschreiben oder ersetzen; (3) nie außerhalb des gewählten Pfads schreiben; (4) nie
ungeprüften Klartext unter dem Zielnamen veröffentlichen; (5) nach einem Abbruch kein benannter
Klartext-Rest, wo das Dateisystem es erlaubt; (6) nur eigene Objekte aufräumen; (7) geheime Ausgaben
nur dort, wo andere Konten sie nicht lesen können.

## Ausgabe (Ziele)

- **Linux:** Datei- und Stromziele sind namenlos (`O_TMPFILE`) und werden per `linkat` über den
  offenen Deskriptor veröffentlicht; das scheitert, wenn das Ziel existiert. Ordner werden über ihren
  Deskriptor beschrieben (`/proc/self/fd/N`) und per `renameat2(RENAME_NOREPLACE)` veröffentlicht.
  Jede Veröffentlichung wird gegen Gerät und Inode geprüft.
- **Benannte Zwischendateien** (Schlüssel- und Faktordateien, Datei-Rückfall ohne `O_TMPFILE`) und
  das Ersetzen einer Schlüsseldatei gibt es nur in Ordnern, die nicht fremd beschreibbar sind:
  Eigentümer ist der Benutzer oder root und – ohne Sticky-Bit – weder „andere“ noch eine andere als
  die private Gruppe des Benutzers noch eine Zugriffs-ACL dürfen schreiben (`fs_policy`). Sonst wird
  abgelehnt, bevor etwas geschrieben wird („Zielordner ist für andere Konten beschreibbar“).
- **Ohne `RENAME_NOREPLACE`** (z. B. FAT): „prüfen, dann umbenennen“ nur, wo kein fremdes Konto
  Einträge anlegen kann – auch nicht in Sticky-Ordnern. Unter vfat gilt `EPERM` beim Hardlink als
  „keine Hardlinks“. Rekey bleibt streng (kein Rückfall).
- **Windows:** Ausgaben werden ohne „Löschen teilen“ geöffnet, niemand kann sie umbenennen oder
  ersetzen, solange sie offen sind; Temporärordner bekommen eine geschützte Zugriffsliste
  (Eigentümer, SYSTEM) und eine Eigentümerprüfung auf Datenträgern mit Zugriffslisten;
  Veröffentlichen, Überschreiben und Aufräumen laufen über das Handle; Identität ist Datenträger und
  Datei-Index. Unter FAT32 kann sich dieser Index beim Umbenennen über das Handle ändern: Vor der
  Veröffentlichung gilt die erfasste Identität, danach wird das Ziel mit der aktuellen Identität
  desselben offenen Handles verglichen. Archiv-Unterordner, auch der unter `--original-name`
  veröffentlichte Wurzelordner, erhalten schon beim Anlegen eine eigene geschützte ACL.
- **Aufräumen** nach einem Fehler entfernt nur das eigene Objekt (an Deskriptor bzw. Handle
  gebunden); ein fremder Eintrag unter dem Temporärnamen bleibt unberührt.

## Geheime Ausgaben und Rechte

Klartext (Datei-, Strom- und Ordnerarchive, auch unter dem Originalnamen), Schlüsseldateien,
Rekey-Ausgaben und -Sicherungen sowie Faktordateien prüfen das angelegte Objekt über das Handle,
bevor Geheimes geschrieben wird. Unter Linux werden sie abgelehnt (`readable_by_others`), wo andere
Konten sie lesen oder betreten könnten, z. B. auf FAT mit `fmask`/`dmask` 022; solche Datenträger mit
`umask=077` einhängen. Verschlüsseltes, öffentliche Schlüssel und Signaturen sind nicht betroffen.
Unter Windows werden geheime Dateien mit einer geschützten ACL angelegt, die nur Eigentümer und
SYSTEM vollen Zugriff gewährt; die ACL wird am neuen Handle geprüft, bevor ein geheimes Byte
geschrieben wird. Die Rechte werden nicht vom Zielordner geerbt. Datenträger ohne dauerhafte ACLs
werden abgelehnt, sofern der Aufrufer nicht ausdrücklich
`files::allow_unprotected_target(true)` für den aktuellen Thread setzt. Auf Datenträgern mit
dauerhaften ACLs wird eine neue Datei mit abweichendem Eigentümer oder abweichender DACL immer
abgelehnt; die Freigabe gilt dort nicht. Linux lehnt Ausgaben,
deren tatsächlicher Modus andere Konten zulässt, ebenso standardmäßig ab und erlaubt sie nur mit
dieser Freigabe. Dann können jedes lokale Konto und jeder mit dem Datenträger die Ausgabe lesen.
Der Aufrufer muss den vorherigen Freigabezustand nach der Operation wiederherstellen. Die CLI
lehnt standardmäßig mit Exit-Code 8 ab; Terminal und Kontextmenü fragen mit Vorauswahl Nein,
Batch und JSON erfordern `--allow-unprotected-target`. Automatisch wiederholt werden nur Vorgänge
mit einer einzelnen geheimen Ausgabe; bei mehreren Ausgaben oder Rekey ist die Option nötig, damit
ein bereits veröffentlichtes Ergebnis oder Backup nicht erneut verarbeitet wird. Auch Windows-
Zwischenordner für geheime Archive prüfen den Datenträger vor dem Schreiben von Einträgen.
Das Lesen einer Faktordatei mit offenen Rechten folgt derselben Regel: abgelehnt, außer die Freigabe
ist gesetzt; Eigentümer muss weiterhin das aufrufende Konto oder root sein (Windows: eigenes Konto, SYSTEM
oder Administratoren; die Zugriffsliste wird wie die Rechtebits bewertet, #129). Ein Betriebssystemfehler
bei der Prüfung wird durch die Freigabe niemals übergangen.

## Quellen

Jede Quelle wird aus einer Messung erfasst (Art, Identität, Länge: ein `lstat`/`fstatat` unter Unix,
ein Handle ohne Reparse-Folgen unter Windows). Ordner werden ohne Link-Folgen geöffnet, mit der
erfassten Identität verglichen und über ihr Handle aufgelistet; die für einen ausgewählten Ordner
erfasste Identität ist die, gegen die seine Auflistung geprüft wird. Dateien werden ohne Link-Folgen
geöffnet und müssen reguläre Dateien mit erfasster Identität und Größe sein. Jede Abweichung bricht
mit `source_changed` ohne Ausgabe ab. Faktor- und Passphrase-Dateien lehnen unter Linux und Windows
einen Link ab.

Nach dem Lesen eines Archiveintrags müssen Größe, `mtime` und `ctime` der offenen Datei noch dieselben
sein wie davor (#397); sonst ergäbe eine gleichzeitige, gleich lange Änderung ein gültiges Archiv mit
gemischtem Inhalt. Grenzen: Eine Änderung innerhalb eines Zeitstempel-Takts des Kernels oder über
`mmap` vor dem Rückschreiben bleibt unbemerkt; auch eine reine Rechte- oder Linkänderung während des
Lesens bricht ab. Die Befehle für age und OpenPGP haben diese Prüfung nicht. Eine stimmige Sicherung
gerade benutzter Dateien braucht einen Snapshot.

Verschlüsselte Eingaben (`decrypt`, `check`, `list`, `inspect`) dürfen über einen Link erreicht
werden, müssen aber reguläre Dateien sein; eine benannte Pipe oder ein Gerät wird abgewiesen, statt
auf einen Schreiber zu warten (#397). Schlüsseldateien, öffentliche Schlüssel und die Daten für
`sign`/`verify` dürfen weiterhin Pipes sein; dort wartet der Benutzer auf den Schreiber.

## Reste und Hilfswege der CLI

Nach einem erfolgreichen Vorgang sucht die Kommandozeile neben dem Ziel nach Resten früherer Läufe
(`.<ziel>.tmp-<16|32 Hex>`, kein Link, eigenes Konto, älter als zehn Minuten, bei
Ordnern jeder Eintrag darin). Interaktiv folgt eine Rückfrage (Vorauswahl Nein), im Batch-Betrieb nur
ein Hinweis. Das Entfernen ist an das geprüfte Objekt gebunden (`files::Leftover`): unter Linux nur in
nicht fremd beschreibbaren Ordnern, Ordnerinhalt über das Handle; unter Windows über ein Handle ohne
„Löschen teilen“. Der Eigentümer wird beim Finden und erneut vor dem Entfernen am gebundenen Handle
geprüft (#465): Linux UID = effektive UID; Windows Eigentümer-SID = Token-Benutzer oder
Standard-Eigentümer des Prozesses (Administratoren nur bei erhöhtem Lauf). root, SYSTEM und
Administratoren zählen sonst nicht als eigen; FAT hat keinen nachweisbaren Eigentümer, dort werden Reste
nie angeboten. Die Thunar-Sicherung wird exklusiv angelegt und folgt keinem Link; die
Linux-Desktop-Integration und das Windows-Manifest nutzen eigene zufällige Temporärnamen.

## Plattformen

Unterstützt sind nur Linux (x86_64, aarch64) und Windows (x86_64); andere Ziele verweigern den Bau
(#404).

## Native Dateisystemprüfung (#459)

Manuelle native Läufe mit synthetischen Daten (Dezember 2026; Linux Mint 22 mit Kernel 7.0 und voller
Sandbox; Windows 11). Exit-Codes von `decrypt`/`factor` ohne / mit `--allow-unprotected-target`:

| Dateisystem | Ergebnis |
|---|---|
| vfat, exFAT unter Linux (`fmask=022`) | 8 / 0; eine zugestimmte Faktordatei ist nur mit Freigabe lesbar; ein zweites Konto kann zugestimmte Ausgaben lesen |
| vfat, exFAT, ntfs-3g unter Linux (`umask=077`) | 0; Ausgaben `0600`/`0700`, ein zweites Konto wird abgewiesen |
| ntfs-3g ohne Rechteoptionen; Wurzel eines ntfs3-Mounts | als fremd beschreibbar abgelehnt (#338, Exit 1); die Freigabe hebt das nicht auf. ntfs3 ignoriert `umask`/`fmask`/`dmask` für neue Einträge (Kernel 6.8 und 7.0); ein privater Unterordner (`mkdir -m 700`) funktioniert |
| CIFS (Linux-Client, Synology-Freigabe) | Standard `0755`: 8 / 0; `file_mode=0600,dir_mode=0700`: 0, ein zweites lokales Konto wird abgewiesen. Rechte der Freigabe auf dem Server liegen außerhalb von PQKeep |
| exFAT unter Windows (VHDX) | 8 / 0; keine ACLs |
| NTFS unter Windows (VHDX) und SMB-Freigabe `\\localhost\…` auf NTFS | 0; nur Eigentümer und SYSTEM; ein zweites Konto wird über SMB und lokal abgewiesen |

Seit #129 prüft Windows beim Lesen von Faktor-, Passphrase- und Schlüsseldateien Eigentümer und Zugriffsliste (Schlüsseldateien: nur Warnung, wie unter Linux).

## Verbleibende Grenzen

- Prozesse unter dem eigenen Konto, root und Administratoren liegen außerhalb.
- Windows: NTFS wurde mit einem zweiten Standardkonto geprüft; Ablehnung und ausdrückliche Freigabe
  wurden mit synthetischen Daten auf einer echten FAT32-SD-Karte getestet, exFAT und SMB wie oben. Ein
  Datenträger, der dauerhafte ACL-Unterstützung meldet, sie aber nicht durchsetzt, lässt sich allein
  mit diesem Flag nicht als sicher beweisen.
- Unter Linux wurden ext4, tmpfs, vfat, exFAT, ntfs3, ntfs-3g und CIFS nativ geprüft (Abbilddateien und
  eine Netzwerkfreigabe, siehe oben); physische Wechseldatenträger wurden nicht verwendet.
- Teilt ein anderes Konto die primäre Gruppe (gleiche GID), gilt es nicht als fremd.
- Stromausfall: Klartext-Blöcke können physisch auf dem Datenträger bleiben; Vollverschlüsselung wird
  empfohlen.

## Tests

Deterministische Haltepunkte (nur `cfg(test)`, kein Haken im ausgelieferten Code):
`src/files/race_tests.rs`, `src/files/race_source_tests.rs`, `src/files/race_338_tests.rs`,
`src/files/race_338_fallback_tests.rs`, `src/files/race_338_fat_mask_tests.rs`,
`src/files/output_412_tests.rs`, `platform/pqkeep-platform/src/windows_private_file_tests.rs`,
`src/files/race_338_sources_tests.rs`, `src/envelope/io_race_338_tests.rs`,
`src/envelope/io_windows_338_tests.rs`, `src/cli/temps_tests.rs`, `src/cli/unattended_tests.rs`,
`src/cli/integrate/thunar_tests.rs`, `src/cli/integrate/linux_tests.rs`,
`src/cli/integrate/windows_tests.rs`, `tests/integrity_kill.rs`. Rot-vorher/grün-nachher-Belege und
Mutationsläufe stehen in der Nachweismatrix (QA1-FS-008, QA1-CLAIM-002).
Die nativen FAT32-Rot-Grün-Beobachtungen zu Veröffentlichung und Rekey stehen in
[Issue #412](https://github.com/SpecterAoD/pqkeep/issues/412#issuecomment-7670837605).
