# Datei-Races

[English](../../en/security/FILE_IO_RACES.md) | **Deutsch**


**Historischer Stand:** 27.11.2026, PR 1 (Bedrohungsmodell und Tests vor den unten beschriebenen Behebungen). Umsetzung in PR 2–5,
Reihenfolge freigegeben: Veröffentlichung Linux → Windows → Quellen → Reste.

## Bedrohungsmodell

- **Vertrauenswürdiger Ordner:** nur der Nutzer selbst schreibt dort (übliches Home). Races
  sind dort keine Angriffsfläche, nur Robustheit (gleichzeitige eigene Prozesse).
- **Fremd beschreibbarer Ordner:** ein anderer lokaler Nutzer oder Prozess darf im Quell- oder
  Zielordner anlegen, löschen und umbenennen (gemeinsame Ordner, synchronisierte Ordner,
  Austauschordner). Root bzw. Administrator ist **nicht** Teil des Modells (kann ohnehin alles).
- **Schutzziele:** (1) nie etwas anderes lesen und verschlüsseln als die geprüfte Quelle,
  (2) nie ein fremdes Ziel überschreiben oder ersetzen, (3) nie außerhalb des gewählten Pfads
  schreiben, (4) nie ungeprüften Klartext unter dem Zielnamen, (5) möglichst kein benannter
  Klartextrest nach Kill.

## Ist-Zustand

| Stelle | Heute | Bewertung | Test (`src/files/race_tests.rs`) |
|---|---|---|---|
| Temporärausgabe anlegen | `create_new` (O_EXCL, folgt keinem Symlink), Zufallsname, Linux 0600, Ordner 0700 | hält | über vorhandene REC-Tests |
| Dateiziel veröffentlichen | Linux: `linkat` auf den **offenen Deskriptor** (`/proc/self/fd/N`), sonst Hardlink über den Namen; scheitert, wenn das Ziel existiert; danach Prüfung von Gerät/Inode | hält, atomar | `file_target_created_before_publish_is_never_overwritten`, `swapped_temp_file_is_never_published` |
| Rückfall ohne Hardlinks (z. B. FAT) | Linux: `renameat2(RENAME_NOREPLACE)`, sonst prüfen und umbenennen; vorher und nachher Prüfung des eigenen Objekts | **behoben** (Linux, wenn das Dateisystem `RENAME_NOREPLACE` kann); sonst – auch Linux bei `EINVAL`/`ENOSYS`, z. B. FAT – prüfen und umbenennen, **offen** (#338) | `fallback_without_hard_links_never_overwrites` |
| Ordnerziel veröffentlichen | Linux: `renameat2(RENAME_NOREPLACE)`, danach Prüfung von Gerät/Inode | **behoben** (Linux, wenn das Dateisystem `RENAME_NOREPLACE` kann); sonst prüfen und umbenennen, **offen** (#338) | `directory_target_created_before_rename_is_not_replaced` |
| Quellen öffnen | Durchlauf hält die Identität jedes Eintrags fest; Dateien mit `O_NOFOLLOW` bzw. ohne Reparse-Folgen geöffnet, müssen reguläre Datei mit gleicher Identität und Größe sein (`src/files/source_open.rs`) | **behoben** (#338 PR 4): getauschter Symlink oder ersetzte Datei → Abbruch `source_changed`, kein Archiv | `source_swapped_for_symlink_is_never_read`, `replaced_source_file_is_detected_on_every_platform` |
| Pfade der Elternordner | Ordner ohne Folgen geöffnet, Identität geprüft, über das Handle aufgelistet (Linux `/proc/self/fd/N`, Kind-Identität relativ zum Handle; Windows: alle besuchten Ordner ohne „Löschen teilen“ offen) | **behoben** (#338 PR 4): ein getauschter Elternordner führt zu fremder Identität → Abbruch | `swapped_parent_directory_is_never_read` |
| Temporärausgabe nach dem Anlegen | Linux: Ordner ohne Symlink-Folgen geöffnet (Eigentümer, 0700 geprüft) und über `/proc/self/fd/N` beschrieben; Dateien über den Deskriptor veröffentlicht; Aufräumen nur des eigenen Objekts | **behoben** (Linux und Windows, GHSA-9vh5-2vch-2r68). Windows: Ausgabe ohne „Löschen teilen“ geöffnet (nicht umbenennbar), Temporärordner mit geschützter Zugriffsliste (nur Eigentümer, SYSTEM) und Eigentümerprüfung nach dem Öffnen (nur auf Datenträgern mit Zugriffslisten; FAT kennt weder Rechte noch Junctions), Veröffentlichen/Überschreiben per Handle, Identität über Datenträger + Datei-Index | `swapped_temp_dir_cannot_redirect_writes`, `swapped_temp_file_is_never_published`, `windows_open_temp_output_cannot_be_renamed`, `windows_replaced_temp_dir_is_rejected` |
| Rest nach Kill | Linux: Datei- und Stromziele namenlos (`O_TMPFILE`), Veröffentlichen per `linkat`; Rückfall auf benannte Datei, wo das Dateisystem es nicht kann | **behoben** für Datei/Strom (Linux); offen: Ordner, Windows | `tests/integrity_kill.rs`, `unnamed_temp_leaves_no_name_after_failure` |

Die ersten drei Lücken waren bereits in [FILE_FORMAT.md](../reference/FILE_FORMAT.md) unter „Grenzen“
dokumentiert. Der Austausch der Temporärausgabe in fremd beschreibbaren Zielordnern ohne
Sticky-Bit (Hinweis aus dem Review von #357; Advisory GHSA-9vh5-2vch-2r68) ist unter Linux
(beta.6) und Windows (beta.7) behoben, ebenso das Ersetzen bei Ordnern und im Rückfallweg, soweit das
Dateisystem `renameat2(RENAME_NOREPLACE)` unterstützt. Die Tests stellen alle Fälle über
Test-Haltepunkte (nur `cfg(test)`, kein produktiver Hook) deterministisch nach; seit PR 4 sind auch die Quellen unter Linux und Windows geschützt, kein Race-Test ist mehr ignoriert.

**Behoben mit #338 PR 1:** die drei in der Gesamtprüfung (#405) bestätigten Rennen. Unter Linux
werden benannte Zwischendateien (Schlüssel-, Faktordateien, Datei-Rückfall ohne `O_TMPFILE`) und
das Ersetzen einer vorhandenen Schlüsseldatei mit „Zielordner für andere Konten beschreibbar“
abgelehnt, bevor die betroffene Datei angelegt oder ersetzt wird (ein Rekey an Ort und Stelle kann
seine Sicherung schon geschrieben haben), wenn der Zielordner fremd beschreibbar ist: Eigentümer ist
ein anderes Konto (nicht root), oder – ohne Sticky-Bit – „andere“, eine andere als die eigene
private Gruppe oder eine Zugriffs-ACL mit Schreibmaske erlauben das Schreiben (eigene
`0775`-Ordner bei umask 0002 ohne solche ACL bleiben nutzbar). Grenze: Ein anderes Konto mit derselben primären
Gruppe (gleiche GID) wird nicht erkannt – in diesem Fall keine gruppenschreibbaren Ordner
verwenden. Ein
Temporärordner beim Entschlüsseln eines Ordners wird nur übernommen, wenn er leer ist (geprüft über
den geöffneten Deskriptor); aufgeräumt wird über den eigenen Deskriptor, danach wird er nur
entfernt, wenn er leer ist; ohne `/proc/self/fd` wird die Ordnerausgabe in fremd beschreibbaren
Ordnern abgelehnt. Unter Windows
löscht das Aufräumen nach einem Fehler die Zwischendatei über ihr Handle, ein Temporärordner wird
geleert, solange sein Handle offen ist. Tests: `src/envelope/io_race_338_tests.rs`,
`src/files/race_338_tests.rs`, `src/envelope/io_windows_338_tests.rs`.

**Behoben mit #338 PR 2:** Auf Linux-Dateisystemen, die `renameat2(RENAME_NOREPLACE)` ablehnen
(`EINVAL`/`ENOSYS`, z. B. FAT), wird der Rückfall „prüfen, dann umbenennen“ von `rename_noreplace`
(Datei-Rückfall und Ordner-Veröffentlichung) nur in Ordnern genutzt, in denen kein fremdes Konto
Einträge anlegen kann – das Sticky-Bit ist hier keine Ausnahme, denn es schützt vorhandene Einträge,
nicht freie Namen; sonst wird vor dem Veröffentlichen abgelehnt. Unter vfat scheitern Hardlinks mit `EPERM` statt
„nicht unterstützt“; das gilt jetzt als „keine Hardlinks“, sodass der abgesicherte Rückfall greift –
vorher scheiterte jede Ausgabe auf einem FAT-Datenträger mit „Zugriff verweigert“. Rekey bleibt streng
(kein Rückfall). Tests: `src/files/race_338_fallback_tests.rs` (Testschalter „kein `RENAME_NOREPLACE`“
und „Hardlinks wie vfat“); geprüft an einem echten FAT-Abbild (nur-Eigentümer-Mount funktioniert,
für alle beschreibbarer Mount wird abgelehnt).

Weil FAT-Ausgaben wieder funktionieren, kommen die Rechte dort aus den Mount-Optionen (`fmask`/
`dmask`), nicht aus `0600`/`0700`. Geheime Ausgaben – Klartext aus Datei-, Strom- und Ordnerarchiven
(auch unter dem Originalnamen), Schlüsseldateien, Rekey-Ausgaben und -Sicherungen, Faktordateien –
prüfen deshalb das angelegte Objekt über das offene Handle, bevor Geheimes geschrieben wird, und
werden abgelehnt, wenn andere Konten es lesen oder betreten könnten (Review #440). Verschlüsseltes,
öffentliche Schlüssel und Signaturen bleiben erlaubt. Tests: `src/files/race_338_fat_mask_tests.rs`
(Testschalter für FAT-Masken); geprüft an einem echten FAT-Abbild mit `fmask`/`dmask` 022 (abgelehnt,
keine Reste, Verschlüsseln geht weiter) und `umask=077` (funktioniert). Windows hat keine solche Prüfung: FAT kennt dort gar keine Rechte,
unverändert gegenüber vorher.

**Behoben mit #338 PR 3:** Quellen werden je aus einer Messung erfasst (Art, Identität und Länge
aus einem `lstat`/`fstatat` unter Unix, einem Handle ohne Reparse-Folgen unter Windows); die für
einen ausgewählten Ordner erfasste Identität ist auch die, gegen die seine Auflistung geprüft wird –
ein dazwischen getauschter Ordner ergibt `source_changed`. Faktor- und Passphrase-Dateien öffnen
unter Windows einen Reparse-Punkt selbst und lehnen ihn ab; ein Link ist auf beiden Plattformen
„keine reguläre Datei“ (Windows 11 blockierte manche Links von sich aus, darauf verlässt sich
PQKeep nicht mehr). Ein Ordner unter seinem Originalnamen ersetzt nie ein dazwischen angelegtes
Ziel – unter Linux über `renameat2(RENAME_NOREPLACE)`, unter Windows lehnt das Umbenennen
vorhandene Ordner ab (per Test geprüft). Andere Systeme als Linux und Windows bauen nicht mehr
(#404); die namensbasierten Wege und der FIFO-Fall dort entfallen. Tests:
`src/files/race_338_sources_tests.rs`, `src/cli/unattended_tests.rs`
(`open_refuses_a_link_without_following_it`).

**Behoben mit #338 PR 4 (Hilfswege der CLI):** Reste früherer Läufe werden beim Finden an ihre
Identität gebunden (`files::Leftover`) und nur entfernt, wenn unter dem Namen noch dasselbe Objekt
liegt – unter Linux nur in nicht fremd beschreibbaren Ordnern, Ordnerinhalt über das Handle; unter
Windows über ein Handle ohne „Löschen teilen“. Die Thunar-Sicherung wird mit `create_new` angelegt
und folgt nie einem Link am Sicherungsnamen. Die Desktop-Integration (Linux) und das
Windows-Manifest schreiben über einen eigenen zufälligen Temporärnamen und lassen die
Temporärdatei eines gleichzeitigen Laufs in Ruhe. Tests: `src/cli/temps_tests.rs`
(`removal_is_bound_to_the_inspected_leftover`), `src/cli/integrate/thunar_tests.rs`,
`src/cli/integrate/linux_tests.rs`, `src/cli/integrate/windows_tests.rs`.

**Stand:** alle vier Teile von #338 sind gemergt; von #338 ist nichts mehr offen.

**Verbleibende Grenzen:** kein Schutz vor anderen Prozessen unter deinem eigenen Konto und nicht vor
root bzw. Administratoren; geheime Ausgaben erben unter Windows noch die Zugriffsliste des
Zielordners (#412).

## Geplante Abhilfe

- **Erledigt (Linux und Windows):** Ausgabe über Handles statt Pfade, Veröffentlichen ohne Ersetzen,
  Prüfung des veröffentlichten Objekts (auch Schlüssel- und Faktordateien); Windows über
  `pqkeep-platform` (`windows_fs.rs`).
- **PR 2 (Linux):** Datei-, Strom- und `.pqkf`-Ziele als namenlose Datei (`O_TMPFILE`) im
  Zielordner, Veröffentlichung per `linkat` (scheitert bei vorhandenem Ziel; zuerst
  `AT_EMPTY_PATH`, sonst `/proc/self/fd`); Ordner per `renameat2(RENAME_NOREPLACE)`; Rückfall auf
  den heutigen Weg nur, wo das Dateisystem es nicht kann – nie schwächer als heute.
- **PR 3 (Windows):** Datei mit „Löschen ausstehend“, Veröffentlichen per Handle ohne Ersetzen.
- **PR 4 (Quellen):** `O_NOFOLLOW` + `fstat` mit Abgleich von Gerät/Inode/Größe, Durchlauf über
  Verzeichnis-Handles; Windows: Reparse-Punkte abweisen, Datei-ID vergleichen.
- **PR 5 (Reste, erledigt):** Nach einem erfolgreichen Vorgang sucht die Kommandozeile neben dem
  Ziel nach Resten früherer Läufe (`.<ziel>.tmp-<16|32 Hex>`, kein Symlink, unter Unix eigener
  Benutzer, älter als zehn Minuten, bei Ordnern auch jeder Eintrag darin – laufende Vorgänge bleiben
  unberührt; bei `--original-name` auch neben dem Containernamen, bei Zufallsnamen jeder frühere
  Zufallsname; Pfade maskiert). Interaktiv folgt eine
  Rückfrage (Vorauswahl Nein), mit `--batch` oder ohne Terminal nur ein Hinweis auf stderr; im
  Kontextmenü fragt ein Dialog (Vorauswahl Nein). Ohne Zustimmung wird nichts entfernt.
- **Bleibt:** Stromausfall – Klartextblöcke können physisch auf dem Datenträger bleiben;
  Vollverschlüsselung empfohlen.
