# Datei-Races

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3054cb64f26348b3247924b8e34f0b37f2713520a298dc65acc4621dba5d14fc -->

[English](../../en/security/FILE_IO_RACES.md) | **Deutsch**

## Arbeitsstand #338: Abnahme ausstehend

Unter Linux bleibt der gewählte Zielordner während der Vorbereitung offen. Namenlose Dateien werden über den offenen Deskriptor verlinkt. Benannte Temporärdateien müssen privat sein und dem effektiven Benutzer gehören. Der Elternordner muss dem Benutzer oder root gehören und gegen fremde Schreibzugriffe geschützt sein; bei Veröffentlichung ohne Ersetzen ist auch ein Sticky-Ordner mit Hardlink-Schutz zulässig. Ausdrückliches Ersetzen in geteilten Ordnern wird abgelehnt. Fehlendes atomares Umbenennen, Richtlinien- und Berechtigungsfehler erlauben kein Prüfen mit anschließendem Ersetzen. Unterstützt der Kernel das Verlinken über den Deskriptor, kann eine namenlose Datei auch in einem fremd beschreibbaren Ordner veröffentlicht werden.

Auf Basis `d62ffa1` belegten unprivilegierte Kontrollen unter Linux x86_64 auf XFS beide Deskriptor-Linkwege und atomares Umbenennen von Ordnern. Das verschlüsselte Arbeitsdateisystem lehnte namenlose Dateien ab und unterstützte atomares Umbenennen. Die Linux-Race-Tests des Arbeitsstands bestanden auf XFS. Typ, Identität und Länge beim Öffnen schützen nicht vor Inhaltsänderungen am selben Inode.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3639f9bd8aed6cbc688b2dc4144ded8358466a9ac44813844c3ac8b002564b2f -->

Weitere Prüfungen unter Linux x86_64: Mit einem leeren Dateisystem über `/proc` in einem privaten Mount-Namensraum meldete die Verschlüsselung als unprivilegierter Benutzer „nicht unterstützt“. Es blieben weder Ausgabe noch Staging-Eintrag zurück. Die Positivkontrolle auf XFS veröffentlichte erfolgreich. Sieben injizierte Fälle bestätigten, dass Berechtigungs-, Quota-, Platz- und E/A-Fehler keinen Rückfall auf Umbenennen erlauben und dass der strikte Pfad bei fehlender Link-Unterstützung abbricht. Der normale Pfad verweigerte die Veröffentlichung bei injiziertem Ausfall des atomaren Umbenennens. Diese Ergebnisse sind von Dateisystemmessungen zu unterscheiden.

**Kompatibilität:** Die betroffenen Windows-Ausgaben werden derzeit vor dem benannten Staging abgelehnt. Windows-Namensraum, Prozessabbruch und Klartextschutz gegenüber anderen Konten (#412), Linux aarch64 und Landlock mit seccomp sind unbestätigt. Keine Windows-Parität oder Freigabe. Nur vom eigenen Konto beschreibbare Ordner verwenden. Nach Prozessabbruch sind benannte Reste möglich; gegen physische Persistenz LUKS oder BitLocker verwenden. Die folgenden Abschnitte beschreiben frühere Revisionen.

<!-- /coderabbit-ai-generated:v1 -->


<!-- /coderabbit-ai-generated:v1 -->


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

**Weiter offen** (#338, P0):
- weitere in der Gesamtprüfung (#405) bestätigte Rennen;
- Linux: Auf Dateisystemen, die `renameat2(RENAME_NOREPLACE)` ablehnen (`EINVAL`/`ENOSYS`, z. B. FAT),
  prüfen Rückfallweg und Ordner-Veröffentlichung weiterhin den Namen und benennen dann um
  (`rename_noreplace`);
- andere Systeme als Linux und Windows: Ordner werden über den Namen veröffentlicht, Quellordner über
  den Pfad aufgelistet und Quelldateien mit Symlink-Folgen geöffnet. Diese Ziele werden nicht
  unterstützt und sollen den Bau verweigern (#404).

Bis #338 geschlossen ist, nur Ziel- und Quellordner verwenden, in die allein dein eigenes Konto
schreiben kann (keine geteilten Ordner, keine Sticky-Bit-Ordner). Das schützt nicht vor anderen
Prozessen unter deinem eigenen Konto und nicht vor root bzw. Administratoren.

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
