# Datei-Races / File I/O races (#338)

Deutsch zuerst, [English below](#english).

**Stand:** 27.11.2026, PR 1 (Ist-Zustand, Bedrohungsmodell, Tests). Umsetzung in PR 2–5,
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
| Rückfall ohne Hardlinks (z. B. FAT) | Linux: `renameat2(RENAME_NOREPLACE)`, sonst prüfen und umbenennen; vorher und nachher Prüfung des eigenen Objekts | **behoben** (Linux); andere Systeme: Prüfung, Rest-Rennen dokumentiert | `fallback_without_hard_links_never_overwrites` |
| Ordnerziel veröffentlichen | Linux: `renameat2(RENAME_NOREPLACE)`, danach Prüfung von Gerät/Inode | **behoben** (Linux) | `directory_target_created_before_rename_is_not_replaced` |
| Quellen öffnen | Durchlauf hält die Identität jedes Eintrags fest; Dateien mit `O_NOFOLLOW` bzw. ohne Reparse-Folgen geöffnet, müssen reguläre Datei mit gleicher Identität und Größe sein (`src/files/source_open.rs`) | **behoben** (#338 PR 4): getauschter Symlink oder ersetzte Datei → Abbruch `source_changed`, kein Archiv | `source_swapped_for_symlink_is_never_read`, `replaced_source_file_is_detected_on_every_platform` |
| Pfade der Elternordner | Ordner ohne Folgen geöffnet, Identität geprüft, über das Handle aufgelistet (Linux `/proc/self/fd/N`, Kind-Identität relativ zum Handle; Windows: alle besuchten Ordner ohne „Löschen teilen“ offen) | **behoben** (#338 PR 4): ein getauschter Elternordner führt zu fremder Identität → Abbruch | `swapped_parent_directory_is_never_read` |
| Temporärausgabe nach dem Anlegen | Linux: Ordner ohne Symlink-Folgen geöffnet (Eigentümer, 0700 geprüft) und über `/proc/self/fd/N` beschrieben; Dateien über den Deskriptor veröffentlicht; Aufräumen nur des eigenen Objekts | **behoben** (Linux und Windows, GHSA-9vh5-2vch-2r68). Windows: Ausgabe ohne „Löschen teilen“ geöffnet (nicht umbenennbar), Temporärordner mit geschützter Zugriffsliste (nur Eigentümer, SYSTEM) und Eigentümerprüfung nach dem Öffnen (nur auf Datenträgern mit Zugriffslisten; FAT kennt weder Rechte noch Junctions), Veröffentlichen/Überschreiben per Handle, Identität über Datenträger + Datei-Index | `swapped_temp_dir_cannot_redirect_writes`, `swapped_temp_file_is_never_published`, `windows_open_temp_output_cannot_be_renamed`, `windows_replaced_temp_dir_is_rejected` |
| Rest nach Kill | Linux: Datei- und Stromziele namenlos (`O_TMPFILE`), Veröffentlichen per `linkat`; Rückfall auf benannte Datei, wo das Dateisystem es nicht kann | **behoben** für Datei/Strom (Linux); offen: Ordner, Windows | `tests/integrity_kill.rs`, `unnamed_temp_leaves_no_name_after_failure` |

Die ersten drei Lücken waren bereits in [FILE_FORMAT.md](../FILE_FORMAT.md) unter „Grenzen“
dokumentiert. Der Austausch der Temporärausgabe in fremd beschreibbaren Zielordnern ohne
Sticky-Bit (Hinweis aus dem Review von #357; Advisory GHSA-9vh5-2vch-2r68) ist unter Linux
(beta.6) und Windows (beta.7) behoben, ebenso das Ersetzen bei Ordnern und im Rückfallweg. Die Tests stellen alle Fälle über
Test-Haltepunkte (nur `cfg(test)`, kein produktiver Hook) deterministisch nach; seit PR 4 sind auch die Quellen geschützt, kein Race-Test ist mehr ignoriert.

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

---

## English

**Status:** 2026-11-27, PR 1 (current state, threat model, tests). Implementation in PR 2–5 in the
approved order: publication Linux → Windows → sources → leftovers.

**Threat model:** a *trusted* directory is written only by the user (races are robustness, not
attack surface); in a *foreign-writable* directory another local user or process may create,
delete and rename in the source or target directory (shared, synced or exchange folders). Root or
administrator is out of scope. Goals: (1) never read and encrypt anything but the checked source,
(2) never overwrite or replace a foreign target, (3) never write outside the chosen path, (4) never
unverified plaintext under the target name, (5) ideally no named plaintext leftover after a kill.

**Current state:** temporary outputs use `create_new` (O_EXCL, no symlink following), random
names, Linux 0600/0700 – holds. File targets are published via a hard link that fails if the name
exists – holds, atomic (test enforced). **Gaps:** the fallback without hard links (e.g. FAT) and
directory publication are check-then-`rename`, which replaces a target created in between (POSIX
`rename` replaces an empty directory) – goal (2); sources are checked with `symlink_metadata`
during the walk but opened later with `File::open`, which follows symlinks – a symlink swapped in
between makes PQKeep encrypt another file readable by the user – goal (1); parent directories are
handled by path, not by directory handles; a named temporary file may remain after a kill (audit
#335, L1). The first three gaps were already documented in [FILE_FORMAT.md](../FILE_FORMAT.md).
Further steps after creating the temporary output also use paths instead of handles – an **open
risk** in foreign-writable target directories without the sticky bit (replacement of the temporary
output; pointed out in the review of #357), fixed with priority; until then use trusted target
directories only (owner-only or sticky). `src/files/race_tests.rs` reproduces them deterministically via test checkpoints
(`cfg(test)` only, no productive hook); the gap tests are `#[ignore]` until PR 2 or PR 4 fixes them.

**Status:** on Linux the replacement of the temporary output (GHSA-9vh5-2vch-2r68), directory
replacement and the fallback replacement are fixed – handle-based output (directories opened
without following symlinks, owner/0700 checked, written via `/proc/self/fd/N`; files linked via the
open descriptor), publication without replacing (`renameat2(RENAME_NOREPLACE)`) and device/inode
verification, also for key and factor files; on **Windows** the output is opened without delete
sharing (others cannot rename it), temporary directories get a protected access list (owner,
SYSTEM) with an owner check after opening (only on volumes with access lists; FAT has neither
rights nor junctions), publication/overwrite go via the handle and identity is
volume + file index. Since PR 4 sources are protected too (identity recorded during the walk, directories listed via their handle, files opened without following and checked for identity and size); no race test is ignored any more.
**Planned remedy:** PR 2 Linux – unnamed `O_TMPFILE` outputs published with `linkat` (fails if the
target exists; `AT_EMPTY_PATH` first, else `/proc/self/fd`), directories via
`renameat2(RENAME_NOREPLACE)`, fallback to today's path only where the file system cannot – never
weaker than today; PR 3 Windows – delete-pending file, handle-based rename without replace; PR 4
sources – `O_NOFOLLOW` + `fstat` matching device/inode/size, walking via directory handles,
Windows: reject reparse points, compare file IDs; PR 5 leftovers (done) – after a successful
operation the command line looks next to the target for leftovers of earlier runs
(`.<target>.tmp-<16|32 hex>`, no symlink, own user on Unix, older than ten minutes, for directories
every entry inside as well – running operations stay untouched; with `--original-name` also next to
the container name, for random names any earlier random name; paths escaped); interactively a question follows (default no), with `--batch` or
without a terminal only a notice on stderr; the context menu asks in a dialog (default no). Nothing
is removed without consent. Remaining: power loss –
plaintext blocks may physically remain; full-disk encryption recommended.
