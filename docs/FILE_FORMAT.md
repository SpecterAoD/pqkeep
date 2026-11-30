# Format verschlüsselter Dateien (`.pqkf`) / Encrypted file format (`.pqkf`)

**DE** | [EN](#english)

Eine `.pqkf`-Datei enthält immer ein kleines Archiv: **Einzeldatei** = Archiv mit genau einem
Eintrag, **Ordner** = Archiv mit allen Einträgen. So gibt es nur ein Format und einen Parser.
Datei- und Ordnerverschlüsselung ist bewusst **nicht** über die REST-API verfügbar.

## Versionen im Überblick

| Version | Entsteht bei | Neu | Beschreibung |
|---|---|---|---|
| v1 | Standard (Passphrase oder ein Empfänger) | Grundformat: Archiv mit STREAM-AEAD | dieses Dokument |
| v2 | `--factor-file`, mehrere Empfänger (`--to` mehrfach), `--with-passphrase` | Zugriffs-Slots, Faktordatei (lesbar ab beta.3) | [V2_DRAFT.md](V2_DRAFT.md) |
| v3 | `--sign-with` | Absender-Signatur im Container (ab beta.4) | [V3_SIGNED.md](V3_SIGNED.md) |
| v4 | `--pad`, `--hide-sender`, `--anonymous-recipients` (experimentell), `--stdin`, Stufe `--privacy high` | Füllung, verborgener Absender, anonyme Empfänger, Strom-Modus (ab beta.6) | [V4_DRAFT.md](V4_DRAFT.md) |

Ohne diese Optionen schreibt PQKeep weiter v1; ältere Programmversionen melden neuere Formate als
„nicht unterstützt“. Getrennte Signaturen (`.pqsig`): [SIGNATURE_FORMAT.md](SIGNATURE_FORMAT.md);
Schlüsseldateien: [FORMAT.md](FORMAT.md).

## Aufbau

```
Header (Klartext, vollständig authentifiziert)
  Magic "PQKFENC\0" (8) | Version u16 = 1 | Inhalt u8 (1 Datei, 2 Ordner)
  Modus u8 (1 Passphrase, 2 Empfänger) | Blockgröße u32 = 65536 | Nonce-Präfix (7)
  Modus Passphrase: m u32 | t u32 | p u32 | Salt-Länge u8 (16–64) | Salt
  Modus Empfänger : KEM u8 (1/2/3 = ML-KEM-512/768/1024) | Empfänger-ID (32)
                    | KEM-Chiffrat-Länge u16 (exakt) | KEM-Chiffrat
  Wrap-Nonce (12) | eingepackter Dateischlüssel (48)
Verschlüsselter Strom (STREAM, AES-256-GCM, Blöcke à 64 KiB + 16 Byte Tag)
  Klartext = Archiv:
    Ordner : 1 | Pfadlänge u16 | Pfad
    Datei  : 2 | Pfadlänge u16 | Pfad | Größe u64 | Inhalt | SHA3-256(Inhalt)
    Ende   : 0 | Anzahl Einträge u64
```
Alle Zahlen Little Endian; Pfade UTF-8, Trenner „/“.

## Schlüssel

- **Dateischlüssel:** pro Verschlüsselung neu, 256 Bit aus dem OS-CSPRNG; ebenso das Nonce-Präfix.
- **Passphrase:** Argon2id(Passphrase, Salt) → Packschlüssel → AES-256-GCM(Dateischlüssel).
- **Empfänger:** ML-KEM-Kapselung an den öffentlichen Schlüssel aus der Schlüsseldatei des
  Empfängers → HKDF-SHA3-256 (Salt = KEM-Chiffrat, Info = `PQKeep/file/v1/kek\0` ‖
  Empfänger-ID) → Packschlüssel → AES-256-GCM(Dateischlüssel). Empfänger-ID = Schlüssel-ID
  (SHA3-256 des öffentlichen Schlüssels); `inspect` zeigt sie ohne Schlüssel an.
- **AAD:** Der eingepackte Schlüssel ist an alle Header-Felder davor gebunden (das KEM-Chiffrat über
  HKDF). Jeder Strom-Block trägt SHA3-256 des **gesamten** Headers als AAD.

## Sicherheit beim Entschlüsseln

- Klartext gelangt nur in eine eigene Temporärdatei bzw. einen Temporärordner neben dem Ziel.
  Veröffentlicht wird erst nach vollständiger Prüfung: alle Blöcke, Endmarke, Prüfsummen, Anzahl,
  Pfade, nichts nach dem Ende. Bei jedem Fehler wird die Temporärausgabe entfernt; das Ziel
  entsteht nie (keine Teilausgabe).
- Vorhandene Ziele werden nie überschrieben (auch kein leerer Ordner).
- **Pfadregeln:** keine leeren Teile, kein `.`/`..`, keine absoluten Pfade, kein `\`, `:`,
  `< > " | ? *`, keine Steuerzeichen, keine Windows-reservierten Namen (`CON`, `PRN`, `AUX`, `NUL`,
  `COM1–9`, `LPT1–9`, auch mit Endung), kein Leerzeichen/Punkt am Ende, Teil ≤ 255 Byte,
  Pfad ≤ 4096 Byte, Tiefe ≤ 64, höchstens 1 000 000 Einträge. Doppelte Pfade werden auch bei
  anderer Groß-/Kleinschreibung abgelehnt, ebenso Einträge unterhalb einer Datei.
- Symlinks, Geräte und Pipes werden nie angelegt. Linux: Dateien `0600`, Ordner `0700`.
- **Warum so streng:** Im Empfänger-Modus kann jeder mit dem öffentlichen Schlüssel eine korrekt
  verschlüsselte Datei bauen. Der Parser muss bösartige Archive deshalb auch nach erfolgreicher
  Entschlüsselung abweisen (Tests: `tests/files_malicious.rs`).

## Beim Verschlüsseln

- Ordner werden rekursiv und sortiert gelesen; Symlinks werden nie verfolgt.
- Übersprungen und im Bericht gemeldet: Symlinks, Geräte/Pipes/Sockets, Namen ohne gültiges UTF-8,
  nicht portable Namen (gleiche Regeln wie oben).
- Ändert sich eine Datei während des Lesens (Größe stimmt nicht), wird abgebrochen.
- Die Ausgabe wird atomar geschrieben (Temporärdatei, `fsync`, Veröffentlichen ohne Überschreiben).

## Mehrere Quellen (Mehrfachauswahl)

- **Ein Container** (`pqkeep encrypt a b Ordner -o auswahl.pqkf`, `files::encrypt_many`): kein neues
  Format – Inhalt „Ordner“, die obersten Einträge sind die gewählten Dateien und Ordner (diese samt
  Inhalt). Entschlüsselt entsteht ein Ordner. Gleiche Namen (ohne Groß-/Kleinschreibung) brechen vorab
  ab; eine gewählte Verknüpfung wird übersprungen und gemeldet. Alles oder nichts.
- **Jede einzeln** (`--each`): je Quelle eine eigene `.pqkf` mit eigenem Dateischlüssel und – im
  Passphrase-Modus – eigenem Salz und eigener Argon2id-Ableitung (ca. 1–2 s je Datei mit „standard“).
  Die Passphrase wird nur einmal eingegeben; Fehler einer Datei halten die übrigen nicht auf.
- `decrypt` mit mehreren Dateien: dieselbe Passphrase bzw. derselbe Schlüssel für alle; gemischte
  Schutzarten brechen vorab ab. `--rename` wählt bei belegtem Ziel einen freien Namen. Höchstens 1000
  Quellen pro Aufruf.

## Zufällige äußere Namen (#315)

- `encrypt --random-name` bzw. `--privacy high` gibt der `.pqkf` einen zufälligen Namen neben der
  Quelle: 128 Bit aus dem Betriebssystem-Zufall als 26 Zeichen Base32 (Kleinbuchstaben, `a–z2–7`)
  plus `.pqkf`, z. B. `k7f3q9…x2.pqkf`. **Kein Formatwechsel** (v1/v2/v3 unverändert).
- Der Originalname steht ohnehin verschlüsselt im Archiv: bei einer Datei der eine Eintrag; ein
  **Ordner** wird mit seinem Namen als oberstem Eintrag verschlüsselt (wie ein Container mit einer
  Quelle); ein **Container** (mehrere Quellen ohne `--each`) legt alles unter einen obersten Ordner mit
  dem Namen aus `--out` (ohne `.pqkf`) – die Datei selbst bekommt trotzdem einen zufälligen Namen im
  Ordner von `--out`. Mit `--each` bekommt jede Quelle einen eigenen zufälligen Namen. Ohne Container
  schließen sich zufälliger Name und `--out` aus.
- `decrypt` stellt den Originalnamen **neben der Quelle** her: automatisch, wenn der Name die
  zufällige Form hat und kein `--out` angegeben ist, sonst mit `--original-name` (schließt `--out`
  aus). Es gelten dieselben Pfadregeln wie immer; bei einer Datei muss der Name ein einzelner
  portabler Name sein, bei einem Ordner müssen alle Einträge unter **einem** obersten Ordner liegen
  (sonst Meldung „kein einzelner Originalname“, nichts entsteht). Nie überschreiben; `--rename` wählt
  einen freien Namen. Temporärausgaben heißen dabei nach der Quelle.
- `inspect` zeigt nur den Header (ohne Namen); `list` zeigt die Archivnamen erst nach dem Entsperren.
- Grenzen: Größe und – bei vielen Dateien – die Anzahl der `.pqkf` bleiben sichtbar (Padding folgt im
  Formatentwurf #316). Menü und Kontextmenü (Terminal und Fenster, einzeln und mehrfach) fragen
  beim Verschlüsseln nach der Stufe „Privatsphäre hoch“; das Kontextmenü entschlüsselt zufällig
  benannte Dateien unter dem Originalnamen.

## Datenstrom (Format v4, #83)

Inhaltstyp 3 „Strom“: beliebige Daten unbekannter Länge (z. B. aus einer Pipe) ohne Archiv, nur in
Format v4 ([V4_DRAFT.md](V4_DRAFT.md)). Header wie v2 mit Version 4, Optionsbits und Schlüsselbindung;
der Klartext endet mit einem Abschluss-Block (Nutzlänge, Füllung, `PQKFEND\0`), der beim Entschlüsseln
geprüft und nie ausgegeben wird. Abschneiden – auch genau an einer Blockgrenze – wird immer erkannt.
Entschlüsselt wird nur in eine Datei (keine Teilausgabe). Ältere Versionen melden „nicht unterstützt“.
Kommandozeile: `encrypt --stdin --out …` bzw. `--stdout` ([SERVER.md](SERVER.md)).

## Füllung (Format v4, #316)

`encrypt --pad` (auch Teil von `--privacy high`) verbirgt die genaue Größe: Nach den Daten folgen Nullbytes
bis zur nächsten PADMÉ-Stufe (höchstens ~12 %, meist < 3 % mehr), z. B. 1001 und 1050 Byte ergeben gleich
große Dateien. Geschrieben wird dafür Format v4 (lesbar ab beta.6), auch für Dateien und Ordner. Die
Füllung ist authentisiert und wird beim Entschlüsseln geprüft (nur Nullbytes, exakte Länge) und nie
ausgegeben. Sichtbar bleiben Größenordnung, Anzahl und Zeitpunkt der Dateien.

## Anonyme Empfänger (experimentell, #316/#340)

`encrypt --anonymous-recipients --to …` schreibt Zugänge **ohne Empfänger-ID** (nur ML-KEM-1024, Format v4,
lesbar ab beta.6); Außenstehende sehen nicht, für wen die Datei ist, wohl aber die Anzahl der Empfänger.
Zum Öffnen probiert PQKeep alle Zugänge. **Experimentell**: Die Anonymität ist für die Norm FIPS 203 noch nicht
formal belegt (Details [CRYPTO.md](CRYPTO.md), #340); PQKeep warnt bei jeder Nutzung. Die Stufe `--privacy high`
nimmt sie mit, wenn alle Empfänger ML-KEM-1024 haben; abwählbar mit `--no-anonymous-recipients` bzw. per
Rückfrage in Menü und Kontextmenü.

## Verborgener Absender (#316)

`encrypt --sign-with KEY --hide-sender` (auch Teil von `--privacy high`, wenn signiert wird) legt
Absenderschlüssel und Signatur in den verschlüsselten Teil (Format v4, lesbar ab beta.6). Außenstehende
sehen nur „signiert, Absender verborgen“; wer entschlüsseln kann, prüft den Absender (auch gegen
`--signer`) – erst nach dem Entschlüsseln, aber vor jeder Ausgabe. Die Datei wird etwa 7 KB größer.

## Grenzen

- Die ungefähre Gesamtgröße ist sichtbar (Größe der `.pqkf`-Datei).
- Zeitstempel, Eigentümer und Rechte werden nicht übernommen, nur Inhalt und Struktur.
- Originale werden nicht gelöscht (sicheres Löschen ist auf SSDs unzuverlässig).
- Quellen werden race-sicher gelesen: Wird eine Datei oder ein Ordner zwischen Durchlauf und Öffnen
  gegen einen Symlink getauscht oder ersetzt, bricht PQKeep ab („Quelle geändert“) und schreibt nichts
  (#338, [Datei-Races](security/FILE_IO_RACES.md)). Den **Inhalt** einer Datei kann ein Angreifer mit
  Schreibrecht im Quellordner natürlich weiterhin ändern.
- Jede Ausgabe wird über Handles geschrieben und ohne Ersetzen veröffentlicht (GHSA-9vh5-2vch-2r68;
  Linux seit beta.6, Windows seit beta.7); ältere Windows-Versionen nur in
  vertrauenswürdige Zielordner entschlüsseln (Ordner, in die nur Sie schreiben).
- Wird PQKeep beim Entschlüsseln hart beendet (Kill, Absturz, Stromausfall), erscheint unter dem
  Zielnamen nie etwas Ungeprüftes. Unter Linux sind Datei- und Stromziele **namenlos** (`O_TMPFILE`),
  nach einem Kill bleibt kein benannter Rest; bei Ordnern, unter Windows und auf Dateisystemen ohne
  `O_TMPFILE` kann eine **temporäre Klartextdatei** mit verstecktem Namen (`.name.tmp-…`, Linux 0600)
  bleiben. Gegen Reste auf dem Datenträger (z. B. nach Stromausfall) hilft nur eine
  **Vollverschlüsselung** (LUKS, BitLocker) ([Audit](security/CONTAINER_INTEGRITY_AUDIT.md)).
- Speicherbedarf konstant (etwa zwei Blöcke), unabhängig von der Dateigröße.

---

## English

A `.pqkf` file always contains a small archive (single file = one entry, directory = all entries).
Not available via the REST API.

### Versions at a glance

| Version | Written when | New | Description |
|---|---|---|---|
| v1 | default (passphrase or one recipient) | base format: archive with STREAM AEAD | this document |
| v2 | `--factor-file`, several recipients (repeated `--to`), `--with-passphrase` | access slots, factor file (readable from beta.3) | [V2_DRAFT.md](V2_DRAFT.md) |
| v3 | `--sign-with` | sender signature in the container (from beta.4) | [V3_SIGNED.md](V3_SIGNED.md) |
| v4 | `--pad`, `--hide-sender`, `--anonymous-recipients` (experimental), `--stdin`, level `--privacy high` | padding, hidden sender, anonymous recipients, stream mode (from beta.6) | [V4_DRAFT.md](V4_DRAFT.md) |

Without these options PQKeep still writes v1; older program versions report newer formats as
"unsupported". Detached signatures (`.pqsig`): [SIGNATURE_FORMAT.md](SIGNATURE_FORMAT.md); key files:
[FORMAT.md](FORMAT.md).

**Layout:** plaintext header (magic `PQKFENC\0`, version 1, content type, mode, chunk size 65536,
7-byte nonce prefix, mode data — Argon2id parameters and salt, or ML-KEM set, recipient ID and KEM
ciphertext — wrap nonce and 48-byte wrapped file key), followed by a STREAM-encrypted archive
(dir / file with size and SHA3-256 / end with entry count). Little endian; UTF-8 paths with "/".

**Keys:** fresh random 256-bit file key and nonce prefix per encryption. Passphrase mode wraps it
with Argon2id; recipient mode with ML-KEM → HKDF-SHA3-256 (salt = KEM ciphertext, info = domain tag ‖
recipient ID). The wrapped key is bound to all preceding header fields; every stream chunk carries
SHA3-256 of the whole header as AAD. `inspect` shows mode and recipient ID without a key.

**Decryption safety:** plaintext only goes to our own temporary file/directory; publishing happens
after full verification (chunks, last flag, checksums, count, paths, nothing after the end); on any
error the temporary output is removed and the target never appears. Existing targets are never
overwritten. Strict path rules (no `..`, absolute paths, `\`, `:`, reserved Windows names, control
characters, trailing space/dot, length/depth/entry limits, case-insensitive duplicates, entries
below a file). No symlinks/devices are ever created; Linux modes 0600/0700. This strictness is
needed because in recipient mode anyone with the public key can craft a correctly encrypted file.

**Encryption:** recursive, sorted, symlinks never followed; symlinks, special files, non-UTF-8 and
non-portable names are skipped and reported; a file changing while being read aborts the operation;
output is written atomically.

**Several sources:** one container (`encrypt a b folder -o selection.pqkf`, `files::encrypt_many`) uses
no new format – content "directory" whose top-level entries are the selected files and folders;
equal names (ignoring case) abort up front, a selected symlink is skipped; all or nothing. `--each`
writes one `.pqkf` per source with its own file key and, in passphrase mode, its own salt and
Argon2id derivation (about 1–2 s per file with "standard"); the passphrase is entered once and a
failing file does not stop the others. `decrypt` with several files uses the same passphrase or key
for all; mixed protection aborts up front. `--rename` picks a free name; at most 1000 sources.

**Random outer names (#315):** `encrypt --random-name` or `--privacy high` gives the `.pqkf` a
random name next to the source: 128 bits of OS randomness as 26 base32 characters (lower case,
`a–z2–7`) plus `.pqkf`. **No format change.** The original name lives encrypted in the archive: the
single entry of a file; a **directory** is encrypted with its name as the top-level entry; a
**container** puts everything below one top-level directory named after `--out` (without `.pqkf`),
while the file itself still gets a random name in the directory of `--out`; with `--each` every
source gets its own random name. Outside a container a random name and `--out` exclude each other.
`decrypt` restores the original name **next to the source** – automatically if the name has the random
shape and no `--out` is given, otherwise with `--original-name` (excludes `--out`). The usual path
rules apply; a file name must be a single portable name, a directory archive must have all entries
below **one** top-level directory (else "no single original name", nothing is created). Never
overwrites; `--rename` picks a free name; temporary output is named after the source. `inspect` shows
no names; `list` shows archive names only after unlocking. Size and the number of `.pqkf` files stay
visible (padding follows in the format draft #316). Menu and context menu (terminal and windows,
single and several files) ask for the level "privacy high" when encrypting; the context menu
decrypts randomly named files under their original name.

**Data stream (format v4, #83):** content type 3 "stream" holds arbitrary data of unknown length
(e.g. from a pipe) without an archive, format v4 only ([V4_DRAFT.md](V4_DRAFT.md)): v2 header with version
4, option bits and key commitment; the plaintext ends with a trailer (payload length, padding,
`PQKFEND\0`) that is checked and never output. Truncation – also exactly at a chunk boundary – is always
detected; decryption goes into a file only; older versions report "unsupported". Command line:
`encrypt --stdin --out …` or `--stdout` ([SERVER.md](SERVER.md)).

**Padding (format v4, #316):** `encrypt --pad` (also part of `--privacy high`) hides the exact size: zero
bytes follow the data up to the next PADMÉ step (at most ~12 %, usually < 3 % more), e.g. 1001 and 1050 bytes
give equally large files. This writes format v4 (readable from beta.6), also for files and directories; the
padding is authenticated, checked when decrypting (zero bytes only, exact length) and never output. The
order of magnitude, number and timing of files stay visible.

**Anonymous recipients (experimental, #316/#340):** `encrypt --anonymous-recipients --to …` writes slots
**without recipient ID** (ML-KEM-1024 only, format v4, readable from beta.6); outsiders cannot see for whom the
file is, only how many recipients there are; PQKeep tries all slots to open it. **Experimental**: anonymity is
not yet formally established for FIPS 203 (see [CRYPTO.md](CRYPTO.md), #340); PQKeep warns on every use. The level
`--privacy high` includes them when all recipients use ML-KEM-1024; deselect with `--no-anonymous-recipients`
or via the question in menu and context menu.

**Hidden sender (#316):** `encrypt --sign-with KEY --hide-sender` (also part of `--privacy high` when signing)
puts sender key and signature into the encrypted part (format v4, readable from beta.6). Outsiders only see
"signed, sender hidden"; whoever can decrypt verifies the sender (also against `--signer`) – only after
decrypting, but before any output. The file grows by about 7 KB.

**Limitations:** approximate total size is visible; timestamps/ownership/permissions are not kept;
originals are not deleted; a local attacker with write access to the source directory could swap a
file for a symlink or replace it between walk and open – PQKeep then aborts ("source changed") and writes nothing (#338, [file races](security/FILE_IO_RACES.md)); such an attacker can of course still change a file's content; every output is written via handles and published without replacing
(GHSA-9vh5-2vch-2r68; Linux since beta.6, Windows since beta.7); with older Windows versions decrypt into trusted target directories only; memory use
is constant; if PQKeep is killed while decrypting (kill, crash, power loss) nothing unverified ever appears under the
target name; on Linux file and stream targets are **unnamed** (`O_TMPFILE`), so no named leftover remains
after a kill; for directories, on Windows and on file systems without `O_TMPFILE` a **temporary plaintext
file** with a hidden name (`.name.tmp-…`, Linux 0600) may remain; against leftovers on the medium (e.g.
after power loss) only **full-disk encryption** (LUKS, BitLocker) helps ([audit](security/CONTAINER_INTEGRITY_AUDIT.md)).


## Archivliste / Archive listing (#117)

DE: `pqkeep list` verwendet unveränderte v1/v2-Parser und prüft vollständig, ohne zu extrahieren.
Die zusätzlichen Listengrenzen (10.000 Einträge/16MiB Pfadbytes) verändern das Dateiformat und die
bestehenden check/decrypt-Grenzen nicht. Geprüfte Metadaten werden begrenzt im RAM gesammelt;
die Aussage über konstante Inhaltspuffer ist keine konstante Gesamt-RAM-Garantie für Pfadlisten.
EN: Listing reuses current v1/v2 formats and full checks without extraction. Listing-only caps
(10,000 entries/16MiB path bytes) do not change formats or check/decrypt limits. Verified metadata
is buffered within caps; constant payload buffers do not imply constant total RAM for path lists.
See / siehe [LIST.md](LIST.md).
