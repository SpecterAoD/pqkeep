# Format verschlüsselter Dateien (`.pqkf`)

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/reference/FILE_FORMAT.md) | **Deutsch**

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
- **Namen, die sich nur in der Groß-/Kleinschreibung unterscheiden:** `decrypt --case-sensitive`
  (`files::decrypt_with_options`) nimmt sie für eigene Archive an, die ältere Versionen aus
  Linux-Ordnern geschrieben haben (#397). Echte Doppelte und Einträge unterhalb einer Datei bleiben
  ein Fehler. Ein Ziel, das die Schreibweise nicht unterscheidet (z. B. FAT), wird abgewiesen, bevor
  etwas geschrieben wird, weil dort Ordner still zusammengelegt würden. `check` und `list` haben die
  Option nicht und lehnen weiter ab.

## Beim Verschlüsseln

- Ordner werden rekursiv und sortiert gelesen; Symlinks werden nie verfolgt.
- Übersprungen und im Bericht gemeldet: Symlinks, Geräte/Pipes/Sockets, Namen ohne gültiges UTF-8,
  nicht portable Namen (gleiche Regeln wie oben).
- Ändert sich eine Datei während des Lesens (Größe stimmt nicht), wird abgebrochen.
- Unterscheiden sich zwei Pfade der Quelle nur in der Groß-/Kleinschreibung (`A.txt` und `a.txt`),
  bricht das Verschlüsseln **vor jeder Ausgabe** ab: Ein solches Archiv würde beim Entschlüsseln
  abgelehnt (#397). Suche: `find ORDNER | sort -f | uniq -Di`, dann umbenennen.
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
Kommandozeile: `encrypt --stdin --out …` bzw. `--stdout` ([SERVER.md](../user/SERVER.md)).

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
  (#338, [Datei-Races](../security/FILE_IO_RACES.md)). Den **Inhalt** einer Datei kann ein Angreifer mit
  Schreibrecht im Quellordner natürlich weiterhin ändern.
- Jede Ausgabe wird über Handles geschrieben und ohne Ersetzen veröffentlicht (GHSA-9vh5-2vch-2r68;
  Linux seit beta.6, Windows seit beta.7); ältere Windows-Versionen nur in
  vertrauenswürdige Zielordner entschlüsseln (Ordner, in die nur Sie schreiben).
- Wird PQKeep beim Entschlüsseln hart beendet (Kill, Absturz, Stromausfall), erscheint unter dem
  Zielnamen nie etwas Ungeprüftes. Unter Linux sind Datei- und Stromziele **namenlos** (`O_TMPFILE`),
  nach einem Kill bleibt kein benannter Rest; bei Ordnern, unter Windows und auf Dateisystemen ohne
  `O_TMPFILE` kann eine **temporäre Klartextdatei** mit verstecktem Namen (`.name.tmp-…`, Linux 0600)
  bleiben. Gegen Reste auf dem Datenträger (z. B. nach Stromausfall) hilft nur eine
  **Vollverschlüsselung** (LUKS, BitLocker) ([Audit](../security/CONTAINER_INTEGRITY_AUDIT.md)).
- Speicherbedarf konstant (etwa zwei Blöcke), unabhängig von der Dateigröße.

---

`pqkeep list` verwendet die vorhandenen Parser aller Formate (v1–v4) und prüft vollständig, ohne zu extrahieren.
Die zusätzlichen Listengrenzen (10.000 Einträge/16MiB Pfadbytes) verändern das Dateiformat und die
bestehenden check/decrypt-Grenzen nicht. Geprüfte Metadaten werden begrenzt im RAM gesammelt;
die Aussage über konstante Inhaltspuffer ist keine konstante Gesamt-RAM-Garantie für Pfadlisten.
