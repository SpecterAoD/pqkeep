# PQKeep auf Servern

[English](../../en/user/SERVER.md) | **Deutsch**

PQKeep braucht auf Servern **keine eigene Variante**: dasselbe Programm läuft ohne grafische
Oberfläche, über SSH, in cron und systemd. Optional ohne REST-API und Netzwerkcode bauen:
`cargo build --release --locked --no-default-features --features secret-alloc`.

## Grundidee: Der Server hat nur den öffentlichen Schlüssel

```text
Server (Backups)                         Offline / Admin-Rechner
  pqkeep encrypt --to backup.pub.json      pqkeep decrypt --key backup.key.json
  → nur öffentlicher Schlüssel             → privater Schlüssel + Passphrase
```

- Im **Empfänger-Modus** liegt auf dem Server **kein Geheimnis**. Wird er kompromittiert, kann der
  Angreifer künftige Daten mitlesen (er sieht den Klartext vor dem Verschlüsseln), aber **keine
  bisherigen Backups** öffnen.
- Schlüsselpaar einmalig auf einem vertrauenswürdigen Rechner erzeugen (ML-KEM-1024 entspricht
  NIST-Kategorie 5; Standard ist ML-KEM-768, Kategorie 3):

```sh
pqkeep generate -a ml-kem-1024 --name "Backup 2026" --out backup.key.json
pqkeep export backup.key.json --out backup.pub.json      # nur diese Datei auf den Server
```

- Den privaten Schlüssel offline sichern ([KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)); Fingerabdruck
  (`pqkeep inspect backup.pub.json`) auf dem Server einmal gegenprüfen.

## Beispiel: Datenbank-Backup

```sh
#!/bin/sh
set -eu
umask 077
dir=/var/backups/pqkeep; mkdir -p "$dir"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
pg_dump -Fc meine_db > "$dir/db-$stamp.dump"
pqkeep --batch encrypt --to /etc/pqkeep/backup.pub.json "$dir/db-$stamp.dump"
rm -f "$dir/db-$stamp.dump"                      # Klartext-Dump sofort entfernen
rclone copy "$dir/db-$stamp.dump.pqkf" remote:backups/   # oder rsync, aws s3 cp, …
```

- Der Klartext-Dump liegt kurz auf der Platte: Ordner mit `umask 077`, besser auf `tmpfs`. **Ohne
  Klartext auf der Platte** direkt aus einer Pipe (#83, Format v4 „Strom“):

  ```sh
  pg_dump -Fc meine_db | pqkeep --batch encrypt --stdin --to /etc/pqkeep/backup.pub.json \
      --out "$dir/db-$stamp.dump.pqkf"
  pg_dump -Fc meine_db | pqkeep --batch encrypt --stdin --to backup.pub.json --stdout | rclone rcat remote:backups/db.pqkf
  ```

  Mit `--stdin` kommt die Passphrase nur aus `--passphrase-file` (stdin trägt die Daten) oder es gibt nur
  Empfänger; `--sign-with` braucht `--sign-passphrase-file`. `--stdout` schreibt ohne Temporärdatei,
  Meldungen gehen dann auf stderr; bricht der Empfänger ab, endet PQKeep mit Exit 1. Wiederherstellen nur
  in eine Datei (`pqkeep decrypt db.pqkf -o db.dump`), dann einspielen – nie direkt aus einer Pipe.
  Ältere PQKeep-Versionen (bis beta.4) können Ströme nicht öffnen.
- **restic/Borg** verschlüsseln selbst (nicht post-quanten-sicher); PQKeep davor schalten, wenn die
  Backup-Dateien zusätzlich quantenfest geschützt sein sollen.
- Mehrere Admins mit eigenem Schlüssel: `--to` mehrfach (bis 64 Empfänger, Format v2).
- Ein Ordner-Backup **bricht mit Exit 1 ab**, wenn sich zwei Namen darin nur in der Groß-/Kleinschreibung
  unterscheiden, weil sich das Archiv sonst nicht wiederherstellen ließe (#397,
  [FILE_FORMAT.md](../reference/FILE_FORMAT.md)); einmal prüfen mit `find ORDNER | sort -f | uniq -Di`.
  Ältere Archive dieser Art: `decrypt --case-sensitive`.

## systemd-Timer (empfohlen)

```ini
# /etc/systemd/system/pqkeep-backup.service
[Service]
Type=oneshot
User=backup
ExecStart=/usr/local/bin/backup.sh
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/backups/pqkeep
CapabilityBoundingSet=
# Gesperrter Speicher (memfd_secret und Argon2id), siehe INSTALL.md „Gesperrter Speicher“:
LimitMEMLOCK=1200M
# Nur falls eine Passphrase nötig ist (z. B. Passphrase-Modus):
# LoadCredential=pqkeep-pass:/etc/pqkeep/pass
# im Skript: pqkeep --batch --passphrase-file "$CREDENTIALS_DIRECTORY/pqkeep-pass" …

# /etc/systemd/system/pqkeep-backup.timer
[Timer]
OnCalendar=*-*-* 03:17
Persistent=true
[Install]
WantedBy=timers.target
```

cron geht genauso (`17 3 * * * backup /usr/local/bin/backup.sh`); systemd bietet die Härtung oben.
PQKeep selbst läuft unter Linux zusätzlich in seiner Sandbox (Landlock, seccomp).

## Unbeaufsichtigt: `--batch` und `--passphrase-file`

| Option | Wirkung |
|---|---|
| `--batch` | fragt **nie** nach; fehlt eine Eingabe, Abbruch mit Exit-Code 2 |
| `--allow-unprotected-target` | erlaubt ein geheimes Ziel ohne wirksame private Dateirechte ausdrücklich auch im Batch-Modus; sonst Exit-Code 8. Andere lokale Konten und jeder mit dem Datenträger können die Ausgabe lesen; eigenen Ordner oder `umask=077` bevorzugen. |
| `--passphrase-file <pfad>` | Passphrase aus Datei: reguläre Datei, keine Verknüpfung, ≤ 4 KiB, eine Zeile; Linux: nur für den Eigentümer lesbar (`chmod 600`/`400`), Eigentümer = aufrufender Benutzer oder root (systemd-Credentials) |
| `--allow-without-secretmem` | schwächerer Speicherschutz, falls `memfd_secret` fehlt oder sein Kontingent nicht reicht (Warnung auf stderr); besser `LimitMEMLOCK=` anheben, siehe [INSTALL](INSTALL.md#gesperrter-speicher-memlock) |
| `--passphrase-stdin` | eine Zeile von stdin (nicht zusammen mit `--passphrase-file`) |
| `--sign-passphrase-file <pfad>` | nur mit `encrypt --sign-with`: Passphrase des Signaturschlüssels (Absender-Signatur, #44/#286), gleiche Regeln wie `--passphrase-file`; nötig, wenn die Datei selbst eine Passphrase bekommt |

Bei interaktivem `generate` oder `decrypt` mit einem Ziel prüft die CLI das Ziel vor der
Passphrase- und Faktordatei-Abfrage. Nach Bestätigung der Warnung werden diese Eingaben nicht
erneut verlangt. Die tatsächliche Ausgabe prüft den Schutz nochmals und bricht ab, falls er sich
inzwischen geändert hat.

- **Keine Umgebungsvariablen** für Passphrasen: sie sind über `/proc`, Absturzberichte und Kindprozesse
  sichtbar.
- Eine Passphrase auf dem Server ist schwächer als der Empfänger-Modus: wer den Server übernimmt, hat
  sie. Für Backups daher den Empfänger-Modus bevorzugen.

## Exit-Codes

`0` Erfolg · `1` Fehler · `2` Bedienfehler (auch `--batch` ohne Eingabe) · `3` Entschlüsselung
fehlgeschlagen · `4` Passphrase zu schwach · `5` Ziel existiert · `6` reserviert (früher Kontextmenü) ·
`7` Signatur ungültig (`verify`) · `8` geheimes Ziel ohne wirksame private Dateirechte. Die Exit-Codes sind eine stabile Schnittstelle. Maschinenlesbare
Ausgabe: `--json` bei `encrypt`, `decrypt`, `check`, `inspect`, `verify` (Schema und Beispiele:
[JSON.md](JSON.md)).

## Backups prüfen (`pqkeep check`)

Ein Backup ist nur so gut wie seine Wiederherstellung. `pqkeep check` prüft verschlüsselte Dateien
**vollständig** – alle Blöcke, Prüfsummen und Archivpfade wie beim Entschlüsseln –, schreibt aber
**nichts** (keine Ziel- und keine Temporärdateien; die Sandbox erlaubt nur Lesen). Dafür ist der
private Schlüssel bzw. die Passphrase nötig, also auf dem Admin-Rechner, nicht auf dem Server:

```sh
pqkeep check --key backup.key.json /mnt/backups/*.pqkf
```

- Eine Zeile je Datei (`OK: …` auf stdout, `FEHLER: …` auf stderr), am Ende eine Zusammenfassung.
  Jede Datei wird geprüft, auch wenn eine scheitert.
- Exit-Code: 0 alles in Ordnung, 3 falscher Schlüssel bzw. falsche Passphrase **oder** Manipulation
  (bewusst nicht unterscheidbar), 1 sonstiger Fehler (z. B. keine pqkeep-Datei, nicht lesbar), 2
  Bedienfehler. Bei mehreren Dateien zählt der erste Fehler.
- Ohne Geheimnis zeigt `pqkeep inspect` nur die Kopfdaten – das ist **keine** Integritätsprüfung.

## Monitoring mit JSON

Die ausführbaren Beispiele [check_backups.sh](../../../scripts/check_backups.sh) und
[check_backups.ps1](../../../scripts/check_backups.ps1) prüfen die ausgewählten Dateien mit
`pqkeep --batch check --json --key … --passphrase-file …`. Sie benötigen Bash mit **jq ≥ 1.6**
bzw. **PowerShell ≥ 7.4** (`pwsh` unter Linux). Skripte aus einem geprüften
Checkout verwenden und die folgenden Programm-, Schlüssel-, Passphrase- und Backup-Pfade anpassen.
Alle Dateien einer Auswahl müssen mit demselben Schlüssel und dessen Passphrase prüfbar sein;
die Beispiele sind für Empfänger-Backups ohne zusätzliche Faktordatei vorgesehen.

**Linux – als eigenes Bash-Skript speichern und ausführen:**

```bash
#!/usr/bin/env bash
shopt -s nullglob
files=(/mnt/backups/*.pqkf)
exec bash /opt/pqkeep/scripts/check_backups.sh \
  /usr/local/bin/pqkeep /secure/backup.key.json /secure/pass "${files[@]}"
```

`nullglob` erzeugt bei keinem Treffer eine leere Liste; das Monitoring meldet dann einen Fehler.
Eine explizite Soll-Liste, z. B. `files=("/mnt/backups/daily.pqkf" "/mnt/backups/weekly.pqkf")`,
erkennt auch einzelne fehlende Dateien. Ein Glob kennt nur vorhandene Einträge und kann diese
Vollständigkeit nicht garantieren. Auswahl: 1–1000 Quellen pro Aufruf (CLI-Grenze).

**PowerShell – als eigenes `.ps1`-Skript mit `pwsh -NoProfile -NonInteractive -File` ausführen:**

```powershell
$ErrorActionPreference = 'Stop'
$files = @(Get-ChildItem -LiteralPath '/srv/backups' -Filter '*.pqkf' -File |
    ForEach-Object { $_.FullName })
& '/opt/pqkeep/scripts/check_backups.ps1' `
    -Pqkeep '/usr/bin/pqkeep' `
    -KeyFile '/etc/pqkeep/backup.key.json' -PassphraseFile '/etc/pqkeep/pass' -Sources $files
exit $LASTEXITCODE
```

Auch hier ist eine Soll-Liste möglich: `$files = @('/srv/backups/daily.pqkf', '/srv/backups/weekly.pqkf')`.
`-LiteralPath` und Argumentlisten erhalten Leerzeichen, Unicode und Sonderzeichen. Die Skripte
als eigene Prozesse ausführen, nicht mit `source` bzw. Dot-Sourcing in die eigene Sitzung laden.

**Auswertung und Exit-Codes:** Beide Beispiele prüfen ausschließlich dokumentierte Felder aus
[JSON.md](JSON.md): `schema`, `command`, `ok`, `exit_code`, `results` und `summary` sowie
`error.code`/`error.kind`. Zusätzliche Felder sind erlaubt. Die Ergebnisquellen müssen zur Auswahl
passen, Zähler und Fehlercodes konsistent sein. Fehler werden mit maskiertem Quellpfad und stabiler
Fehlerart ausgegeben, z. B. `FEHLER / ERROR: "…/daily.pqkf" (decrypt_failed)`, gefolgt von Zählern.
`decrypt_failed` unterscheidet absichtlich nicht zwischen falschem Schlüssel/Passphrase und Manipulation.

- Exit **0** nur bei vollständigem, konsistentem Erfolg. Nicht-null-Exit-Codes von PQKeep werden
  beibehalten; bei mehreren Dateifehlern zählt der erste, nicht der höchste Code.
- Frühe Fehler (z. B. fehlender Schlüssel, eine einzelne fehlende Quelle) können nur `error`
  enthalten. Dann wird der Gesamtaufruf als fehlgeschlagen und die Auswahl als **nicht bestätigt**
  gemeldet; `results` und `summary` werden nicht vorausgesetzt.
- Leere Auswahl/ungültige Skriptargumente → **2**; fehlende Werkzeuge/Startfehler → **1**.
  Fehlendes, ungültiges oder widersprüchliches JSON → Fehler, vorhandener Nicht-null-Prozesscode
  bleibt erhalten, sonst **1**. Argumentfehler von PQKeep können Exit 2 **ohne JSON** liefern.
- Bash fängt den Programmaufruf mit `if` ab, damit `set -e` die Auswertung nicht überspringt.
  PowerShell sichert `$LASTEXITCODE` sofort und behandelt native Fehlercodes im Skript selbst;
  `ConvertFrom-Json`-Fehler werden abgefangen. stderr wird nicht in JSON gemischt.

**Geheimnisse und Grenzen:** Die Skripte lesen die Passphrase-Datei nicht selbst. Sie übergeben
nur deren Pfad; keine Passphrase in Code, Argumenten oder Umgebungsvariablen. Die Datei muss
bereits sicher bereitgestellt sein: UTF-8 ohne BOM, eine Zeile, höchstens 4 KiB, reguläre Datei;
Eigentümerrechte `0600`/`0400` (PQKeep prüft diese dort nicht).
Privater Schlüssel und Passphrase gehören auf den vertrauenswürdigen Prüf-/Admin-Rechner.
Keine Klartexte werden aus den Backups geschrieben, die Sandbox bleibt aktiv. Bash speichert nur
die JSON-Antwort kurz in einer privaten temporären Datei (`mktemp`, Modus `0600`) und entfernt sie
beim Beenden; so werden auch ungültige NUL-Bytes erkannt. PowerShell hält die Antwort im Speicher.

Die Statusausgabe enthält ausgewählte Dateipfade; Logs entsprechend schützen. Rohe JSON-Antworten,
stderr und Parserdetails werden nicht ausgegeben. Diese Beispiele prüfen weder Alter noch
Soll-Inventar der Backups und ersetzen keine Wiederherstellungsprobe. Für sehr große Auswahlen
ggf. kleinere Aufrufe und ein Zeitlimit des Schedulers vorsehen; ein Timeout muss als Fehler gelten.
Einbindung in cron, systemd oder Aufgabenplanung separat prüfen; hier wird kein Dienst eingerichtet.

## Grenzen

- Kein Dienst/Daemon und keine eigene Upload-Anbindung: Die CLI-Sandbox verbietet Netzwerkzugriffe
  bewusst; Uploads erledigen bewährte Werkzeuge.
- Release-Programme gibt es für Linux x86_64 und ARM64 (auch als Debian-Pakete).
- Backups regelmäßig mit `pqkeep check` prüfen (siehe oben) und gelegentlich wirklich wiederherstellen.
