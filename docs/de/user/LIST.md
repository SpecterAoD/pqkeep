# Archivliste ohne Extraktion

[English](../../en/user/LIST.md) | **Deutsch**

`pqkeep list DATEI.pqkf` zeigt auf ausdrücklichen Aufruf Namen, Pfade, Typen und Dateigrößen
nach vollständiger Prüfung des Containers. Dateiinhalte werden gestreamt geprüft und verworfen.
Das Programm legt dafür keine Ausgabedatei und keinen temporären Klartext-Spool an.

```
pqkeep list backup.pqkf
pqkeep list backup.pqkf --key backup.key.json --json
pqkeep --batch --passphrase-file /geschuetzt/passphrase list backup.pqkf --json
```

Passphrases werden wie bei `decrypt` verdeckt, über `--passphrase-stdin` oder eine geschützte
Passphrase-Datei gelesen; niemals als Argument oder Umgebungsvariable. `--factor-file` ergänzt
bei Bedarf den Zugang oder die geschützte Schlüsseldatei. Kein stilles Ignorieren eines fehlenden
oder überflüssigen Faktors. Eine Quelle pro Aufruf; kein `--out`, keine Extraktion.

**Die Liste enthält vertrauliche Metadaten.** Sie gehört nur in ausdrücklich gewählte Ausgaben,
nicht in automatische Logs. Wer stdout umleitet, speichert diese Metadaten selbst als Klartext.
Textausgabe zitiert Namen; die Spalten sind Typ, Bytes (`-` beim Ordner), Pfad. Die Zusammenfassung
enthält Dateien, Ordner, Dateibytes. Die Reihenfolge entspricht dem Archiv. Leere Ordner und leere
Dateien werden unterschieden.

**Geprüfte Containerintegrität bedeutet keine Absenderidentität.** Jeder mit einem öffentlichen
Empfängerschlüssel kann einen gültigen Container erstellen. Absender-Signaturen gibt es seit Format v3 (#44, [V3_SIGNED.md](../reference/V3_SIGNED.md));
die Liste zeigt keine Identität und ersetzt weder Signaturprüfung noch Backup-Manifest oder Restore-Probe.

Alle Blöcke, Inhaltsprüfsummen, Pfade, Konflikte, Eintragszahl, Archivende und STREAM-Ende werden
geprüft, bevor die Bibliothek ein Ergebnis liefert und die CLI Namen ausgibt. Bei falschem Zugang,
Manipulation, Lesefehler oder Listengrenze gibt es keine Teilliste. stdout ist kein atomarer
Transport: Nach erfolgreicher Prüfung kann ein Schreib-/Flush-Fehler die Ausgabe verkürzen;
der Exit-Code ist dann ungleich null. Bei JSON müssen Aufrufer das vollständige Objekt **und**
den Exit-Code prüfen. Bei einem späteren Ausgabefehler können `ok`/`exit_code` im bereits
geschriebenen Objekt noch den erfolgreichen Prüfschritt beschreiben; der echte Prozess-Exit
zeigt dann den Übertragungsfehler. Es wird kein zweites JSON-Objekt angehängt.

### Grenzen und Kompatibilität

- Datei-/Verzeichniscontainer aller Formate v1–v4; Stromcontainer (v4, `encrypt --stdin`) haben keine
  Einträge, die Liste zeigt dort nur die Bytezahl. Keine Formatmigration.
- Listengrenzen: **10.000 Einträge und 16 MiB summierte UTF-8-Pfadbytes**, zusätzlich zu bestehenden
  Pfadregeln. Bei Überschreitung Fehler, kein Abschneiden oder Disk-Fallback. `check`/`decrypt`
  behalten ihre bisherigen Grenzen und können größere gültige Archive weiter prüfen/entpacken.
- Inhaltspuffer sind gestreamt, Metadaten und Prüfstrukturen benötigen weiteren begrenzten Speicher;
  16 MiB ist keine Garantie über den gesamten Prozessspeicher. Der gesamte Inhalt muss gelesen
  werden; eine Liste großer Archive kann entsprechend lange dauern.
- Bestehende Source-Pfad-/TOCTOU-, Argon2-, Speicherhärtungs- und Plattformgrenzen gelten weiter.
  Linux: vorhandene Sandbox mit ausschließlich notwendigen Lesepfaden; Windows: keine gleichwertige
  Sandbox oder neue ACL-/Antivirus-Garantie. Keine Wiederaufnahme oder temporäre Datenübernahme.
- Exit-Codes wie bisher: 0 Erfolg, 1 allgemeiner Fehler/Listengrenze, 2 Bedienfehler/Faktorbedarf,
  3 falscher Zugang oder kryptografische Manipulation. Parserfehler bleiben entsprechend klassifiziert.

### JSON-Vertrag

Nur `list --json` verwendet **`pqkeep-list/1`**, weil es bewusst Archivpfade zeigt. Die bisherigen
Befehle behalten `pqkeep-json/1` und zeigen weiterhin keine Archiv-Inhaltspfade. Ein Objekt/eine
Zeile; gemeinsame Felder `schema`, `command`, `ok`, `exit_code`. Erfolg enthält `source`
(Argumentpfad), `authentication: "container_integrity"`, `entries` und `summary`.
Ein Eintrag hat `kind: "file" | "directory"`, `path` und `bytes` (Zahl oder `null` beim Ordner).
Bei Fehlern nur die gemeinsame Hülle und `error: {code, kind, message}`; keine `entries`, keine
inneren Archivnamen und keine Erfolgs-/Authentisierungszusage. Auch frühe Datei-/Sandboxfehler
verwenden das List-Schema. Fehler der Argumentparser selbst: stderr/Exit2 ohne JSON wie bisher.
Feldreihenfolge ist unerheblich; unbekannte Felder ignorieren. Der allgemeine Core-/Protokollvertrag
bleibt #98, eine GUI bleibt #63. Entwurf/Testzuordnung: [LIST_DESIGN.md](../../en/security/LIST_DESIGN.md).
