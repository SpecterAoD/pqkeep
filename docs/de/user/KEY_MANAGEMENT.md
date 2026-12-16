# Schlüsselverwaltung

[English](../../en/user/KEY_MANAGEMENT.md) | **Deutsch**

## Sicherung

- **Schlüsseldatei** (`*.key.json`) und **Passphrase** sind beide nötig. Ohne Passphrase ist die
  Schlüsseldatei wertlos – es gibt **keine Wiederherstellung** und keine Hintertür.
- Schlüsseldatei an mindestens zwei getrennten Orten sichern (z. B. verschlüsselter USB-Stick an
  einem anderen Ort, Backup-Medium). Die Datei ist mit AES-256-GCM verschlüsselt; die **Metadaten**
  (Name, Organisation …) stehen aber im Klartext darin.
- Die Passphrase getrennt von der Datei aufbewahren, z. B. im Passwortmanager oder auf Papier an
  einem sicheren Ort – nie neben der Schlüsseldatei.
- **Faktordatei** (optional, `pqkeep factor --out <Pfad>`, dann `--factor-file <Pfad>`): 32 zufällige
  Bytes, die zusätzlich zur Passphrase nötig sind. Getrennt von Schlüsseldatei und Passphrase
  aufbewahren (z. B. USB-Stick) und an einem zweiten Ort sichern. Geht sie verloren, lässt sich
  **nichts** mehr öffnen, was damit geschützt wurde – auch nicht mit der richtigen Passphrase.
  Sie muss Ihnen gehören und darf nur für Sie lesbar sein (Linux: `chmod 600`; Windows: Zugriffsliste nur für das eigene
  Konto, SYSTEM und Administratoren, #129). Auf Datenträgern
  ohne wirksame Rechte (z. B. FAT-USB-Stick mit `fmask=022`) brauchen Anlegen und Verwenden jedes Mal
  `--allow-unprotected-target`; besser mit `umask=077` einhängen. pqkeep
  überschreibt sie nie und zeigt ihren Inhalt nie an. Wer sie kopieren kann, besitzt den Faktor –
  sie schützt vor einer erratenen oder abgegriffenen Passphrase, nicht vor Schadsoftware auf dem
  eigenen Rechner. Dateien und Schlüssel mit Faktordatei (Format v2) können ältere
  pqkeep-Versionen nicht öffnen. Menü („Faktordatei erzeugen“), geführte Abläufe und Kontextmenü
  bieten sie ebenfalls an und fragen beim Entschlüsseln bzw. Signieren nur dann danach, wenn die
  Datei oder der Schlüssel sie verlangt.
- Öffentliche Schlüssel (`*.pub.json`) sind nicht geheim; sie lassen sich jederzeit mit
  `pqkeep export` aus der Schlüsseldatei neu erzeugen.
- Verschlüsselte Dateien (`.pqkf`) im Empfänger-Modus lassen sich **nur** mit der passenden
  Schlüsseldatei öffnen – ohne Sicherung des Schlüssels sind sie verloren.

## Passphrase ändern

`pqkeep rekey DATEI --out NEU` ändert den Schutz einer Schlüsseldatei, ohne Schlüssel oder
Schlüssel-ID zu ändern. Ein bestätigter Austausch an Ort und Stelle braucht eine neue exakte
verschlüsselte Sicherung; v2-Faktor und KDF bleiben standardmäßig gleich. Alte Kopien der
Schlüsseldatei werden nicht widerrufen. [Anleitung und Grenzen](REKEY.md).

## Rotation und Ablauf

- Schlüssel tragen ein Erstellungsdatum (`created_utc`), aber kein Ablaufdatum. Empfehlung:
  Verschlüsselungsschlüssel (ML-KEM) etwa alle 1–2 Jahre oder sofort bei Verdacht auf
  Kompromittierung ersetzen.
- Ablauf einer Rotation: neuen Schlüssel erzeugen, neuen öffentlichen Schlüssel weitergeben (mit
  Fingerabdruck über einen zweiten Kanal bestätigen lassen), alte Daten mit dem alten Schlüssel
  entschlüsseln und mit dem neuen erneut verschlüsseln, alten Schlüssel erst danach außer Betrieb
  nehmen.
- Wird ein Schlüssel kompromittiert, sind alle damit verschlüsselten Dateien betroffen – auch alte
  Kopien. Rotation schützt nur künftige Daten.

## Löschen

Sicheres Löschen ist auf SSDs und modernen Dateisystemen **unzuverlässig** (Wear Leveling, Kopien,
Snapshots). Schutzprinzip ist daher Verschlüsselung statt Löschen: unverschlüsselte Originale gar
nicht erst dauerhaft speichern, Datenträger mit Vollverschlüsselung betreiben. PQKeep löscht
Originale nach dem Verschlüsseln bewusst nicht.

## Fingerabdrücke prüfen

Bevor man für jemanden verschlüsselt, den Fingerabdruck seines öffentlichen Schlüssels
(`pqkeep inspect anna.pub.json`) über einen zweiten Kanal bestätigen (Telefon, persönlich).
Sonst kann ein untergeschobener Schlüssel unbemerkt bleiben.
