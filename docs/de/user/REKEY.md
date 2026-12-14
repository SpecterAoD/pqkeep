# Passphrase einer Schlüsseldatei ändern

[English](../../en/user/REKEY.md) | **Deutsch**

`pqkeep rekey` erneuert den Passphrase-Schutz einer **privaten Schlüsseldatei**. Schlüsselmaterial,
Key-ID (auch AES), öffentlicher Schlüssel, Erstellungszeit, Metadaten und v1/v2-Format bleiben
gleich. Vorhandene Empfängerarchive und Signaturen nutzen diese Identität weiter. Der Befehl
ändert weder die eigene Passphrase eines `.pqkf`-Archivs noch den zugrunde liegenden Schlüssel.

### Neue Ausgabe: Original erhalten

```text
pqkeep rekey anna.key.json --out anna.neu.key.json
```

Alte Passphrase eingeben, danach eine starke neue Passphrase zweimal; die Terminaleingabe bleibt
verdeckt. Neue Passphrasen müssen die bestehenden Regeln erfüllen (standardmäßig 128 Bit, mit
`--min-bits` bis 256). Alte Zugänge werden ohne neue Stärkeschwelle authentifiziert. Das Ziel
darf nicht existieren. Die Quelle bleibt unverändert. Ergebnis prüfen und durch Öffnen eines
bekannten Empfängerarchivs oder Signieren von Testdaten verifizieren, bevor die Sicherungsstrategie
geändert wird. `inspect` prüft Struktur und öffentliche Metadaten, authentifiziert allein aber
keine Passphrase.

### Ausdrücklicher Austausch mit exakter Sicherung

```text
pqkeep rekey anna.key.json --out anna.key.json --backup anna.alt.key.json --force
```

Vor dem Austausch wird eine Bestätigung verlangt. Die Sicherung muss ein neuer, separater Pfad
sein. Dort werden **zuerst** die exakten alten verschlüsselten Bytes veröffentlicht. Fremde
bestehende Ziele und vorhandene Sicherungen werden auch mit `--force` nie ersetzt. Unter Unix
können mehrfach hartverlinkte Quellen nicht am selben Pfad ausgetauscht werden; neue Ausgabe
verwenden. Quell-, Ziel- und Sicherungsverzeichnis müssen vertrauenswürdig sein, nur ein
Schreiber darf aktiv sein.

Bei v2 zusätzlich `--factor-file PFAD` mit **demselben Faktor** der alten Datei angeben. Dieser
wird weder entfernt noch gewechselt; auch neue Datei und alte Sicherung brauchen ihn. Ein Faktor
bei v1 bzw. ein fehlender Faktor bei v2 ist ein Fehler.

### Automatisierung und Bibliothek

```text
pqkeep --batch rekey anna.key.json --out anna.neu.key.json --passphrase-stdin
```

Genau drei UTF-8-Zeilen über stdin liefern: alte Passphrase, neue Passphrase, Bestätigung der
neuen Passphrase. Jede Zeile mit LF beenden (CRLF unterstützt), danach stdin schließen. Pro
Zeile einschließlich Abschluss höchstens 4 KiB. Fehlende/zusätzliche Zeilen, ungültiges UTF-8
und falsche Bestätigung veröffentlichen kein Ergebnis. Keine Secrets in Argumente,
Umgebungsvariablen oder Shell-History schreiben. Austausch im Batch erfordert zusätzlich
`--backup`, `--force --yes`. Ohne ausdrückliches stdin fragt Batch nie nach.

Die globale Option `--passphrase-file` wird hier abgelehnt: Eine Datei wäre zwischen altem und
neuem Zugang mehrdeutig. Bestehende Befehle behalten ihr bisheriges Verhalten.

Die Bibliothek bietet `KeyFile::rekey` für authentifiziertes Neuverpacken im Speicher und
`RekeyFile` mit `RekeyOptions` für begrenzte reguläre Eingaben und sichere Veröffentlichung.
Letzteres prüft die alten verschlüsselten Bytes vor Commit erneut; das ist **kein** atomarer
Compare-and-swap und kein Prozesslock. KDF-Parameter bleiben standardmäßig exakt gleich,
Salt/Nonce werden frisch erzeugt. Nur die Core-API nimmt ausdrückliche KDF-Anpassungen an;
Speicher-, Iterations- und Parallelitätskomponenten dürfen nicht sinken. Derselbe starke Zugang
darf zur Erneuerung des Schutzes erneut verwendet werden.

### Wiederanlauf und Grenzen

| Fehlerpunkt | Prüfbarer Zustand |
|---|---|
| Vor Veröffentlichung der Sicherung | Original bleibt; Prozessabbruch kann privaten verschlüsselten Temp hinterlassen |
| Während/nach Sicherung | Original bleibt; vollständige alte Sicherung kann bereits existieren |
| Vor Austausch der Quelle | Original plus vollständige Sicherung; verschlüsselter Temp kann bleiben |
| Nach Austausch | Vollständiger neuer Schutz plus exakte alte Sicherung; trotzdem Fehler möglich |

Dateiname allein beweist keinen Erfolg. Temps niemals automatisch übernehmen. Aktuellen
Schlüssel und Sicherung erhalten, den gewünschten vollständigen Schlüssel authentifizieren und
an bekannten Daten prüfen. Zum Restore eine geprüfte Sicherung an einen **neuen, nicht bestehenden
privaten Pfad** kopieren, beide bisherigen Kopien erhalten und dort alte Passphrase sowie bei v2
Faktor nutzen. Wiederholung überschreibt die bestehende Sicherung nicht; nach Zustandsprüfung
einen anderen neuen Sicherungspfad wählen. Es gibt keinen automatischen Restore.

Neuausgaben und Sicherungen benötigen Hardlinks; sonst schlägt Rekey geschlossen fehl. Linux
legt neue Dateien mit 0600 an und liest final ohne Linkfolgen/nicht blockierend. Windows legt
neue Schlüsseldateien und Sicherungen mit eigener privater ACL an (nur Eigentümer und SYSTEM),
unabhängig vom Verzeichnis (#412). Native Sharing-Locktests prüfen Lese- und
Austauschsperren, keine Antivirus-, feindliche Reparse-Race- oder zusätzliche ACL-Garantie.
Finale Linkprüfungen schützen nicht gegen fremde Schreiber im Elternverzeichnis.

Dateiinhalte werden vor Veröffentlichung synchronisiert; Eltern-sync bleibt best effort.
Prozessabbruchtests lassen den Kernel laufen und belegen **keine OS-Absturz-/Stromverlustgarantie**.
Fehlgeschlagenes Cleanup kann verschlüsselte Temps hinterlassen, Recovery übernimmt sie nie.

Alte Kopien und Sicherungen behalten alten Schutz. Ein Wechsel löscht oder widerruft sie nicht
sicher; entsprechend aufbewahren. Keine Schlüssel-/Containerformatmigration, neue Kryptografie,
neue Abhängigkeit, HTTP-Schnittstelle oder GUI-Erweiterung.

Entwurf, stabile Akzeptanz-IDs und Testpfade: [security/REKEY_DESIGN.md](../../en/security/REKEY_DESIGN.md).
Ausführungsnachweise und native CI: [PR #282](https://github.com/SpecterAoD/pqkeep/pull/282).
Rückweg ist ein separater geprüfter Code-Revert ohne Datenformatumwandlung.
