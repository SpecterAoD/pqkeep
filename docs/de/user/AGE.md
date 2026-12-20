# age-Interoperabilität (hybrid `mlkem768x25519`)

[English](../../en/user/AGE.md) | **Deutsch**

`pqkeep age` liest und schreibt Dateien im [age](https://age-encryption.org)-Format für den
**hybriden Post-Quanten-Empfänger `mlkem768x25519`** (ML-KEM-768 kombiniert mit X25519, dasselbe
Profil wie das offizielle age v1.4 und rage). Es ist ein separates Format: Bestehende `.pqkf`-Dateien,
Schlüssel und Formate bleiben unverändert (#478).

## Befehle

```sh
pqkeep age keygen -n "Backup-Server" -o age.key.json   # neue Identität im PQKeep-Schlüsselcontainer
pqkeep age recipient age.key.json                       # Empfänger age1pq1… anzeigen
pqkeep age encrypt backup.tar --recipient age1pq1… -o backup.tar.age
pqkeep age decrypt backup.tar.age -k age.key.json -o backup.tar
pqkeep age import --identity key.txt -n "Alter Schlüssel" -o age.key.json   # age-keygen-Identität übernehmen
```

`keygen`, `import` und `decrypt` kennen wie die übrigen Schlüsselbefehle `--passphrase-stdin`, das
globale `--passphrase-file` und `--factor-file`. Bis zu 64 Empfänger je Datei (`--recipient` wiederholbar).

## Schutz

### Keine Klartext-Identitäten

Die age-Identität liegt nur in einem **PQKeep-Schlüsselcontainer**: Passphrase mit Argon2id,
AES-256-GCM, optional Faktordatei, Algorithmus-ID `AGE-MLKEM768X25519`. PQKeep schreibt nie eine
Klartext-Identitätsdatei und liest zum Entschlüsseln keine. `import` liest eine vorhandene
Klartext-Identität einmalig (nur für den Eigentümer lesbar, eine Identität, höchstens 4 KiB) in
gesperrten Speicher; die Klartextdatei danach löschen.

### Nur authentifizierte Ausgabe

Beim Entschlüsseln entsteht zuerst eine private temporäre Datei; veröffentlicht wird sie ohne
Überschreiben erst, wenn der age-Strom sein authentifiziertes Ende erreicht hat. Falscher Schlüssel,
Manipulation oder Kürzung hinterlassen keine Ausgabe (Exit-Code 3); Schreibfehler wie eine volle
Platte sind Ein-/Ausgabefehler (Exit-Code 1), nicht Exit-Code 3. Ein vorhandenes Ziel wird nie
überschrieben.

### Gesperrter Speicher

Schlüsselableitung, Entpacken und der Strom laufen auf gesperrtem Stack und in einem gesperrten
Heap-Bereich; scheitert die Sperre, läuft nichts. Tests durchsuchen einen frischen Prozess nach
Verschlüsselung, Entschlüsselung und spätem Authentifizierungsfehler nach Klartext- und Seed-Bytes
außerhalb gesperrten Speichers.

## Grenzen

- Nur `mlkem768x25519`. Reine X25519-Empfänger, Passphrase-Dateien (scrypt), SSH-Schlüssel,
  Plugins und P-256-Tag-Empfänger werden nicht unterstützt; NIST-Kurven sind aus dem Build entfernt.
- Nur einzelne reguläre Dateien; kein Armor, keine Ordner, kein Strom von der Standardeingabe.
- Provider ist age 0.13.0 mit dokumentierten PQKeep-Patches (`vendor/patches/issue-478/`); die
  vollständige Upstream-Testsuite samt C2SP-Testkit läuft in der CI gegen diese Patches.
- Interoperabilität mit dem offiziellen Go-age v1.4.0 (feste Prüfsumme) läuft in der CI in beide
  Richtungen für sieben Größen bis 8 MiB (`scripts/age_interop_go.py`).
- Kein unabhängiges Audit.
