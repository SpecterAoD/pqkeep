# OpenPGP mit Post-Quanten-Hybridverfahren (RFC 9980)

[English](../../en/user/PGP.md) | **Deutsch**

`pqkeep pgp` erzeugt OpenPGP-v6-Schlüssel und liest und schreibt OpenPGP-Dateien mit den
Post-Quanten-Hybridverfahren aus [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html):
ML-DSA-65+Ed25519 für Signaturen und ML-KEM-768+X25519 für die Verschlüsselung (#479). Bestehende
`.pqkf`-Dateien und Schlüssel bleiben unverändert. Die OpenPGP-Implementierung ist
[rPGP](https://github.com/rpgp/rpgp) 0.23 (MIT/Apache-2.0) auf den gepatchten Krypto-Providern von PQKeep.

## Befehle

```sh
pqkeep pgp keygen -n "Backup-Server <backup@example.org>" -o pgp.key.json
pqkeep pgp export -k pgp.key.json -o backup.asc           # öffentliches Zertifikat (ASCII-Armor)
pqkeep pgp encrypt backup.tar -r backup.asc -o backup.tar.pgp
pqkeep pgp decrypt backup.tar.pgp -k pgp.key.json -o backup.tar
pqkeep pgp sign bericht.pdf -k pgp.key.json -o bericht.pdf.asc
pqkeep pgp verify bericht.pdf -s bericht.pdf.asc -c backup.asc   # [VERIFIED] <Fingerabdruck>
pqkeep pgp verify bericht.pdf -s bericht.pdf.asc -c backup.asc --strict   # Schlüssel muss jetzt noch gelten
```

`keygen`, `export`, `decrypt` und `sign` kennen `--passphrase-stdin`, das globale `--passphrase-file`
und `--factor-file`. Bis zu 64 Empfänger je Datei (`-r` wiederholbar). `keygen` und `export` zeigen
den OpenPGP-v6-Fingerabdruck; `verify` zeigt den des Unterzeichners.

## Schutz

### Schlüssel nur im PQKeep-Container

Das geheime Schlüsselmaterial (Ed25519- und ML-DSA-65-Seed, X25519 und ML-KEM-768-Seed, 160 Byte)
liegt nur in einem PQKeep-Schlüsselcontainer: Passphrase mit Argon2id, AES-256-GCM, optional
Faktordatei, Algorithmus-ID `PGP-MLDSA65ED25519-MLKEM768X25519`. Die Erstellzeit des Containers ist
die Erstellzeit des OpenPGP-Schlüssels; der Fingerabdruck ist daher stabil. `export` baut das
Zertifikat mit frischen Selbstsignaturen neu; nur öffentliche Daten verlassen den Container. Ein
Import vorhandener OpenPGP-Geheimschlüssel ist nicht vorgesehen.

### Nur RFC-9980-Verfahren

Bevor rPGP fremde Daten parst, liest die eigene Vorprüfung von PQKeep nur die Paketköpfe und lässt
nichts außer v6-Paketen mit RFC-9980-Verfahren, SHA-2/SHA-3 (256/512) und SEIPD v2 mit AES-256
(OCB/GCM) durch. Altes Paketformat, v4, RSA, DSA, NIST-Kurven, passwortverschlüsselte Daten,
Kompression, Padding außerhalb des verschlüsselten Teils und nachlaufende Daten werden abgelehnt
(Exit-Code 1). Entschlüsselt wird genau das Datei-Handle, das die Vorprüfung gelesen hat. Die Vorprüfung wird gefuzzt.

### Nur authentifizierte Ausgabe

Beim Entschlüsseln entsteht zuerst eine private temporäre Datei; veröffentlicht wird sie ohne
Überschreiben erst, wenn die verschlüsselten Daten bis zum Ende authentifiziert sind. Falscher
Schlüssel, Manipulation oder Kürzung hinterlassen keine Ausgabe (Exit-Code 3); Schreibfehler wie
eine volle Platte sind Ein-/Ausgabefehler (Exit-Code 1).

### Signaturprüfung

`pqkeep pgp verify` akzeptiert eine Signatur nur von dem Schlüssel, den sie als Aussteller nennt:
vom Primärschlüssel, wenn eine Selbstsignatur ihm das Signier-Flag gibt, oder von einem
Signier-Unterschlüssel mit RFC-9980-Verfahren, Signier-Flag und gültiger Rückbindung.
Schlüssel nur für Zertifizierung oder Authentifizierung werden abgelehnt (Exit-Code 7).

### Ablauf und Widerruf

Über Ablauf und Flags entscheidet die neueste gültige Selbstsignatur, egal an welcher Stelle der Datei
sie steht (#499). Selbstsignaturen aus der Zukunft oder mit abgelaufener eigener Laufzeit zählen nicht,
solange es eine gültige gibt. Ein abgelaufener *Schlüssel* fällt nicht auf ältere Selbstsignaturen
zurück.

- **Verschlüsseln:** Zertifikat und ein Unterschlüssel mit Verschlüsselungs-Flag müssen jetzt gültig
  sein. Sonst nennt PQKeep den Grund und schreibt nichts (Exit-Code 1). Eigene alte Dateien lassen
  sich weiterhin entschlüsseln.
- **`verify` (Standard):** Der Schlüssel muss gültig gewesen sein, als die Signatur entstand.
  Signaturen aus der Zeit vor dem Ablauf bleiben gültig. Ein Widerruf als *ersetzt* (superseded) oder
  *stillgelegt* (retired) lässt ältere Signaturen gültig; einer als *kompromittiert*, ohne oder mit
  einem anderen Grund entwertet alle.
- **`verify --strict`:** Der Schlüssel muss auch jetzt noch gelten; abgelaufen oder widerrufen heißt
  immer „ungültig“.
- Eine abgelaufene Signatur ist ungültig, ebenso eine, deren Zeitpunkt nicht zum Schlüssel passt oder
  in der Zukunft liegt. Zeiten dürfen der Systemuhr bis zu 300 Sekunden voraus sein.

Den Zeitpunkt der Signatur setzt der Unterzeichner. Wer einen abgelaufenen oder stillgelegten Schlüssel
stiehlt, kann Signaturen zurückdatieren; die Standardprüfung kann das nicht erkennen. Einen gestohlenen
Schlüssel als *kompromittiert* widerrufen oder `--strict` verwenden. PQKeep kennt nur Widerrufe, die in
der Zertifikatsdatei stehen, und fragt nie einen Schlüsselserver; aktuelle Zertifikate besorgen.

### Gesperrter Speicher

Schlüsselableitung, Signieren, Sitzungsschlüssel und Entschlüsseln laufen auf gesperrtem Stack und
in einem gesperrten Heap-Bereich; scheitert die Sperre, läuft nichts. Ein Test durchsucht einen
frischen Prozess nach Verschlüsselung, Entschlüsselung und spätem Authentifizierungsfehler nach
Klartext- und Seed-Bytes außerhalb gesperrten Speichers.
Ein Vorgang braucht etwa 4,5 MiB `memfd_secret`; das zählt zusammen mit allen anderen Prozessen des
Benutzers gegen das memlock-Limit, siehe [INSTALL.md](INSTALL.md#gesperrter-speicher-memlock).

## Grenzen

- Nur ML-DSA-65+Ed25519 und ML-KEM-768+X25519. ML-DSA-87+Ed448 / ML-KEM-1024+X448 und SLH-DSA
  können folgen (#495). Klassische OpenPGP-Schlüssel und -Nachrichten (RSA, ECC) werden abgelehnt.
- rPGP kompiliert seine klassischen Verfahren weiterhin mit; PQKeep nutzt sie nie und lehnt solche
  Daten ab, bevor rPGP sie parst. Ob sie sich abschalten lassen, ist mit rPGP im Gespräch
  ([Diskussion #981](https://github.com/rpgp/rpgp/discussions/981)).
- Entschlüsseln läuft in einem festen gesperrten Bereich von 4 MiB. Nachrichten, deren Pakete auf
  einmal mehr brauchen, können scheitern – etwa manche großen Nachrichten anderer Implementierungen
  (`sq`-Ausgabe ab etwa 32 MiB). PQKeep bricht dann mit `Ein-/Ausgabefehler (out of memory)` ab und
  schreibt keine Ausgabe.
- Der Widerruf einzelner Benutzerkennungen wird nicht ausgewertet; PQKeep erkennt Schlüssel nur am
  Fingerabdruck.
- Verschlüsselte Ausgabe ist binär; Zertifikate und Signaturen sind ASCII-Armor.
- Interoperabilität mit Sequoia (`sq`) wird in der CI geprüft (`scripts/pgp_interop_sq.py`).
- Kein unabhängiges Audit.
