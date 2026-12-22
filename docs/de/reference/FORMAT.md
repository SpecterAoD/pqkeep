# Container-Format (Schlüsseldatei)

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/reference/FORMAT.md) | **Deutsch**

> Dieses Dokument beschreibt die **Schlüsseldatei** (`*.key.json`, Version 1). Mit einer Faktordatei entsteht Version 2 der Schlüsseldatei ([V2_DRAFT.md](V2_DRAFT.md)). Verschlüsselte Dateien (`.pqkf`): [FILE_FORMAT.md](FILE_FORMAT.md).

> **Wichtig:** Die Metadaten (Name, Organisation, Firma, Abteilung, Account-Typ) und der öffentliche
> Schlüssel sind **nicht verschlüsselt**. Sie sind nur gegen Änderung geschützt. Bitte
> personenbezogene Daten bewusst eintragen (DSGVO).

## Beispiel (gekürzt)

```json
{
  "magic": "PQKEEP-KEY",
  "format_version": 1,
  "algorithm": "ML-KEM-768",
  "key_id": "3f9c…(64 Hex-Zeichen)…",
  "created_utc": "2026-11-06T20:00:00Z",
  "metadata": {
    "name": "Test User",
    "organization": "Example Org",
    "department": "IT-Sicherheit",
    "account_type": "service"
  },
  "public_key": "…(Base64)…",
  "kdf": {
    "algorithm": "argon2id",
    "version": 19,
    "memory_kib": 262144,
    "iterations": 3,
    "parallelism": 8,
    "salt": "…(Base64, 32 Byte)…"
  },
  "cipher": {
    "algorithm": "aes-256-gcm",
    "nonce": "…(Base64, 12 Byte)…",
    "ciphertext": "…(Base64: Seed bzw. Schlüssel + 16 Byte Tag)…"
  }
}
```

## Felder

| Feld | Inhalt | Prüfung beim Einlesen |
|---|---|---|
| `magic` | `PQKEEP-KEY` | exakt |
| `format_version` | `1` | nur `1` (Downgrade-Schutz, neuere Versionen: „nicht unterstützt“) |
| `algorithm` | `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `AES-256`, `AGE-MLKEM768X25519` (32-Byte-X-Wing-Seed für `pqkeep age`, #478), `PGP-MLDSA65ED25519-MLKEM768X25519` (160 Byte RFC-9980-Schlüsselmaterial für `pqkeep pgp`, #479) | bekannte ID |
| `key_id` | ML-KEM/ML-DSA: SHA3-256 des öffentlichen Schlüssels; AES: 32 Zufallsbytes | 64 Hex-Zeichen, nur Kleinbuchstaben; bei ML-KEM/ML-DSA muss sie zum öffentlichen Schlüssel passen |
| `created_utc` | RFC 3339, nur UTC: `JJJJ-MM-TTThh:mm:ssZ` | streng (kein Offset, keine Bruchteile, gültiges Datum, 1970–9999) |
| `metadata.name` | Pflicht | 1–128 Zeichen, NFC, keine Steuerzeichen, nicht nur Leerzeichen |
| `metadata.organization/company/department` | optional (fehlt = nicht gesetzt) | wie `name` |
| `metadata.account_type` | optional | wie `name`, höchstens 64 Zeichen |
| `public_key` | Base64; AES: leer | exakte Länge laut FIPS 203/204 |
| `kdf.*` | Argon2id, Version 19 (0x13), m/t/p, Salt | m 64 MiB–1 GiB, t 3–10, p 1–16, Salt 16–64 Byte |
| `cipher.*` | AES-256-GCM, Nonce, Chiffrat | Nonce 12 Byte; Chiffrat = Geheimnislänge + 16 |

Allgemein: unbekannte oder doppelte Felder werden abgelehnt, Base64 streng (Standard-Alphabet mit
Padding, keine nicht-kanonischen Kodierungen, keine Leerzeichen), Dateigröße höchstens 64 KiB,
fehlerhafte Eingaben führen nie zu einem Absturz (Property-Tests).

## Was ist verschlüsselt, was geschützt?

- **Verschlüsselt:** nur der private Teil: ML-KEM-Seed (64 Byte), ML-DSA-Seed (32 Byte) bzw.
  AES-256-Schlüssel (32 Byte).
- **Authentifiziert (AAD):** alle übrigen Felder. Sie werden in fester Reihenfolge mit
  Längenpräfixen kodiert (nicht als JSON-Text, da JSON mehrdeutig formatierbar ist). Jede Änderung
  an Metadaten, Zeit, Schlüssel-ID, öffentlichem Schlüssel, KDF-Parametern oder Salt lässt das
  Entsperren scheitern.
- **Zusätzlich beim Entsperren:** Aus dem Seed wird der öffentliche Schlüssel neu abgeleitet und mit
  dem gespeicherten verglichen.
- **Schlüssel-ID bei AES zufällig:** Ein Hash des Schlüssels würde erlauben, einen geratenen
  Schlüssel ohne Passphrase zu überprüfen.

## Datei

- Atomar geschrieben: Temporärdatei im Zielordner → `fsync` → Veröffentlichen. Ohne Überschreiben
  per Hardlink (scheitert atomar, wenn die Datei existiert), mit ausdrücklichem Überschreiben per
  Umbenennen. Auf Dateisystemen ohne Hardlinks (z. B. FAT) Prüfen + Umbenennen (nicht atomar).
- **Linux:** Rechte `0600`; beim Laden Warnung, wenn Gruppe oder andere lesen dürfen.
- **Windows:** geheime Dateien erhalten beim Anlegen eine geschützte ACL für Eigentümer und SYSTEM,
  die vor dem Schreiben geprüft wird. Öffentliche Dateien und Chiffretexte erben weiterhin die
  Rechte des Zielordners. Datenträger ohne dauerhafte ACLs werden für geheime Dateien abgelehnt;
  außer wenn der Bibliotheksaufrufer sie ausdrücklich mit `files::allow_unprotected_target(true)`
  freigibt. Die CLI fragt interaktiv mit Vorauswahl Nein; Batch und JSON benötigen
  `--allow-unprotected-target`.
- Der Container enthält keine Pfade.

## Öffentliche Schlüsseldatei (`*.pub.json`)

Zum Weitergeben (z. B. damit andere Dateien für Sie verschlüsseln): `magic` = `PQKEEP-PUB`,
`format_version`, `algorithm` (nur ML-KEM/ML-DSA), `key_id`, `created_utc`, `metadata`,
`public_key`. Enthält **nichts Geheimes** (kein `kdf`, kein `cipher`). Die Datei ist **nicht
signiert**: Ob der Schlüssel wirklich der genannten Person gehört, muss über den Fingerabdruck
(`pqkeep inspect`) auf einem zweiten Weg bestätigt werden. Die Datei enthält keine Signatur; sie lässt
sich aber wie jede Datei mit `pqkeep sign` signieren.

---

`pqkeep rekey` erneuert ausschließlich den Schutz derselben privaten Schlüsseldatei.
Formatversion, Header, Schlüsselmaterial und Key-ID bleiben gleich; Salt/Nonce sind frisch.
Keine Formatmigration. Sicherung/Restore, KDF-Regeln und Grenzen: [REKEY.md](../user/REKEY.md).
