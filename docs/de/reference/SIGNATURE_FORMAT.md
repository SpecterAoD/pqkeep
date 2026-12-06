# Format der Signaturdatei (`.pqsig`)

[English](../../en/reference/SIGNATURE_FORMAT.md) | **Deutsch**

Abgesetzte Signatur einer beliebigen Datei mit **ML-DSA-87** (FIPS 204) über den **SHA3-512**
(FIPS 202) ihres Inhalts (SPEC Abschnitt 9, U1). Ablage üblicherweise als `<datei>.pqsig` neben der
Datei. Befehle: `pqkeep sign --key k.key.json <datei>` und `pqkeep verify --pub k.pub.json <datei>`
(Ausgabe `[VERIFIED]`/`[INVALID]`, Exit-Code 0 bzw. 7); Bibliothek: `pqkeep::sign`.

> Eingebettet statt abgesetzt: Eine verschlüsselte `.pqkf` kann seit #44 selbst eine Absender-Signatur
> tragen (`pqkeep encrypt --sign-with`, Format v3, [V3_SIGNED.md](V3_SIGNED.md)). `.pqsig` bleibt für
> beliebige, auch unverschlüsselte Dateien.

## Was die Signatur beweist – und was nicht

- **Beweist:** Die Datei ist seit dem Signieren unverändert, und signiert hat der Inhaber des privaten
  Schlüssels mit der angegebenen Schlüssel-ID.
- **Beweist nicht, wer dieser Inhaber ist.** Der Fingerabdruck (Schlüssel-ID) des Signierers muss auf
  einem zweiten Weg bestätigt werden (persönlich, Telefon, bekannte Webseite).
- **Keine qualifizierte elektronische Signatur nach eIDAS** (dafür wären ein qualifiziertes Zertifikat
  und ein Vertrauensdiensteanbieter nötig). Allein daraus folgt keine Aussage über ihre Rechtswirkung.
- **Zeitstempel:** Angabe des Signierers nach seiner Systemuhr, signiert und damit nicht nachträglich
  änderbar – aber kein vertrauenswürdiger Zeitnachweis.
- **Dateiname:** nicht signiert. Eine umbenannte Datei bleibt gültig signiert.

## Aufbau (JSON, UTF-8, höchstens 16 KiB)

```json
{
  "magic": "PQKEEP-SIG",
  "format_version": 1,
  "algorithm": "ML-DSA-87",
  "key_id": "<64 Hex-Zeichen: SHA3-256 des öffentlichen Schlüssels>",
  "hash_algorithm": "SHA3-512",
  "file_sha3_512": "<128 Hex-Zeichen>",
  "file_size": 12345,
  "created_utc": "2026-11-08T12:00:00Z",
  "context": "PQKeep/sig/v1",
  "signature": "<Base64, 4627 Byte>"
}
```

Unbekannte oder fehlende Felder, Großbuchstaben im Hex, nicht-kanonisches Base64, falsche Längen und
Zeitstempel außerhalb von `JJJJ-MM-TTThh:mm:ssZ` werden abgelehnt. Andere Werte für `format_version`,
`algorithm` oder `hash_algorithm` ergeben „nicht unterstützt“ (kein Downgrade, nur ML-DSA-87).

## Signierte Nachricht

Signiert werden **nicht** die JSON-Bytes (mehrdeutig formatierbar), sondern diese feste Bytefolge.
`L(x)` = Länge von `x` als u64 Little Endian, gefolgt von `x`:

```
L("PQKEEP-SIG") | format_version u32 LE = 1 | L("ML-DSA-87") | L(key_id, 32 Byte)
| L("SHA3-512") | L(SHA3-512, 64 Byte) | file_size u64 LE | L(created_utc)
```

ML-DSA-87 „hedged“ (randomisiert) mit dem FIPS-204-Kontext-String `PQKeep/sig/v1` (Domänentrennung).
Nach dem Signieren wird die Signatur sofort gegengeprüft (Schutz vor Rechen-/Speicherfehlern).

## Prüfen

1. Öffentlicher Schlüssel muss ML-DSA-87 sein, sonst „nicht unterstützt“.
2. `key_id` muss zum öffentlichen Schlüssel passen.
3. Die Datei wird in 64-KiB-Blöcken gelesen (nie vollständig im Speicher); SHA3-512 und Größe müssen
   übereinstimmen.
4. ML-DSA-87-Prüfung der Nachricht mit dem Kontext-String.

Schlägt 2–4 fehl, lautet das Ergebnis einheitlich **„Signatur ungültig“** – bewusst ohne Unterscheidung.

## Tests

`tests/sign_roundtrip.rs` (SHA3-512-Testvektoren aus FIPS 202, Blockgrenzen, leere und große Daten,
Umbenennen), `tests/sign_tamper.rs` (jede Dateiänderung, Stichprobe über alle Signatur-Bytes,
Zeitstempel/Hash/Größe/Schlüssel-ID ausgetauscht, falscher Schlüssel), `tests/sign_reject.rs`
(strenges Einlesen, falsche Schlüsseltypen), `src/sign/format_tests.rs` (festes Byte-Muster der
signierten Nachricht).
