# Maschinenlesbare Ausgabe (`--json`) und Exit-Codes

[English](../../en/user/JSON.md) | **Deutsch**

Für Skripte und Monitoring geben `encrypt`, `decrypt`, `check`, `inspect` und `verify` mit `--json`
ihr Ergebnis als **genau ein JSON-Objekt** auf stdout aus (eine Zeile). Exit-Codes und Schema sind eine **stabile Schnittstelle**: Inkompatible Änderungen gibt es
nur mit neuer Schema-Kennung.

## Exit-Codes

| Code | `kind` | Bedeutung |
|---|---|---|
| 0 | `ok` | Erfolg |
| 1 | `error` | Fehler (z. B. Datei fehlt, keine pqkeep-Datei, Ein-/Ausgabefehler) |
| 2 | `usage` | Bedienfehler (Argumente, fehlende Eingabe mit `--batch`, Faktordatei fehlt/überflüssig) |
| 3 | `decrypt_failed` | Entschlüsselung fehlgeschlagen: falsche Passphrase/Schlüssel/Faktordatei **oder** Manipulation (bewusst nicht unterscheidbar) |
| 4 | `weak_passphrase` | Passphrase zu schwach |
| 5 | `target_exists` | Ziel existiert bereits |
| 6 | `no_windows` | reserviert: früher Kontextmenü, wird nicht mehr vergeben |
| 7 | `invalid_signature` | Signatur ungültig (`verify`) |
| 8 | `unprotected_target` | Geheimes Ziel ohne wirksame private Dateirechte; im JSON-Modus keine Rückfrage, bitte eigenes Ziel oder ausdrücklich `--allow-unprotected-target` wählen |

## Gemeinsame Hülle (Schema `pqkeep-json/1`)

```json
{"schema":"pqkeep-json/1","command":"check","ok":true,"exit_code":0, …}
```

- `schema`, `command`, `ok` (`true` genau bei Exit-Code 0), `exit_code` (gleich dem echten Exit-Code).
- Scheitert ein Befehl als Ganzes (z. B. Schlüsseldatei fehlt), steht dort zusätzlich
  `"error": {"code": 1, "kind": "error", "message": "…"}`. `code`/`kind` sind stabil, nur
  `message` folgt `--lang`.
- **Ausnahme:** Fehler in den Argumenten selbst (unbekannte Option, fehlender Pfad) meldet der
  Parser als Text auf stderr, Exit-Code 2 – ohne JSON.
- Die Passphrase-Abfrage läuft weiter über das Terminal (bzw. `--passphrase-stdin`,
  `--passphrase-file`); stdout enthält nur das JSON.
- Feldreihenfolge ist nicht festgelegt; unbekannte Felder bitte ignorieren (neue Felder können
  hinzukommen, ohne dass sich die Schema-Kennung ändert).
- **Keine Geheimnisse** und keine Pfade aus dem Inhalt verschlüsselter Archive – nur die angegebenen
  Dateien, Zähler und Kopfdaten.

## `check --json`

```json
{"schema":"pqkeep-json/1","command":"check","ok":false,"exit_code":3,
 "results":[{"source":"a.pqkf","ok":true,"files":1,"directories":0,"bytes":5},
            {"source":"b.pqkf","ok":false,"error":{"code":3,"kind":"decrypt_failed","message":"…"}}],
 "summary":{"total":2,"ok":1,"failed":1}}
```

`exit_code` ist der erste Fehler der Liste (wie ohne `--json`). Erfolgreiche Einträge haben zusätzlich
`signer`: Schlüssel-ID des **geprüften** Absenders bei signierten Dateien (Format v3, #44), sonst `null`.

## `inspect --json`

- Öffentlicher Schlüssel: `type: "public_key"`, `algorithm`, `key_id`, `created_utc`, `metadata`
  (`name`, `organization`, `company`, `department`, `account_type`; fehlende Werte `null`).
- Schlüsseldatei: `type: "key_file"`, dieselben Felder plus `kdf` (`memory_kib`, `iterations`,
  `parallelism`), `factor_required`, `warnings` (Texte nach `--lang`).
- Verschlüsselte Datei: `type: "encrypted_file"`, `format_version` (1–4), `content`
  (`file`/`directory`/`stream`), `padded` (Füllung, nur v4), `slots` (anonym: `{"kind":"anonymous_recipient",
  "algorithm":"ML-KEM-1024","experimental":true}`): je Zugang `{"kind":"passphrase","kdf":{…},"factor_required":…}`
  oder `{"kind":"recipient","algorithm":"ML-KEM-768","recipient_id":"…"}`; `signer`: bei v3
  `{"key_id":"…","verified":false}` (nur aus dem Header, **ungeprüft**), bei verborgenem Absender (v4)
  `{"hidden":true,"verified":false}` (ohne Schlüssel-ID), sonst `null`.
- Immer zusätzlich `file` (der angegebene Pfad).

## `verify --json`

Gültig: `"valid": true`, `signer` (`key_id`, `name`), `created_utc` (Angabe des Signierers, nicht
vertrauenswürdig), Exit 0. Ungültig: `"valid": false`, `signer_matches` (stammt die Signatur vom
angegebenen Schlüssel?), Exit 7. Immer zusätzlich `file`.

## `encrypt --json` und `decrypt --json`

```json
{"schema":"pqkeep-json/1","command":"encrypt","ok":false,"exit_code":5,
 "results":[{"source":"a.txt","target":"a.txt.pqkf","ok":true,"files":1,"directories":0,"bytes":6,"skipped":0},
            {"source":"b.txt","target":"b.txt.pqkf","ok":false,"error":{"code":5,"kind":"target_exists","message":"…"}}],
 "summary":{"total":2,"ok":1,"failed":1}}
```

- `results`: je erzeugtem Ziel `source`, `target`, `ok`, dann `files`, `directories`, `bytes`,
  `skipped` (Anzahl übersprungener Einträge wie Symlinks – ohne Pfade), `signer` (beim
  Entschlüsseln: Schlüssel-ID des geprüften Absenders oder `null`; beim Verschlüsseln `null`) oder `error`.
- Beim Container (`encrypt` mit mehreren Quellen und `--out`) ist `source` eine **Liste**; bei
  `encrypt --stdin` ist `source` `"-"` (`--json` nicht zusammen mit `--stdout`).
- Mehrere Einträge gibt es nur bei `encrypt --each` und `decrypt` mit mehreren Dateien; dort läuft
  jede Datei, auch wenn eine scheitert, und `exit_code` ist der erste Fehler.
- Scheitert der Befehl als Ganzes (eine Quelle, Container, zu schwache oder falsche Passphrase,
  Ziel existiert bei einer Quelle), gibt es nur `error`, keine `results`.

---

Ausschließlich der ausdrücklich aufgerufene Befehl `list --json` verwendet `pqkeep-list/1`.
Er zeigt bewusst vertrauliche Archivpfade, erst nach vollständiger Containerprüfung. Alle oben
beschriebenen `pqkeep-json/1`-Befehle behalten ihre Verträge und zeigen keine Archiv-Inhaltspfade.
Erfolgsfelder: `source`, `authentication: "container_integrity"`, `entries` (je `kind`, `path`,
`bytes`; Ordner `bytes: null`) und `summary` (`files`, `directories`, `bytes`), plus gemeinsame
Hülle. Fehler: nur Hülle/`error`, keine Einträge oder Authentisierungszusage; auch frühe
Datei-/Sandboxfehler verwenden das List-Schema. Argumentparserfehler bleiben stderr/Exit2.
Bei Ausgabefehlern ist der echte Prozess-Exit maßgeblich: ein bereits geschriebenes Erfolgsobjekt
kann nicht zurückgenommen werden. Immer Objekt und Prozess-Exit prüfen, kein zweites JSON wird
angehängt. Keine Absenderidentitätszusage. Grenzen und Anleitung: [LIST.md](LIST.md).
