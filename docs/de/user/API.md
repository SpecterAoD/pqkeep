# REST-API

[English](../../en/user/API.md) | **Deutsch**

## Überblick

`pqkeep serve` startet eine kleine HTTP-API (HTTP/1.1, JSON). Sie ist für den Zugriff
**vom selben Rechner** gedacht (Standard `127.0.0.1:8787`). Der Server speichert nichts:
erzeugte Schlüssel werden nur in der Antwort zurückgegeben. Datei- und Ordnerverschlüsselung
gibt es bewusst **nicht** über die API (SPEC Abschnitt 4a).

Die API ist ein Cargo-Feature (`api`, standardmäßig an). Mit
`cargo build --no-default-features --features secret-alloc` entsteht eine reine CLI ohne Netzwerkcode.

## Start und Token

```sh
pqkeep serve --init-token --token-file api.token   # Token einmal anzeigen, nur Hash speichern
pqkeep serve --token-file api.token                # API auf 127.0.0.1:8787
pqkeep serve --token-file api.token --bind 127.0.0.1:9000
```

- Das Token (`pqk1_…`, 256 Bit Zufall) wird **nur beim Anlegen** angezeigt. Die Datei enthält
  nur dessen SHA3-256-Hash (Linux: Rechte `0600`). `--force` ersetzt eine vorhandene Datei; das
  alte Token wird damit ungültig. Der Hash ist nicht geheim, aber wer die Datei ändern kann, setzt ein
  eigenes Token ein: `serve` lehnt eine Token-Datei ab, die einem fremden Konto gehört oder von
  anderen Konten beschrieben werden kann (Linux: Schreibbits für Gruppe/andere, außer der eigenen
  privaten Gruppe; Windows: Zugriffsliste), #129.
- Tokens aus Umgebungsvariablen werden bewusst nicht unterstützt (landen leicht in Logs und
  Prozesslisten).
- Jede Anfrage außer `/v1/health` braucht `Authorization: Bearer <Token>`.
- Die API ist für Skripte und Programme gedacht, nicht für Browser: Anfragen mit `Origin`- oder
  `Sec-Fetch-Site`-Header werden mit 403 abgewiesen, ohne `--allow-remote` auch fremde `Host`-Werte
  (Schutz vor DNS-Rebinding). So kann eine Webseite die lokale API weder nutzen noch Sie aussperren.
- Beenden mit Strg+C.

### Zugriff über das Netz

Andere Adressen als localhost (z. B. `--bind 0.0.0.0:8787`) werden nur mit `--allow-remote`
akzeptiert und erzeugen eine Warnung. **TLS ist nicht eingebaut** – Token und Passphrasen
würden sonst im Klartext übertragen. Für Netzzugriff einen Reverse Proxy mit TLS (z. B. Caddy,
nginx) davorschalten und die API selbst auf `127.0.0.1` lassen. Hinweis: Hinter einem Proxy
sehen alle Anfragen wie eine Adresse aus; Rate-Limit und Sperre gelten dann für alle gemeinsam.
`X-Forwarded-For` wird bewusst ignoriert (fälschbar).

## Endpunkte

### `GET /v1/health`

Ohne Anmeldung. Antwort `200 {"status":"ok"}` – bewusst ohne Versionsangabe.

### `POST /v1/validate`

Prüft eine Passphrase (gleiche Regeln wie `pqkeep validate`).

```json
{ "passphrase": "…", "lang": "de" }
```

`lang` ist optional (`de` Standard, `en`). Antwort `200`:

```json
{ "strong": false, "entropy_bits": 41,
  "reasons": [ { "code": "too_short", "message": "zu kurz: 8 Zeichen, mindestens 16" } ] }
```

Jede Antwort – auch Fehler – wird auf mindestens **300 ms** aufgefüllt, damit die Antwortzeit
nichts über den Aufbau der Passphrase verrät.

Feste Codes: `too_short`, `too_long`, `missing_lowercase`, `missing_uppercase`, `missing_digit`,
`missing_special`, `control_character`, `repetition`, `sequence`, `keyboard_pattern`,
`blocklisted`, `dictionary_words`, `low_entropy`.

### `POST /v1/generate`

Erzeugt einen Schlüssel und schützt ihn mit der Passphrase (Argon2id).

```json
{
  "passphrase": "…",
  "algorithm": "ml-kem-768",
  "profile": "standard",
  "lang": "de",
  "metadata": { "name": "Max Muster", "organization": "Beispiel AG",
                "company": null, "department": null, "account_type": null }
}
```

- `algorithm` (optional): `ml-kem-512`, `ml-kem-768` (Standard), `ml-kem-1024`, `ml-dsa-44`,
  `ml-dsa-65`, `ml-dsa-87`, `aes-256` – nur Kleinschreibung.
- `profile` (optional): `standard` (256 MiB, Standard) oder `hardened` (1 GiB).
- `metadata.name` ist Pflicht; Grenzen wie in der CLI. Metadaten werden **nicht verschlüsselt**,
  nur gegen Änderung geschützt.

Antwort `201`:

```json
{ "algorithm": "ML-KEM-768", "key_id": "…",
  "key_file": { … }, "public_key_file": { … } }
```

`key_file` ist der Inhalt einer `*.key.json` (siehe [FORMAT.md](../reference/FORMAT.md)), `public_key_file`
der einer `*.pub.json` (bei `aes-256`: `null`). Beides als Datei speichern, z. B. mit `jq`:

```sh
curl -s -H "Authorization: Bearer $(cat token.txt)" -H 'Content-Type: application/json' \
  --data @anfrage.json http://127.0.0.1:8787/v1/generate > antwort.json
jq .key_file antwort.json > max.key.json
jq .public_key_file antwort.json > max.pub.json
```

Schwache Passphrase → `422`:

```json
{ "error": "weak_passphrase", "entropy_bits": 41, "reasons": [ … ] }
```

## Fehler

Fehler sind bewusst generisch: `{"error":"<code>"}`, nie mit Eingabedaten.

| Status | Code | Bedeutung |
|---|---|---|
| 400 | `bad_request` | Ungültiges JSON, unbekannte/fehlende Felder, ungültige Werte |
| 401 | `unauthorized` | Token fehlt oder falsch (`WWW-Authenticate: Bearer`) |
| 403 | `forbidden` | Browser-Anfrage (`Origin`/`Sec-Fetch-Site`) oder fremder `Host` |
| 404 | `not_found` | Unbekannter Pfad |
| 405 | `method_not_allowed` | Falsche Methode |
| 413 | `payload_too_large` | Body > 64 KiB |
| 415 | `unsupported_media_type` | `Content-Type` nicht `application/json` |
| 422 | `weak_passphrase` | Passphrase zu schwach (nur `/v1/generate`) |
| 429 | `too_many_requests` | Rate-Limit überschritten oder Client gesperrt |
| 500 | `internal` | Interner Fehler (ohne Details) |
| 503 | `busy` | Speicherbudget für Argon2 ausgeschöpft (`Retry-After: 5`) |

## Grenzen und Schutzmaßnahmen

| Maßnahme | Wert |
|---|---|
| Body-Größe | 64 KiB |
| Zeit für die Header (Slowloris) | 10 s |
| Höchstdauer je Verbindung | 30 s |
| Anfragen je Verbindung | 1 (kein Keep-Alive) |
| Gleichzeitige Verbindungen | 64 (weitere werden sofort geschlossen) |
| Rate-Limit | 60 Anfragen/Minute je Client (IPv6: je /64-Netz) |
| Sperre | 15 min nach 5 falschen Tokens; Anfragen **ohne** Token zählen nicht |
| Argon2-Speicherbudget | 1024 MiB gesamt: 4 × `standard` oder 1 × `hardened` gleichzeitig, sonst sofort 503 |
| Sandbox (Linux) | Nach dem Binden: kein Dateizugriff (Landlock), keine neuen Sockets, kein `execve`/`fork`/`ptrace` (Seccomp); `--no-sandbox` nur zur Fehlersuche (mit Warnung) |
| Antwort-Header | `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`; kein CORS |

## Bekannte Grenzen

- Kein eingebautes TLS (siehe oben).
- Puffer von hyper/axum, in denen der Request-Body liegt, können nicht genullt werden; die
  Passphrase selbst wird nach dem Einlesen genullt (siehe [MEMORY_HARDENING.md](../reference/MEMORY_HARDENING.md)).
- `hardened` kann auf langsamen Rechnern länger als 30 s dauern; die Verbindung wird dann
  geschlossen, die Berechnung läuft zu Ende und hält so lange ihr Speicherbudget.
- Keine Protokollierung von Anfragen (auch keine Zugriffs-Logs).
