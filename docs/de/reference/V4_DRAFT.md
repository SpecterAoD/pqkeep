# Format v4: Privatsphäre und Strom-Modus

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/reference/V4_DRAFT.md) | **Deutsch**

> Format zu #316 (Padding, anonyme Empfänger, verborgener Absender) **gemeinsam mit #83**
> (Strom-Modus: Verschlüsseln von stdin), SPEC v2.21, Abschnitt 9 U5 und S2. Beide ändern Inhalt
> bzw. Header; deshalb **ein** Versionsschema für alles. Umgesetzt in eigenen
> PRs (siehe [Umsetzung](#umsetzung)). Bei Datei-/Ordnerverschlüsselung ohne Padding, anonyme
> Empfänger oder verborgenen Absender bleiben v1/v2/v3 Byte für Byte unverändert (D3). Ströme
> nutzen immer v4. Zufällige äußere Namen (#315) brauchen kein
> neues Format und sind bereits umgesetzt ([FILE_FORMAT.md](FILE_FORMAT.md)).

## Ziele

- **Padding** (`--pad`): weniger über die genaue Inhaltslänge preisgeben.
- **Anonyme Empfänger** (`--anonymous-recipients`): keine Empfänger-IDs im Klartext; Dateien lassen sich
  nicht mehr über Schlüssel-IDs einander oder Personen zuordnen.
- **Verborgener Absender** (`--hide-sender`, nur mit `--sign-with`): Absenderschlüssel und Signatur nur
  im verschlüsselten Teil; prüfen kann nur, wer die Datei öffnen kann.
- **Strom** (`encrypt --stdin`, `--stdout`; #83): Daten unbekannter Länge aus einer Pipe verschlüsseln,
  konstanter Speicher, keine Temporärdateien bei `--stdout`. Entschlüsselt wird nur in eine Datei
  (S2b verworfen, Maintainer 08.11.2026).
- Stufe `--privacy high` = zufälliger Name (#315) + Padding + anonyme Empfänger + verborgener Absender
  (soweit anwendbar); Menü und Kontextmenü bieten nur die Stufe; Voreinstellungen später über
  Profil/Einrichtung (#136, #48–#50).
  Nutzt mindestens ein Empfänger kein ML-KEM-1024, gibt die Stufe einen Hinweis aus, lässt alle
  Empfänger-IDs sichtbar und behält die übrigen anwendbaren Einstellungen bei. Ein explizites
  `--anonymous-recipients` lehnt diese Empfängerauswahl ab. Anonymität ist experimentell (#340)
  und mit `--no-anonymous-recipients` abwählbar.

## Entscheidungen (P1–P9)

Vorschläge; mit dem Merge dieses Entwurfs freigegeben (Auftrag Thomas 25.11.2026: #315 und #316
„in einem Zug bis zum Merge“). Die ausdrücklich verlangte **D1-Ausnahme** ist P4.

| Nr. | Frage | Entscheidung (Vorschlag) | Verworfene Alternative |
|---|---|---|---|
| P1 | Versionsschema | **eine** neue Version **4** mit **Optionsbits** im Header; v4 nur, wenn eine Option es verlangt (D3). Unbekannte Bits → „nicht unterstützt“ | je Option eine eigene Version (v4, v5, …): Kombinationen explodieren, #83 und #316 bräuchten getrennte Leser |
| P2 | Strom-Inhalt (#83) | neuer Inhaltstyp **3 „Strom“** (rohe Bytes, kein Archiv), nur in v4 | Strom als Archiv mit einer Datei unbekannter Größe: Archiv-Eintrag braucht die Größe vorab |
| P3 | Wo stehen Länge, Füllung und verborgener Absender? | in einem **Abschluss-Block (Trailer) am Ende des verschlüsselten Stroms**, feste Länge je nach Optionsbits; der Leser hält nur so viele Bytes zurück (konstanter Speicher) | Länge vorab im Header: bei stdin unbekannt; zweiter Durchlauf/Zurückspringen bei `--stdout` unmöglich |
| P4 | **D1-Ausnahme** | **anonyme Empfänger nur auf Wunsch** (`--anonymous-recipients` bzw. Stufe hoch); **D1 (sichtbare IDs) bleibt Standard** | immer verborgen (bis zu 64 Probe-Entkapselungen bei jeder Datei, schlechtere Fehlermeldung) |
| P5 | Anonyme Zugänge: Kyber-Stufe | **nur ML-KEM-1024** (gleiche Chiffratlänge für alle; die Stufe verrät nichts) | alle Stufen: Länge 768/1088/1568 verrät die Stufe und grenzt Empfänger ein |
| P6 | Reihenfolge anonymer Zugänge | **aufsteigend nach KEM-Chiffrat** (kanonisch, aber zufällig – verrät nichts) | aufsteigend nach ID (gibt es nicht mehr) oder beliebig (nicht kanonisch) |
| P7 | Padding-Verfahren | **PADMÉ** (Nikitin u. a. 2019) über die Länge des ganzen Klartexts; höchstens ~12 % Mehrgröße, meist < 3 %; verrät nur O(log log L) Bit | feste Blöcke (verraten mehr bei großen Dateien) oder Zufallslänge (mittelt sich über viele Dateien heraus) |
| P8 | Schlüsselbindung | `commit` (wie v3, S4) **in jeder v4-Datei** – 32 Byte, schützt Mehr-Empfänger-Dateien auch ohne Signatur gegen „verschiedene Klartexte je Empfänger“ | nur mit Signatur |
| P9 | Was signiert der verborgene Absender? | Header, **Klartext samt Füllung und die Grenze dazwischen** (`SHA3-512(H) ‖ SHA3-512(N) ‖ U64(Länge Nutzdaten) ‖ U64(Länge Füllung)`, Domäne „hidden“); ohne die Längen könnte ein Empfänger mit neu verschlüsseltem Trailer Füll-Nullbytes als signierten Inhalt ausgeben (Codex-Fund #324). Zusammen mit `commit` ist das Chiffrat damit eindeutig bestimmt | das Chiffrat (wie v3): unmöglich, weil die Signatur selbst im Chiffrat steht |

## Aufbau `.pqkf` v4

```text
M  = "PQKFENC\0" ‖ U16(4) ‖ U8(inhalt 1/2/3) ‖ U32(65536) ‖ nonce_prefix[7] ‖ U16(optionen)
     ‖ U8(n) ‖ zugang_1..n ‖ [absenderblock, nur Bit SIGNED] ‖ commit[32]
H  = M ‖ hülle_1..n (je 48 Byte)
Datei = H ‖ C ‖ [Σ, nur Bit SIGNED]
C  = STREAM wie v1–v3 (Blöcke à 64 KiB + Tag, Endmarke im letzten Block), Strom-AAD = SHA3-256(H)
Klartext von C:  N ‖ T     mit  N = Nutzdaten ‖ Füllung
```

**Optionsbits** (U16, Little Endian; alle anderen Bits müssen 0 sein, sonst „nicht unterstützt“):

| Bit | Name | Bedeutung |
|---|---|---|
| 0x0001 | PAD | Füllung nach den Nutzdaten (PADMÉ) |
| 0x0002 | ANON | alle Empfänger-Zugänge sind anonym (Typ 5) |
| 0x0004 | SIGNED | sichtbarer Absender wie v3 (Absenderblock in M, Σ am Dateiende) |
| 0x0008 | HIDDEN_SENDER | Absender und Signatur im Trailer T; schließt SIGNED aus |

Inhaltstyp 3 („Strom“) ist nur in v4 erlaubt; ein v4 ohne Optionsbit und mit Inhalt 1/2 ist ungültig
(dann muss v1/v2/v3 geschrieben werden – D3 bleibt kanonisch).

**Zugänge:** Passphrase (Typ 1) und Empfänger mit ID (Typ 2) wie v2. Neu:

```text
anonymer Empfänger-Zugang = U8(5) ‖ U8(kem = 3) ‖ KEM-Chiffrat[1568] ‖ nonce[12]
Wanon = HKDF-SHA3-256(salt = ct, IKM = ss, info = D ‖ "wrap/anonymous\0", 32)   mit D = "PQKeep/file/v4\0"
WrapAAD(i) = D ‖ "aad/wrap\0" ‖ L(M) ‖ U8(i)           (wie v2, Domäne v4)
commit     = SHA3-256(D ‖ "commit\0" ‖ Dateischlüssel)
```

Regeln: 1–65 Zugänge, Passphrase höchstens einmal und zuerst; mit ANON **nur** Typ 5 als Empfänger (kein
Mischen mit Typ 2, sonst wäre die Anonymität halb), streng aufsteigend nach Chiffrat; ohne ANON kein
Typ 5. Header ≤ 256 KiB.

**Trailer T** (am Ende des Klartexts, Länge aus den Optionsbits bekannt):

```text
T = [absender_verborgen, nur HIDDEN_SENDER] ‖ U64(länge Nutzdaten) ‖ U64(länge Füllung) ‖ "PQKFEND\0"
absender_verborgen = U8(algorithmus = 1) ‖ öffentlicher_schlüssel[2592] ‖ Σh[4627]
Nachricht_h = D ‖ "sig/hidden\0" ‖ SHA3-512(H) ‖ SHA3-512(N) ‖ U64(länge Nutzdaten) ‖ U64(länge Füllung)
Σh = ML-DSA-87.Sign(sk, Nachricht_h, Kontext "PQKeep/pqkf-sig/v1")
Füllung: lauter Nullbytes; länge Füllung = PADMÉ(|N ohne Füllung| + |T|) − (|N ohne Füllung| + |T|), ohne PAD 0
```

Der Leser prüft: Trailer vollständig vor der Endmarke des STREAM, Kennung `PQKFEND\0`, Längen addieren
sich genau zur Klartextlänge, Füllung nur Nullbytes, mit PAD genau die PADMÉ-Länge (kanonisch), ohne PAD
Füllung 0. Bei Inhalt 1/2 muss das Archiv genau vor der Füllung enden.

PADMÉ(L): `E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, z = E − S, L' = (L + 2^z − 1) & ~(2^z − 1)`. Beispiele:
1000 → 1024 (+2,4 %), 1 000 000 → 1 015 808 (+1,6 %), 10 000 000 → 10 223 616 (+2,2 %),
1 000 000 000 → 1 006 632 960 (+0,7 %).

## Abläufe

**Verschlüsseln:** Optionen → v4 nur, wenn nötig → Dateischlüssel, `commit`, Header schreiben → Nutzdaten
streamen (bei stdin bis EOF, Zähler U64; bei HIDDEN_SENDER zugleich SHA3-512 über N) → Füllung →
Trailer → letzter Block mit Endmarke → bei SIGNED Σ anhängen. Mit `--stdout` wird direkt geschrieben
(kein Veröffentlichen, keine Temporärdatei); ein Abbruch hinterlässt eine unvollständige Datei, die beim
Entschlüsseln sicher scheitert (Endmarke fehlt). SIGPIPE: sauberer Fehler, kein Teil-Erfolg.

**Entschlüsseln / `check`:** Header → Zugänge: mit ID wie bisher (D1-Meldung „nicht für dich“ vor der
Entkapselung); mit ANON jeden Typ-5-Zugang probieren (höchstens 64 Entkapselungen + GCM, ML-KEM mit
impliziter Ablehnung liefert bei falschem Schlüssel nur Zufall) – erst danach die Meldung „kein Zugang für
diesen Schlüssel“ → `commit` prüfen → Strom entschlüsseln, die letzten |T| Bytes zurückhalten → Trailer
prüfen → ggf. Σh bzw. Σ prüfen → erst dann veröffentlichen. Inhalt 3 wird **nur in eine Datei**
entschlüsselt (Temporärdatei, am Ende auf die Nutzlänge gekürzt, dann veröffentlicht); nie nach stdout.

**`inspect`:** zeigt Version, Optionen, Inhaltstyp, Zugänge (anonyme ohne ID), bei SIGNED den
**ungeprüften** Absender, bei HIDDEN_SENDER nur „signiert (verborgen)“. Keine Länge (nur verschlüsselt).

## Kompatibilität und Fehler

| Fall | Ergebnis |
|---|---|
| keine der neuen Optionen | v1/v2/v3 unverändert, Byte für Byte |
| v4-Datei mit 0.1.0-beta.1 bis heute | „nicht unterstützt“ (unbekannte Version), nie still |
| unbekanntes Optionsbit, SIGNED + HIDDEN_SENDER, Typ 5 ohne ANON, Typ 2 mit ANON, kem ≠ 3 bei Typ 5 | „nicht unterstützt“ bzw. ungültig, vor jeder Ableitung |
| Optionsbit entfernt/gesetzt, Inhaltstyp geändert (Downgrade) | M ändert sich → WrapAAD und Strom-AAD passen nicht → „Entschlüsselung fehlgeschlagen“ |
| Strom abgeschnitten (auch genau an einer Blockgrenze) | Endmarke fehlt → „Entschlüsselung fehlgeschlagen“, keine Ausgabe |
| Daten angehängt, Blöcke vertauscht | „Entschlüsselung fehlgeschlagen“ |
| Trailer kaputt, Längen passen nicht, Füllung ≠ 0, Füllung nicht PADMÉ | ungültig, keine Ausgabe |
| verborgene Signatur ungültig / anderer Absender mit `--signer` | Fehler (Exit 7), keine Ausgabe |
| kein anonymer Zugang passt | „kein Zugang für diesen Schlüssel“ nach allen Versuchen |
| `decrypt` eines Stroms ohne Ziel bzw. nach stdout | Bedienfehler; nur in eine Datei |

## Bedrohungsmodell (Ergänzung)

- **Padding** verringert Rückschlüsse auf die Länge, verbirgt aber nicht die Größenordnung; manche
  Längen brauchen keine zusätzlichen Füllbytes. Anzahl der Dateien, Header-Größe
  (Zahl der Zugänge) und Zeitpunkte bleiben sichtbar. Mehrfaches Verschlüsseln desselben Inhalts ergibt
  dieselbe gepolsterte Länge.
- **Anonyme Empfänger:** verbirgt, *für wen* eine Datei ist; die **Anzahl** der Zugänge bleibt sichtbar
  (Attrappen-Zugänge wären eine spätere Erweiterung). Die Anonymität stützt sich auf die
  ANO-CCA-Eigenschaft von ML-KEM (FO-Transformation mit impliziter Ablehnung; Literatur u. a. Grubbs,
  Maram, Paterson 2022 und Xagawa 2022) – vor der Umsetzung erneut prüfen und in CRYPTO.md belegen. Die
  Probe-Entkapselung kostet beim Öffnen bis zu 64 ML-KEM-1024-Operationen (Millisekunden); Zeitunterschiede
  verraten nur dem Öffnenden selbst, welcher Zugang passte.
- **Verborgener Absender:** Außenstehende sehen nicht, von wem die Datei stammt; Empfänger sehen und
  prüfen ihn. Sinnvoll vor allem mit anonymen Empfängern. Ein Empfänger kann weiterhin unter eigenem
  Namen neu verschlüsseln (wie v3).
- **Strom:** Abschneiden wird immer erkannt (STREAM-Endmarke); Teilausgabe beim Entschlüsseln gibt es
  nicht (nur Datei, Veröffentlichen nach Prüfung). Bei `--stdout` beim Verschlüsseln ist der Empfänger
  der Pipe für Abbrüche verantwortlich; die Datei bleibt dann unlesbar statt still unvollständig.

## Testkatalog (Auszug, Status „planned“)

| ID | Fall |
|---|---|
| P01 | v1/v2/v3 ohne Option Byte für Byte unverändert (KAT-Vergleich) |
| P02 | jede Kombination der Optionsbits und Inhaltstypen: Rundlauf (Datei, Ordner, Strom 0 Byte, 1 Byte, Blockgrenze ± 1, > 4 GiB per Zähler-Test) |
| P03 | Downgrade: jedes Optionsbit kippen, Version 4 → 3/2/1, Inhaltstyp ändern → Fehler, keine Ausgabe |
| P04 | Abschneiden an jeder Blockgrenze und im Trailer, Anhängen, Vertauschen |
| P05 | Trailer: falsche Kennung, Längen ± 1, Füllung ≠ 0, nicht-PADMÉ-Länge, Archiv endet vor/nach der Füllung |
| P06 | PADMÉ-Referenzwerte (unabhängiges Python-Skript) und Höchst-Mehrgröße |
| P07 | anonym: richtiger Schlüssel an jeder Position 1–64; falscher Schlüssel → Meldung erst nach allen; Mischen Typ 2/5 abgelehnt; kem ≠ 3 abgelehnt; Reihenfolge nicht kanonisch abgelehnt |
| P08 | verborgener Absender: Signatur kippen, anderer Absender, `--signer`, Header-/Klartext-Änderung, **Grenze Nutzdaten/Füllung verschoben (neu verschlüsselter Trailer)**, SIGNED + HIDDEN abgelehnt |
| P09 | `commit` falsch bei mehreren Empfängern (unterschiedliche Dateischlüssel je Hülle) → Fehler |
| P10 | `--stdin`/`--stdout`: große Ströme mit konstantem Speicher, leere Eingabe, SIGPIPE, keine Temporärdatei |
| P11 | Fuzz-Ziel `pqkf_header_v4` und Trailer-Parser (#153); Angriffskatalog QA1-FMT-* ergänzen |

## Umsetzungsstand

**Schritt 1 (Kern) umgesetzt** (`src/files/format_v4.rs`, `stream_v4.rs`; API vorläufig bis #98:
`files::encrypt_stream`, `files::encrypt_stream_to`; Entschlüsseln über `decrypt`/`check`). Präzisierungen
gegenüber dem Entwurf:
- Zugänge und Schlüsselableitungen (KEK) unverändert wie v2; nur WrapAAD nutzt die Domäne
  `PQKeep/file/v4\0`. `M` enthält Version und Optionsbits, ist also an jede Hülle und jeden Block gebunden.
- Mit `SIGNED` ist der Absenderblock bytegleich der v3-Block (Algorithmus ‖ Schlüssel ‖ `commit`), dort
  steht das v4-`commit`; die Signaturnachricht ist die von v3 (H enthält Version 4).
- `PAD`, `ANON`, `HIDDEN_SENDER` und unbekannte Bits: „nicht unterstützt“; v4 nur mit Inhalt 3.
- Der Leser hält die 24 Trailer-Bytes im gesperrten Puffer zurück; `list` zeigt bei Strömen keine Einträge,
  nur Bytes; `decrypt` unter Originalnamen ist für Ströme nicht möglich (kein Name).
- Tests: `tests/files_stream_v4.rs`, `src/files/{format_v4,stream_v4}_tests.rs`; Angriffsmatrix
  QA1-FMT-011; der Header-Fuzzer `pqkf_header_v2` deckt v4 mit ab.

**Schritt 2 (#83, Kommandozeile) umgesetzt:** `encrypt --stdin` mit `--out` (atomar) oder `--stdout` (keine
Temporärdatei, Meldungen auf stderr); Passphrase nur über `--passphrase-file` oder nur Empfänger, Signatur
mit `--sign-passphrase-file`; `--json` (Quelle `"-"`); Sandbox ohne Zielordner bei `--stdout`; abgebrochene
Pipe = Exit 1. Entschlüsseln nur in eine Datei. Tests `tests/cli_stream.rs` (P10).

**Schritt 3 (Füllung, `PAD`) umgesetzt:** `encrypt --pad` (auch mit `--stdin`), Stufe `--privacy high` setzt
`--pad` und `--random-name`. Mit `PAD` wird v4 auch für Datei und Ordner geschrieben; Klartext = Archiv bzw.
Nutzdaten ‖ Nullbytes ‖ Trailer, Füllung = PADMÉ(Länge + 24) − (Länge + 24). Der Leser prüft: nur Nullbytes,
Längen addieren sich, Füllung exakt kanonisch, Archiv endet genau vor der Füllung; bei Strömen wird die
Temporärdatei nach allen Prüfungen auf die Nutzlänge gekürzt. API: `files::EncryptOptions { pad }`,
`encrypt_with_options`, `encrypt_many_with_options` (vorläufig bis #98). Tests: `tests/files_padding.rs`,
`tests/cli_padding.rs`, Unit-Tests; PADMÉ-Referenz `scripts/v4_padme_reference.py` (P06); QA1-FMT-012.

**Schritt 4 (anonyme Empfänger, `ANON`) EXPERIMENTELL umgesetzt** (Entscheidung Thomas 27.11.2026, Recherche
#340): `encrypt --anonymous-recipients` (nur mit `--to`, nur ML-KEM-1024, Warnung bei jeder Nutzung, nicht
Teil von „Privatsphäre hoch“, nicht in Menü/Kontextmenü). Zugangstyp 5 wie im Entwurf; Packschlüssel
HKDF(salt = Chiffrat, IKM = Geheimnis, info = `PQKeep/file/v4\0wrap/anonymous\0`); Regeln: ANON ⇔ Typ 5,
kein Mischen mit Typ 2, aufsteigend nach Chiffrat. Mit ANON wird v4 für jeden Inhalt geschrieben (immer mit
Trailer). Öffnen probiert alle anonymen Zugänge; erst danach „kein Zugang für diesen Schlüssel“. Tests
`tests/files_anonymous.rs`, `tests/cli_anonymous.rs`, Regel-Unit-Test; QA1-FMT-013 (teilweise, Lücke #340).

**Schritt 5 (verborgener Absender, `HIDDEN_SENDER`) umgesetzt:** `encrypt --sign-with … --hide-sender`
(ohne `--sign-with` Bedienfehler, Exit 2); die Stufe `--privacy high` verbirgt den Absender, wenn signiert
wird. Mit `HIDDEN_SENDER` wird v4 für jeden Inhalt geschrieben; der Header hat keinen Absenderblock, der
Trailer trägt `U8(1) ‖ Schlüssel ‖ Σh` (7220 Byte) vor den Längen; PADMÉ rechnet mit dem ganzen Trailer (7244 Byte). Schreiber und Leser hashen den Klartext
(Nutzdaten ‖ Füllung) beim Streamen in gesperrtem Speicher; der Leser hält 7244 Byte zurück, prüft Σh über
Header, Hash und beide Längen **vor** dem Veröffentlichen und vergleicht erst danach mit `--signer` (die
Identität ist vorher nicht sichtbar). `inspect` zeigt „signiert, Absender verborgen“ (JSON
`signer: {hidden: true, verified: false}`). API: `EncryptOptions { hide_sender }` (vorläufig bis #98).
Tests `tests/files_hidden_sender.rs`, `tests/cli_hidden_sender.rs`, Unit-Test mit neu verschlüsseltem
Trailer (verschobene Grenze, gekippte Signatur, unbekannter Typ); QA1-FMT-014.

**Schritt 6 (Stufe `--privacy high` vollständig) umgesetzt** (Entscheidung Thomas 27.11.2026): Die Stufe setzt
zufälligen Namen, Füllung, beim Signieren den verborgenen Absender und – abweichend von Schritt 4 – auch die
**experimentellen anonymen Empfänger**, wenn alle Empfänger ML-KEM-1024 haben (sonst Hinweis, IDs sichtbar).
Jede Nutzung warnt; Abwahl mit `--no-anonymous-recipients`, in Menü und Kontextmenü (Terminal und Fenster,
einzeln und mehrfach) per Rückfrage mit Hinweis „experimentell“, Vorauswahl behalten. CLI `src/cli/anonymous.rs`;
Tests `tests/cli_privacy_high.rs`.

## Umsetzung

Je eigener Plan und PR, Reihenfolge **vor #98** (versionierte Core-API; dort Optionen als
`EncryptOptions`, Strom über `Read`/`Write` im Kern), danach #99 → #71:

1. Kern v4: Header mit Optionsbits, `commit`, Trailer ohne Optionen (Länge), Inhaltstyp 3, Leser für alle
   v4-Regeln, Fuzz-Ziel.
2. CLI Strom (#83): `encrypt --stdin`, `--stdout`, Sandbox ohne Zielordner, Tests P10.
3. Padding (PAD) – Kern + `--pad`.
4. Anonyme Empfänger (ANON) – Kern + `--anonymous-recipients`, CRYPTO.md-Beleg.
5. Verborgener Absender (HIDDEN_SENDER) – Kern + `--hide-sender`.
6. Stufe `--privacy high` vollständig (Menü und Kontextmenü fragen die Stufe seit #315 bereits ab),
   Doku, CHANGELOG.
