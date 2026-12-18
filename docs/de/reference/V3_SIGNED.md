# Format v3: Absender-Signatur in `.pqkf`

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/reference/V3_SIGNED.md) | **Deutsch**

> Umsetzung von #44 (SPEC Abschnitt 9, U1 – „Erweiterung für `.pqkf`“), SPEC v2.18. Eine `.pqkf`
> beweist bisher, dass der Inhalt unverändert ist, aber nicht, **wer** verschlüsselt hat: Im
> Empfänger-Modus kann jeder mit dem öffentlichen Schlüssel gültige Dateien erzeugen. Format v3
> bettet optional eine ML-DSA-87-Signatur des Absenders in den Container ein. Unsignierte Dateien
> bleiben v1 bzw. v2, **Byte für Byte wie bisher**.

## Entscheidungen

| Nr. | Frage | Entscheidung | Verworfene Alternative |
|---|---|---|---|
| S1 | Wo steht die Signatur? | **am Dateiende** (feste Länge 4627 Byte); der Absender-Schlüssel steht im Header | Signatur im Header: dann zwei Durchläufe oder Zurückspringen in der Datei nötig |
| S2 | Was wird signiert? | **ganzer Header** (alle Zugänge, alle Hüllen, Absender-Schlüssel) **und der ganze verschlüsselte Inhalt** | nur der Klartext: Prüfen nur nach dem Entschlüsseln möglich, Empfängerliste nicht gebunden |
| S3 | Schutz gegen Entfernen der Signatur | Version **3** und Absender-Schlüssel stehen im Header; der Header geht über die Strom-AAD in **jeden** Block ein | Kennzeichen nur am Ende: ließe sich abschneiden |
| S4 | Gleicher Inhalt für alle Empfänger | **Schlüsselbindung** `commit = SHA3-256(Domäne ‖ Dateischlüssel)` im Header, nach dem Auspacken geprüft | ohne: ein böswilliger Absender könnte Empfängern verschiedene Dateischlüssel und damit verschiedene Klartexte unterschieben (AES-GCM bindet den Schlüssel nicht) |
| S5 | Öffentlicher Schlüssel des Absenders | **vollständig im Header** (2592 Byte): Prüfen ohne zusätzliche Datei; angezeigt werden Schlüssel-ID und Fingerabdruck | nur Schlüssel-ID: Prüfen bräuchte immer `*.pub.json` |
| S6 | Ungültige Signatur | **Fehler, keine Ausgabe** (wie Manipulation) | nur Warnung |
| S7 | Wann wird v3 geschrieben? | **nur mit `--sign-with`**; sonst unverändert v1/v2 (D3) | immer v3 |
| S8 | Algorithmus | nur **ML-DSA-87** (Kennung 1), Kontext `PQKeep/pqkf-sig/v1`, „hedged“ wie `.pqsig` | ML-DSA-44/65 oder hybride Signaturen (später über #275) |

## Aufbau

```text
M  = "PQKFENC\0" ‖ U16(3) ‖ U8(inhalt 1/2) ‖ U32(65536) ‖ nonce_prefix[7] ‖ U8(n) ‖ zugang_1..n
     ‖ U8(algorithmus = 1) ‖ öffentlicher_schlüssel[2592] ‖ commit[32]
H  = M ‖ hülle_1..n (je 48 Byte)
Datei = H ‖ C ‖ Σ
C  = STREAM-Chiffrat wie v1/v2 (Blöcke à 64 KiB + Tag, Endmarke im letzten Block)
Σ  = ML-DSA-87-Signatur (genau 4627 Byte), danach Dateiende

Zugänge, Hüllen, WrapAAD(i) und Ableitungen: unverändert wie v2 (V2_DRAFT.md); M enthält jetzt
Version 3 und den Absenderblock, damit ändern sich alle WrapAAD.
Strom-AAD = SHA3-256(H)
commit    = SHA3-256("PQKeep/file/v3\0commit\0" ‖ Dateischlüssel)
Nachricht = "PQKeep/file/v3\0sig\0" ‖ SHA3-512(H) ‖ SHA3-512(C) ‖ U64(Länge C)
Σ         = ML-DSA-87.Sign(geheimer Schlüssel, Nachricht, Kontext "PQKeep/pqkf-sig/v1")
Schlüssel-ID = SHA3-256(öffentlicher_schlüssel)   (wie bei *.pub.json und .pqsig)
```

Regeln: alle Regeln von v2 für Zugänge (1–65, Passphrase höchstens einmal und zuerst, Empfänger
streng aufsteigend); Algorithmus ≠ 1 → „nicht unterstützt“; Header ≤ 256 KiB. Die Länge von C ergibt
sich aus Dateigröße − Länge von H − 4627; ist die Datei kürzer, ist sie ungültig.

## Ablauf

**Verschlüsseln:** Absender-Schlüssel (ML-DSA-87, `*.key.json`) entsperren → neuer Dateischlüssel →
`commit` → Header mit Absenderblock → Strom schreiben und dabei SHA3-512(C) bilden → signieren, sofort
gegenprüfen → Σ anhängen → atomar veröffentlichen (wie bisher, nie überschreiben).

**Entschlüsseln und `check`:** Header lesen → Dateischlüssel wie v2 auspacken → `commit` prüfen
(Vergleich ohne frühen Abbruch; Abweichung = „Entschlüsselung fehlgeschlagen“) → C genau bis zur
berechneten Länge lesen, entschlüsseln und hashen → Σ lesen, Dateiende prüfen → Signatur prüfen →
erst dann wird die Ausgabe veröffentlicht. Ergebnis: Schlüssel-ID des Absenders.

**Ohne Terminal:** Bekommt die Datei selbst eine Passphrase, braucht der Signaturschlüssel eine eigene
Quelle: `--sign-passphrase-file <datei>` (Regeln wie `--passphrase-file`, #286). Ohne diese Option ist
das ein Bedienfehler; für Empfänger (`--to`) genügt die übliche Passphrase-Quelle.

**`inspect`:** zeigt, dass die Datei signiert ist, und Schlüssel-ID/Fingerabdruck des Absenders –
ausdrücklich **ungeprüft** (es wird kein Inhalt gelesen). Geprüft wird mit `check` oder beim
Entschlüsseln.

## Kompatibilität und Fehler

| Fall | Ergebnis |
|---|---|
| unsignierte Datei (v1/v2) | unverändert, Byte für Byte |
| v3-Datei mit 0.1.0-beta.1 bis -beta.3 | „nicht unterstützt“ (unbekannte Version) – nie still ohne Prüfung |
| Signatur entfernt oder abgeschnitten | Strom endet an falscher Stelle → „Entschlüsselung fehlgeschlagen“, keine Ausgabe |
| Signatur verändert, anderer Absender eingetragen, Inhalt oder Header verändert | Fehler, keine Ausgabe |
| angehängte Daten nach Σ | Fehler, keine Ausgabe |
| v3 zu v2 umgeschrieben (Absenderblock entfernt) | Header und damit Strom-AAD ändern sich → „Entschlüsselung fehlgeschlagen“ |
| `commit` passt nicht zum Dateischlüssel | „Entschlüsselung fehlgeschlagen“ |
| `--signer <pub.json>` angegeben, Datei unsigniert oder anderer Absender | Fehler (Exit-Code 7), keine Ausgabe |
| Absender-Schlüssel ist kein ML-DSA-87 | „nicht unterstützt“ |

## Was die Signatur beweist – und was nicht

- **Beweist:** Der Inhaber des privaten Schlüssels mit der angezeigten Schlüssel-ID hat genau diese
  Datei – mit genau diesen Empfängern – erstellt; seitdem wurde nichts verändert. Weiterleiten an
  andere Empfänger unter seinem Namen ist nicht möglich (die Empfängerliste ist signiert).
- **Beweist nicht, wer dieser Inhaber ist:** Fingerabdruck auf einem zweiten Weg bestätigen oder
  beim Entschlüsseln `--signer <absender.pub.json>` verlangen.
- Ein Empfänger kann den Inhalt entschlüsseln und **unter eigenem Namen** neu verschlüsseln; das ist
  bei jeder Verschlüsselung so und kein Fehler des Formats.
- Keine qualifizierte elektronische Signatur nach eIDAS; kein vertrauenswürdiger Zeitstempel.
- Die sichtbare Absender-ID verrät (wie die Empfänger-IDs, D1), von wem eine Datei stammt.

## Abgrenzung

- `.pqsig` (abgesetzte Signatur beliebiger Dateien) bleibt unverändert bestehen.
- Stream-Modus (#83) und Privatsphäre-Optionen (#316): gemeinsamer Formatentwurf v4 ([V4_DRAFT.md](V4_DRAFT.md)), der diesen Absenderblock übernimmt. Der verborgene Absender (v4, `HIDDEN_SENDER`) nutzt denselben Schlüssel und Kontext, signiert aber Header, Klartext-Hash und Längen im Trailer statt des Chiffrats.
- Ob man einem Absender vertraut, entscheidet später das Kontaktverzeichnis (#105/#107).
- Krypto-Richtlinie und Suite-Migration (#275/#276): die Algorithmus-Kennung im Absenderblock ist
  dafür vorgesehen; weitere Algorithmen nur mit eigener Formatänderung.
- Menü und Kontextmenü (#287): optionale Frage „Als Absender signieren?“ beim Verschlüsseln; nach dem
  Entschlüsseln nennen Terminal und Fertig-Fenster den geprüften Absender. Mit Passphrase-Schutz
  schreiben beide Passwortfenster nacheinander in dieselbe Pipe zum Kindprozess – der
  Kontextmenü-Prozess sieht keine Passphrase.
- Die REST-API bietet die Signatur nicht an (dort bewusst keine Dateiverschlüsselung).
