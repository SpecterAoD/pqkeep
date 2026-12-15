# Kryptografie

[English](../../en/reference/CRYPTO.md) | **Deutsch**

> Dieses Dokument beschreibt den Grundaufbau (Format v1). Spätere Formatversionen (v2–v4) stehen in der [Versionsübersicht](FILE_FORMAT.md#versionen-im-überblick).

## Verfahren

| Zweck | Verfahren | Crate (Version) |
|---|---|---|
| Schlüsselaustausch | ML-KEM-512/768/1024 (FIPS 203), Standard ML-KEM-768 | [`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem) 0.3.4 |
| Signaturen | ML-DSA-44/65/87 (FIPS 204), Standard ML-DSA-65, „hedged“ (randomisiert) | [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2 |
| Symmetrisch | AES-256 (Schlüsselerzeugung), AES-256-GCM (Schutz privater Schlüssel) | [`pqkeep-aes-gcm`](https://crates.io/crates/pqkeep-aes-gcm) 0.11.1 |
| Schlüsselableitung | Argon2id (RFC 9106), Version 0x13, mehrere Kerne (`parallel`) | [`pqkeep-argon2`](https://crates.io/crates/pqkeep-argon2) 0.6.0 |
| Zufall | ausschließlich OS-CSPRNG | `getrandom` 0.4.3 |
| Streaming (Dateien) | STREAM-Konstruktion mit AES-256-GCM, 64-KiB-Blöcke, Nonce = 7 Byte Präfix ‖ Zähler ‖ Endmarke | [`pqkeep-aes-gcm`](https://crates.io/crates/pqkeep-aes-gcm) 0.11.1 |
| Schlüssel einpacken (Dateien) | Passphrase: Argon2id; Empfänger: ML-KEM → HKDF-SHA3-256 (Salt = KEM-Chiffrat, Info = Domäne ‖ Empfänger-ID) | [`pqkeep-hkdf`](https://crates.io/crates/pqkeep-hkdf) 0.13.0, [`pqkeep-sha3`](https://crates.io/crates/pqkeep-sha3) 0.12.0 |
| Dateisignaturen (`.pqsig`) | ML-DSA-87 über SHA3-512 der Datei (gestreamt), Kontext `PQKeep/sig/v1` ([SIGNATURE_FORMAT.md](SIGNATURE_FORMAT.md)) | [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2, [`pqkeep-sha3`](https://crates.io/crates/pqkeep-sha3) 0.12.0 |
| Löschen von Geheimnissen | `Zeroize`/`ZeroizeOnDrop` | `zeroize` 1.9.1 |

Die `pqkeep-…`-Crates sind eng angepasste Kopien der RustCrypto-Originale (Speicherhärtung;
Algorithmen, Konstanten und Ausgabebytes unverändert). Quellen und Änderungen: [`vendor/README.md`](../../../vendor/README.md).


## Begründung der Crate-Wahl

Geprüft wurden RustCrypto (`ml-kem`, `ml-dsa`, `aes-gcm`, `argon2`) und `libcrux` (Stand 06.11.2026,
crates.io und RustSec-Datenbank).

- **RustCrypto gewählt:** reine Rust-Implementierungen aus einem Projekt, gemeinsame Basistypen,
  Seed-Schnittstelle (`from_seed`/`to_seed`), private Schlüssel `ZeroizeOnDrop`, `Debug` gibt keine
  Geheimnisse aus. Keine offenen RustSec-Meldungen für die verwendeten Versionen
  (RUSTSEC-2025-0144 für `ml-dsa` ist ab 0.1.0-rc.3 behoben, RUSTSEC-2023-0096 für `aes-gcm` ab 0.10.3).
  Lizenzen MIT/Apache-2.0.
- **`libcrux` nicht gewählt:** formal verifiziert, aber Version 0.0.x und 2026 vier RustSec-Meldungen
  zu ML-DSA (u. a. fehlerhafte Prüfung bei der Verifikation), alle inzwischen behoben.
  Ein späterer Wechsel bleibt möglich, da Kryptologik nur in `src/crypto/` liegt.
- **MSRV 1.88:** [`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem) 0.3.4 und [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2 verlangen 1.87; 1.88 wegen `proptest` (Tests sollen mit der MSRV laufen).

## Speicherung privater Schlüssel

- ML-KEM: 64-Byte-Seed (`d ‖ z`), ML-DSA: 32-Byte-Seed (ξ), AES: 32-Byte-Schlüssel. Der expandierte
  Schlüssel wird beim Laden neu abgeleitet.
- Schutz (`crypto::protect`): Argon2id(Passphrase, Salt 32 Byte) → AES-256-GCM-Schlüssel, Nonce 96 Bit.
  Für **jede** Verschlüsselung werden Salt, Schlüssel und Nonce neu erzeugt.
- Als AAD authentifiziert: Domänen-Tag `PQKeep/protect/v1`, Algorithmus-ID, m/t/p, Salt und die
  Metadaten des Aufrufers (Längenpräfixe, feste Reihenfolge). Die Nonce ist durch GCM gebunden.
- Falsche Passphrase und Manipulation sind bewusst nicht unterscheidbar (`Error::Decrypt`).

## Argon2id-Parameter

| | m (Speicher) | t | p |
|---|---|---|---|
| Profil `standard` | 256 MiB | 3 | Kerne, max. 8 |
| Profil `hardened` | 1 GiB | 4 | Kerne, max. 8 |
| zulässig (Erzeugen und Lesen) | 64 MiB … 1 GiB | 3 … 10 | 1 … 16 |

Zu schwache Parameter werden auch beim Les
en abgelehnt (Downgrade-Schutz), zu hohe verhindern
Ressourcenerschöpfung durch manipulierte Header. Die Prüfung erfolgt **vor** der Ableitung.

## Tests

Roundtrips aller Parametersätze, Manipulation jedes einzelnen Bytes von Chiffrat/Tag/Nonce/AAD,
abgeschnittene Daten, falsche Passphrase, KDF-Grenzwerte, Eindeutigkeit von Nonces über 10 000
Durchläufe, Zeroize. Known-Answer-Tests (`tests/kat/`, `src/crypto/kdf_tests.rs`):

| Was | Quelle | Prüft |
|---|---|---|
| ML-KEM keyGen | NIST ACVP | Seed → öffentlicher Schlüssel |
| ML-KEM decaps mit Seed | Wycheproof (C2SP) | Entkapselung, **implizite Ablehnung** (exaktes Ersatz-Geheimnis), ungültige Längen |
| ML-DSA keyGen / sigVer | NIST ACVP | Seed → öffentlicher Schlüssel; gültige und ungültige Signaturen |
| Argon2id intern | RFC 9106, Abschnitt 5.3 | Variante, Version, Parameter, Secret/AD des Argon2id-Kerns |
| Argon2id öffentlich | C-Referenzimplementierung (argon2-cffi) | `derive()` mit unseren Mindestparametern (64 MiB, t=3, p=1 und p=4) |
| SHA3-512 (Signaturen) | FIPS 202 (Leer-/„abc“-Beispiel) | gestreamter Hash über Blockgrenzen |
| HKDF-SHA3-256 intern | unabhängige Python-Berechnung (hashlib/hmac, an RFC 5869 Fall 1 geprüft) | Ableitung des Packschlüssels: Hash, Rollen von Salt/IKM/Info, Domänen-Tag |

Warum zwei Argon2id-Tests: Der RFC-Vektor nutzt 32 KiB und liegt unter unserer Mindestgrenze, er läuft
daher intern gegen den Kern ohne Grenzprüfung. Der Referenzvektor prüft den echten öffentlichen Weg.
Ein Roundtrip allein würde z. B. eine versehentlich falsche Variante (Argon2i statt Argon2id) nicht
bemerken, da Ver- und Entschlüsseln denselben Fehler machen; das wurde per Mutationstest bestätigt.

Warum Wycheproof statt NIST für die Entkapselung: Die NIST-ACVP-Vektoren liefern den privaten Schlüssel
nur in expandierter Form; unsere Schnittstelle akzeptiert bewusst nur den Seed. Wycheproof enthält
Seed-basierte Fälle, darunter Prüfungen der impliziten Ablehnung nach FIPS 203.

## Grenzen (ehrlich)

- **
Nicht FIPS-140-validiert, nicht extern auditiert.** Die Verfahren entsprechen FIPS 203/204, die
  Implementierungen sind aber nicht zertifiziert.
- **Zeroize ist „best effort“:** Der Compiler kann Kopien anlegen (Register, Stack, Verschiebungen),
  das Betriebssystem kann Speicher auslagern (Swap) oder in Core Dumps schreiben. Speicherseiten
  mit Geheimnissen werden gesperrt und Core Dumps abgeschaltet (Linux); Details und Grenzen in
  [`MEMORY_HARDENING.md`](MEMORY_HARDENING.md).
- **Zwischenwerte der Crates:** Interne Zwischenwerte der Krypto-Crates liegen außerhalb unserer
  Kontrolle; wir verlassen uns auf deren eigene Zeroize-Unterstützung (aktiviert per Feature).
- **Zufallsfehler:** ML-KEM-Kapselung nutzt intern `UnwrapErr(SysRng)`; liefert das Betriebssystem
  keinen Zufall, bricht der Prozess ab statt einen Fehler zurückzugeben. Das ist auf unterstützten
  Systemen praktisch ausgeschlossen.
- **Timing:** Die Crates zielen auf konstante Laufzeit, garantiert ist das für die Zielhardware nicht.
- **Anonyme Empfänger sind EXPERIMENTELL** (`--anonymous-recipients`, Format v4, #316): Die Zugänge
  tragen keine Empfänger-ID; dass ein ML-KEM-1024-Chiffrat nichts über den öffentlichen Schlüssel
  verrät (ANO-CCA), ist für **Kyber Runde 3** bewiesen (Maram/Xagawa, ePrint 2022/1696; Grubbs/Maram/
  Paterson, Eurocrypt 2022; Xagawa, ePrint 2021/1323), für die **endgültige Norm FIPS 203 aber nicht
  veröffentlicht belegt** – FIPS 203 ändert Schritte der Schlüsselableitung, die der Beweis modelliert.
  Recherche/Fachanalyse in #340; bis dahin Warnung bei jeder Nutzung; in „Privatsphäre hoch“ enthalten
  (nur ML-KEM-1024), mit Hinweis „experimentell“ und Abwahl (`--no-anonymous-recipients`, Rückfrage im Menü). Robustheit: ein falscher Schlüssel ergibt durch implizite Ablehnung nur Zufall, die Hülle
  scheitert an AES-GCM; die Anzahl der Zugänge bleibt sichtbar.
- **Verborgener Absender** (`--hide-sender`, Format v4, #316): Die ML-DSA-87-Signatur steht im
  verschlüsselte
n Trailer und deckt Header, SHA3-512 des Klartexts (samt Füllung) und beide Längen ab.
  Wer die Datei entschlüsseln kann, sieht den Absender. Ein Empfänger kennt den Dateischlüssel und kann
  den Strom neu verschlüsseln; die Signatur bleibt aber nur gültig, wenn Header (samt Zugängen und
  Schlüsselbindung), Klartext und Längen unverändert bleiben – ein Umverpacken für andere scheitert.
  Dass ein Absender verborgen ist, verrät das sichtbare Bit (und rund 7 KB Größe).

---

## Entscheidungen vor der ersten Beta

- **Kein Hybrid-Verfahren (X25519 + ML-KEM) in der Beta.** ML-KEM ist seit FIPS 203 standardisiert;
  ein Hybrid schützt zusätzlich gegen einen unerwarteten Bruch von ML-KEM, verdoppelt aber
  Schlüsselformate, Tests und Angriffsfläche. Für ein Werkzeug ohne Echtzeit-Protokoll (gespeicherte
  Dateien) überwiegt vorerst die Einfachheit. Neubewertung in Issue #56, sobald sich ein Format für
  hybride Schlüssel etabliert hat.

## Hybrid-Neubewertung (#56, 15.12.2026)

**Entscheidung (vorgeschlagen, Bestätigung des Eigentümers auf [#56](https://github.com/SpecterAoD/pqkeep/issues/56) ausstehend): die Vertagung wird fortgesetzt.**
Die Begründung aus der Zeit vor der Beta gilt weiter. Zum Stand vom 15.12.2026 ist der genannte
Auslöser („ein Format für hybride Schlüssel hat sich etabliert“) **nicht erfüllt**: Nur die
TLS-spezifische hybride Schlüsselvereinbarung ist ein RFC; kein allgemeiner Hybrid-KEM hat
RFC-Status erreicht, kein Entwurf definiert ein stabiles Format für gespeicherte Schlüssel oder
Dateien, und die Entwürfe sind im Detail uneinig.

### Stand der Standardisierung (Primärquellen geprüft am 15.12.2026)

| Dokument | Status | Umfang | Relevanz für gespeicherte Dateien/Schlüssel |
|---|---|---|---|
| [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) „PQ/T Hybrid Key Agreement for TLS 1.3“ (X25519MLKEM768, August 2026) | RFC, Standards Track | Nur TLS-1.3-Gruppe | Keine: kein Schlüssel- oder Dateiformat |
| [RFC 9954](https://datatracker.ietf.org/doc/rfc9954/) „Hybrid Key Exchange in TLS 1.3“ (Juli 2026) | RFC | TLS-1.3-Rahmenwerk | Keine |
| [X-Wing, draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (September 2026) | Internet-Draft, unabhängiger Strom, ohne IETF-Status | Allgemeiner Hybrid-KEM | Kein RFC; kein stabiles Speicherformat |
| [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) (Juli 2026) | Internet-Draft | PQ-/Hybrid-Algorithmen für HPKE | Protokollnutzung, kein Dateiformat |
| [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/) | Internet-Draft (IRTF) | Kombinator-Konstruktionen | Details zwischen den Entwürfen ungeklärt (z. B. Behandlung der All-zero-Ablehnung bei X25519) |
| [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) „Transition to Post-Quantum Cryptography Standards“ (Oktober 2026) | Final | Übergangsleitlinie | ML-KEM bleibt der zugelassene PQ-KEM |
| [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) „Recommendations for Key-Encapsulation Mechanisms“ (September 2025) | Final | KEM-Empfehlungen | Kombinator-Leitlinie: Geheimnisse, Chiffrate und Domänenseparator binden (§4.6) |
| [RFC 7748](https://datatracker.ietf.org/doc/rfc7748/) §6.1 | Informational | X25519 | Die All-zero-Prüfung des gemeinsamen Geheimnisses ist ein MAY; ein Entwurf muss sie explizit und fail-closed machen |

Hinweis: „zugelassen“, „sicher“ und „FIPS-validiert“ sind getrennte Begriffe; dieser Abschnitt
behauptet keine FIPS-Validierung einer PQKeep-Umsetzung.

### Messbare Neubewertungs-Auslöser

1. Ein allgemeiner X25519-+-ML-KEM-KEM wird als RFC veröffentlicht mit festen Key-Encodings und
   einer festen All-zero-Regel (Kandidaten: X-Wing, oder HPKE-PQ zusammen mit der CFRG-Arbeit zu
   konkreten Hybrid-KEMs).
2. Ein gepflegter Provider, der [`deny.toml`](../../../deny.toml)/RustSec-/Advisory-Prüfungen besteht und das gesperrte
   Protected-Workspace-Muster unterstützt, wird verfügbar (heute haben nur die ML-KEM-Pfade solche
   Workspaces).
3. Veröffentlichte Kryptanalyse schwächt das Vertrauen in ML-KEM (FIPS 203).

### Mindestbedingungen für jeden künftigen Hybrid-Entwurf

- Der Kombinator bindet beide Geheimnisse, beide Chiffrate und einen Domänenseparator
  (SP 800-227 §4.6).
- Die All-zero-Behandlung des X25519-Geheimnisses ist explizit und fail-closed; kein schwächerer
  Rückfall.
- Neue authentifizierte Algorithmus-IDs und eine neue Formatversion oder Slot-Art; Leser lehnen
  unbekannte Versionen ab; kein automatischer Downgrade oder Rückfall; v1–v4-Dateien bleiben
  lesbar.
- Gesperrter Speicher deckt den X25519-Geheim-Scalar ab.
- Eigener Plan, Eigentümerfreigabe, Tests und Definition of Done gemäß SPEC Abschnitt 9.

**Die Umsetzung ist nicht freigegeben.** Sie erfordert eigenen Plan, Freigabe, Tests und
Definition of Done. Verfolgung: [#56](https://github.com/SpecterAoD/pqkeep/issues/56).
- **TLS nicht eingebaut** (SPEC 5b nennt optional rustls): Die API lauscht standardmäßig nur auf
  127.0.0.1; für Netzzugriff ist ein Reverse Proxy mit TLS vorgesehen ([`API.md`](../user/API.md)). Das hält
  die TLS-Bibliothek samt eigener Sicherheitsmeldungen aus dem Programm heraus.
- **Optionaler zweiter Faktor** (SPEC 5b) kam erst nach der Beta als Faktordatei mit eigener
  Formatversion 2 (Issues #39–#41, [V2_DRAFT.md](V2_DRAFT.md)). Bei unsignierter Datei-/Ordnerverschlüsselung ohne v4-Merkmal nutzt ein einzelner Zugang ohne Faktor v1;
  eine Faktordatei oder mehrere Zugänge wählen v2.
