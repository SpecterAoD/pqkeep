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
- **MSRV 1.89:** [`pqkeep-ml-kem`](https://crates.io/crates/pqkeep-ml-kem) 0.3.4 und [`pqkeep-ml-dsa`](https://crates.io/crates/pqkeep-ml-dsa) 0.1.2 verlangen 1.87; 1.88 wegen `proptest` (Tests sollen mit der MSRV laufen); 1.89 seit #479, weil rPGP 0.23 (OpenPGP RFC 9980) sie verlangt.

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

Zu schwache Parameter werden auch beim Lesen abgelehnt (Downgrade-Schutz), zu hohe verhindern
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

- **Nicht FIPS-140-validiert, nicht extern auditiert.** Die Verfahren entsprechen FIPS 203/204, die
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
  verschlüsselten Trailer und deckt Header, SHA3-512 des Klartexts (samt Füllung) und beide Längen ab.
  Wer die Datei entschlüsseln kann, sieht den Absender. Ein Empfänger kennt den Dateischlüssel und kann
  den Strom neu verschlüsseln; die Signatur bleibt aber nur gültig, wenn Header (samt Zugängen und
  Schlüsselbindung), Klartext und Längen unverändert bleiben – ein Umverpacken für andere scheitert.
  Dass ein Absender verborgen ist, verrät das sichtbare Bit (und rund 7 KB Größe).

---

## Entscheidungen vor der ersten Beta

- **Historische Entscheidung für die 0.1-Betas:** kein X25519-ML-KEM-Hybridverfahren umgesetzt.
  Als Richtung für neue Arbeit ist dies durch das angenommene
  [ADR Linux-Server zuerst](../development/ADR_LINUX_SERVER_FIRST.md) vom 17.12.2026 überholt.
  Der veröffentlichte Stand `0.2.0-beta.1` verschlüsselt für Empfänger weiterhin allein mit ML-KEM.
  Hybridunterstützung ist geplant und keine bereits vorhandene Schutzwirkung dieses Releases.
- **TLS noch nicht eingebaut:** Eingebautes TLS muss TLS 1.3 mit hybridem Schlüsselaustausch sein (SPEC 5b und 8a, #211). Die API lauscht standardmäßig nur auf
  127.0.0.1; für Netzzugriff ist ein Reverse Proxy mit TLS vorgesehen ([`API.md`](../user/API.md)). Bis #211
  hält das eine TLS-Bibliothek samt eigener Sicherheitsmeldungen aus dem Programm heraus.
- **Optionaler zweiter Faktor** (SPEC 5b) kam erst nach der Beta als Faktordatei mit eigener
  Formatversion 2 (Issues #39–#41, [V2_DRAFT.md](V2_DRAFT.md)). Bei unsignierter Datei-/Ordnerverschlüsselung ohne v4-Merkmal nutzt ein einzelner Zugang ohne Faktor v1;
  eine Faktordatei oder mehrere Zugänge wählen v2.

## Hybridrichtung für die 0.2-Linie (#56)

Neue asymmetrische Verschlüsselungsfunktionen müssen gemäß SPEC Abschnitt 8a gewartete
Hybridimplementierungen nutzen. Als erste Integration ist der native age-Empfänger
`mlkem768x25519` über die Rust-Crate `age` vorgeschlagen (#478). OpenPGP und hybrides TLS
sind getrennte Protokollprofile (#479 und #211); Algorithmen und Kodierungen sind nicht austauschbar.

Standardisierungsstand geprüft am 18.12.2026:

- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) legt hybride Schlüsselaushandlung
  für TLS 1.3 fest, kein allgemeines gespeichertes Schlüssel- oder PQKeep-Dateiformat.
- [HPKE-PQ Revision 05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/) und
  [konkrete hybride KEMs Revision 04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/)
  bleiben Internet-Drafts. Sie dürfen nicht als endgültige RFCs dargestellt werden.
- [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) spezifiziert PQC-Erweiterungen für OpenPGP.
  Ob eine geeignete Sequoia-Version sie umsetzt, wird in #479 geprüft.
- [age 0.13.0](https://github.com/str4d/rage/releases/tag/v0.13.0) bietet `age::pq`.
  Die Verfügbarkeit belegt weder ein Audit noch die Erfüllung der PQKeep-Speicherhärtung.

Vor der Umsetzung von #478 genaue age-Spezifikation, Provider und Abhängigkeiten festlegen;
das genaue age-HPKE-Profil nutzen (Go-API: `MLKEM768X25519`; Rust-age 0.13.0:
`XWingRejectNonContrib` aus hpke 0.15.2 oder kompatibel). Die [Go-HPKE-Dokumentation](https://pkg.go.dev/filippo.io/hpke#MLKEM768X25519) nennt
dieses KEM ebenfalls „X-Wing“; der Name allein belegt kein anderes Dateiformat. Vektoren und
Interoperabilität mit dem offiziellen Go-age-CLI prüfen. Alle geheimen
Speicherbereiche, Arbeitsbereiche, Kopien und Löschpfade prüfen. Nullen allein belegt keine
Speichersperre. Fehlender Schutz blockiert die Integration und erlaubt keinen schwächeren Rückfall.

Bestehende PQKeep-Dateien v1–v4 bleiben lesbar; authentifizierte Algorithmuskennungen werden nicht
umgedeutet, es gibt keine automatische Konvertierung oder Herabstufung. age-Unterstützung ist ein
getrenntes Formatprofil und macht bestehende `.pqkf`-Zugänge nicht hybrid. Eine native hybride
`.pqkf`-Suite benötigt einen eigenen freigegebenen Format-, Schlüsselkodierungs- und
Migrationsentwurf, abgestimmt mit #275/#276.

Dieser Abschnitt dokumentiert den vorgeschlagenen Umsetzungsweg. Er gibt weder Providerintegration
noch neue Kryptokonstruktionen oder Formatänderungen frei. #56 kann nach Review und Abnahme der
Entscheidung abgeschlossen werden; Umsetzung und native Linux-x86_64-/aarch64-Nachweise bleiben #478.
