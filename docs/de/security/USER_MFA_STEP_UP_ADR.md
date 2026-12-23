# Benutzer-MFA, Passkeys und aktionsgebundene Step-up-Authentifizierung (#278)

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/security/USER_MFA_STEP_UP_ADR.md) | **Deutsch**

> **Status: Vorgeschlagen — nur Planung.** Dieses ADR dokumentiert eine vorgeschlagene
> zukünftige Architektur für optionale Peer-to-Peer- (P2P) und Client/Server-Betriebsarten. Es
> gewährt **keine** Umsetzungsfreigabe, ändert kein Laufzeitverhalten, öffnet keinen Port und
> fügt keine Abhängigkeit hinzu. Der lokale Offline-Betrieb bleibt vollständig unverändert.

- **Issue:** [#278](https://github.com/SpecterAoD/pqkeep/issues/278) (Labels `type:security`,
  `type:research`, `priority:P1`)
- **Basis-Snapshot:** `main`-Commit `32a4b52609fb4f474067a4a7184b6c5effd8b00d` (erfasst 2026-12-09)
- **Review-Verantwortung:** `@SpecterAoD` gemäß `.github/CODEOWNERS` (Review-Verantwortung; das
  Issue hat keine Assignees, Autorenschaft bedeutet keine Ownership)
- **Verbindliche Vorgaben:** `CLAUDE.md` im Repository-Root und
  `docs/en/reference/SPEC.md` v2.25 (Englisch ist maßgeblich). Eine `SPEC/CLAUDE.md` existiert im
  Repository nicht; die Planungsanweisung dazu löst daher in diese beiden Dokumente auf.
- **Keine Ziele:** TLS-/mTLS-/OOB-Pairing-Entwurf (#211, #214), Geräte-Vertrauensspeicher
  (#105–#107), Änderungen am Schlüsselfaktor (#39), Rollen- und Einzelschlüssel-Richtlinien
  (#212).

## 1. Nachweisarten

Dieses ADR kennzeichnet jede faktische Aussage. Die Bezeichnungen folgen dem Vokabular aus
`SECRET_LIFETIME_TESTS.md` (Abschnitt „Evidence vocabulary“):

| Bezeichnung | Bedeutung |
|---|---|
| `Verified (source/doc)` | Durch konkrete Datei-/Zeilenangabe am Basis-Commit belegt oder durch einen ausgeführten Test |
| `Issue statement` | Aus einem GitHub-Issue oder -Kommentar, inline verlinkt |
| `Deduction` | In diesem ADR aus belegten Fakten abgeleitet |
| `Proposed` | Hier vorgeschlagene Entscheidung oder vorgeschlagenes Artefakt; nicht entschieden, nicht umgesetzt |
| `Unverified/External` | Während der Planung berichtet (z. B. im CodeRabbit-Plan zu #278) oder externe Plattform-Eigenschaft, die dieses Repository nicht nachgewiesen hat |

Nur der Angriffsmatrix-Status `covered` gilt als verifizierter Nachweis für Schutzaussagen
(`ATTACK_TEST_MATRIX.md`, Coverage-Tabelle); ein dokumentierter Test, erfolgreiche Kompilierung
oder grüner Job ist keine bestandene Sicherheitsaussage. Jeder `MFA-A`-Fall unten bleibt
`Proposed`, bis echte „can-fail“-Nachweise existieren.

## 2. Ausgangsstand

Alle Punkte `Verified (source/doc)` am Basis-Commit, sofern nicht anders gekennzeichnet.

**Netzwerk-Haltung.** Die Spezifikation verbietet ausgehende Netzverbindungen und Telemetrie; die
API nimmt nur eingehende Verbindungen an ([SPEC.md](../../../docs/en/reference/SPEC.md) §1,
Zeilen 66–68). Kein P2P-, Remote-Benutzer- oder Benutzer-/Geräte-Autorisierungsmodell existiert
irgendwo in der SPEC.

**API-Authentifizierung ist Transportzugang, keine Benutzer-Authentifizierung.** `pqkeep serve`
bindet standardmäßig `127.0.0.1:8787`; andere Adressen erfordern `--allow-remote`
([serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs) Zeilen 1–4, 20, 78–83). Der Zugang nutzt ein gemeinsames
256-Bit-Bearer-Token (`pqk1_`-Präfix), gespeichert nur als SHA3-256-Hash, verglichen in
konstanter Zeit; Tokens aus Umgebungsvariablen sind bewusst nicht unterstützt
([token.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/token.rs) Zeilen 1–9). Es gibt keine Benutzer, Rollen, Sitzungen
oder anfragebezogenen Identitäten ([mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) Zeilen 1–14, 109–127). Der
laufende Server hält den geladenen Token-Hash im Speicher; ein Austausch der Token-Datei wirkt
erst nach einem Neustart ([serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs) Zeile 84,
[mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) Zeilen 111–127); es gibt keine Live-Sperrung. Sperre und
Rate-Limit gelten je Client-Adresse, begrenzt und im Speicher
([guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs) Zeilen 1–19, 46–50); hinter einem Reverse Proxy sehen alle
Anfragen wie eine Adresse aus ([middleware.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/middleware.rs) Zeilen 1–9).

**Die Faktordatei ist keine MFA.** Die v2-Faktordatei sind genau 32 Zufallsbytes als
Argon2id-*Secret-Eingabe* neben der Passphrase ([factor.rs](../../../src/crypto/factor.rs)
Zeilen 1–13; [V2_DRAFT.md](../../../docs/en/reference/V2_DRAFT.md) Zeilen 29–37). Sie erschwert
das Offline-Raten der Passphrase; sie authentifiziert keinen Benutzer gegenüber einem Peer und
hat mit Login- oder Operationsfreigabe nichts zu tun (#39, geschlossen).

**TPM-/FIDO2-Zugänge sind reserviert, nicht umgesetzt.** Zugangstyp 3 (TPM) und 4 (FIDO2) werden
wie jeder unbekannte Typ als „nicht unterstützt“ abgelehnt
([slot_v2.rs](../../../src/files/slot_v2.rs) Zeilen 1–8;
[V2_DRAFT.md](../../../docs/en/reference/V2_DRAFT.md) Zeile 60). Die TPM-/FIDO2-Forschung zu
hardwaregestütztem *Schlüsselzugriff* liegt bei #89.

**Replay- und Widerrufs-Haltung.** Gültige ältere Container bleiben bewusst lesbar; das Format
hat keinen Frischezustand ([files_replay.rs](../../../tests/files_replay.rs) Zeilen 1–2).
Neuverschlüsselung kann alte Kopien nicht widerrufen (THREAT_MODEL, Zeilen 7–15). Es gibt kein
dauerhaftes Anti-Rollback- und kein atomares Einmalnutzungs-Primitiv; der API-Guard ist eine
begrenzte Tabelle im Speicher ([guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs) Zeilen 46–50).

**Sandbox- und Plattform-Haltung.** Linux: Nach dem Binden entfernt Landlock den Dateizugriff und
seccomp verbietet `execve`/`fork`/`ptrace`, Netzwerk in der CLI und neue Sockets in der API
([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) Zeile 149, [serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs) Zeilen
86–92). Windows hat keine gleichwertige Sandbox (THREAT_MODEL Zeile 13, SPEC §8a). Das
Debian-Paket gewährt nur `/usr/bin/pqkeep` `CAP_IPC_LOCK` (SPEC-Änderungsvermerk v2.22, Zeile
25). MSRV ist 1.88 ([Cargo.toml](../../../Cargo.toml) Zeile 5). Abhängigkeitslizenzen müssen die
`deny.toml`-Allowlist passieren; GPL/AGPL sind ausgeschlossen
([deny.toml](../../../deny.toml) Zeilen 14–25).

**Dokumentations-Hinweise (berichtet, hier nicht korrigiert).** Während der Planung gefundene
Abweichungen werden als Hinweise erfasst; ihre Korrektur ist außerhalb dieses
nur-Dokumentation-ADR:

1. Der Code lehnt Tokens aus Umgebungsvariablen bewusst ab
   ([token.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/token.rs) Zeilen 1–9), während ältere SPEC-/API-Texte
   Umgebungs-Tokens erwähnen; maßgeblich ist der aktuelle Code.
2. Der deutsche SPEC-Link in [ARCHITECTURE.md](../../../ARCHITECTURE.md) Zeile 8 zeigt auf die
   englische Datei (`docs/en/reference/SPEC.md`).
3. In dieser Spezifikation bedeutet „Passkey“ **Passphrase** (SPEC §1, Zeile 79). Dieses ADR
   verwendet „Passkey“ nur im WebAuthn-/FIDO2-Sinne (§6), um die Begriffsverwirrung nicht zu
   vertiefen.
4. Der API-Leitfaden sagt, jede Anfrage außer `/v1/health` benötige das Bearer-Token
   ([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) Zeile 28), aber der 404-Fallback hängt außerhalb der
   geschützten Router-Schicht, sodass unbekannte Routen nicht tokengeprüft sind
   ([mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) Zeilen 140–154).

## 3. Ownership- und Abhängigkeitsklassifikation

Gemäß #278 werden referenzierte offene Issues klassifiziert, nicht automatisch als Blocker
behandelt. Zustände am 2026-12-09, wo möglich über die GitHub-API verifiziert.

| Issue | Umfang | Zustand | Klassifikation | Beleg |
|---|---|---|---|---|
| #39 | Passphrase + Schlüsselfaktor für Archivverschlüsselung | Geschlossen | Abgeschlossen; Faktor ist keine Login-MFA | [V2_DRAFT.md](../../../docs/en/reference/V2_DRAFT.md) Zeilen 5–10, [factor.rs](../../../src/crypto/factor.rs) Zeilen 1–13 |
| #89 | TPM/FIDO2-Forschung zu hardwaregestütztem *Schlüsselzugriff* | Offen (Backlog) | Eigener Umfang; explizites Tor **nur** für Folgepunkt 3 (Passkey/FIDO2) | Issue statement; [slot_v2.rs](../../../src/files/slot_v2.rs) Zeilen 1–8 |
| #98 | Versionierte transportneutrale Verträge | Offen (Backlog) | Koordinationslink; der MFA-Vertrag sollte in seinem Stil versioniert sein, aber #98 blockiert dieses ADR nicht | Issue statement |
| #103 | Identität / Public-Key-Vertrauen | Als Duplikat geschlossen | Nur Triage; Nachfolge-Issues #129, #137, #147–#150 sind offen und besitzen diesen Umfang. Duplikat-Schließung erfüllt keine Voraussetzung | Issue statement, `Deduction` |
| #104, #210 | Remote-Transport-Bedrohungsmodell, TLS | Als Duplikate geschlossen | Übergegangen in #214 | Issue statement |
| #105–#107 | Public-Key-Kontaktvertrauen, Fingerabdruck-Prüfung, Wiederherstellung | Offen (Backlog) | Eigener Owner. Kein Gerätevertrauen; für Fingerabdrücke/Identität wiederverwendet, Sequenz #105 → #106 → #107 | Issue statement |
| #211 | Optionaler Remote-TLS-Transport | Offen (Backlog) | Eigener Owner; Tor für jede Remote-Aktivierung | Issue statement |
| #212 | Autorisierung, Einzelschlüssel-Richtlinien, Sitzungen, secret-freies Audit | Offen (Backlog) | Verbraucher der MFA-Assurance (Koordination in Gegenrichtung); Tor für Folgepunkt 5 | Issue statement |
| #214 | Remote-Transport-Bedrohungsmodell | Offen (Backlog) | Eigener Owner; besitzt OOB-Pairing; weist Benutzer-MFA ausdrücklich #278 zu | Issue statement |
| #277 | Merkle-Tree-Zertifikat-Forschung | Offen (Backlog) | Nur Forschung; keine Abhängigkeit dieses ADR | Issue statement |

Erfasste Spannungen (`Issue statement` / `Deduction`):

- Der #278-Haupttext sagt, die Arbeit sei „gated by #89, #103, #104, #211 and #212 as
  applicable“, während der jüngste Owner-Kommentar sagt, offene Referenzen seien „not
  automatically all blockers“. Dieses ADR folgt dem Kommentar: Tore gelten je Folgepunkt wie in
  §14 gelistet.
- Die P1/P3-Label-Unstimmigkeit zwischen #211/#212, in der Planungsdiskussion berichtet, wird
  hier nicht erneut verifiziert (`Unverified/External`); Prioritätsänderungen gehören in die
  jeweiligen Issues.
- #278 hat keine Assignees; die Review-Verantwortung folgt `CODEOWNERS`, nicht der Autorenschaft.

**Nicht-Duplizierungsregeln.** Dieses ADR gestaltet TLS/mTLS/Pairing nicht neu (#211/#214),
schafft keinen Geräte-Vertrauensspeicher (#105–#107), ändert den Schlüsselfaktor nicht (#39) und
definiert keine Rollen oder Einzelschlüssel-Richtlinien (#212). Es definiert nur die
*Assurance-Eingaben*, die #212 konsumieren wird, und deren Versionierung im Stil von #98.

## 4. Begriffstrennung und Kerninvariante

Alle Definitionen `Proposed` (Terminologieentscheidung dieses ADR).

| Begriff | Definition | Owner |
|---|---|---|
| **Geräteidentität** | Transportseitige Identität eines Peers oder Clients (z. B. mTLS-Zertifikat, Pairing-Eintrag) | #211/#214 |
| **Benutzeridentität** | Ein menschlicher Prinzipal, abgebildet auf registrierte Authentifizierungsfaktoren; kein Gerät | dieses ADR (Konzept), Folgepunkt 2 (Schnittstelle) |
| **Authentifizierungsfaktor** | Ein verifiziererseitig registriertes Berechtigungsmerkmal eines Benutzers (Passkey, Security-Key, TOTP) | dieses ADR, Folgepunkte 3–4 |
| **Assurance-Ergebnis** | Das Ergebnis der Prüfung einer Faktor-Herausforderung für genau eine gebundene Operation; Eingabe in die Autorisierung | dieses ADR, Folgepunkt 2 |
| **Autorisierungsentscheidung** | Erlauben/Ablehnen einer Operation angesichts von Assurance, Richtlinie und Rollen | #212 |
| **Vault-Entsperrung** | Unabhängige kryptografische Ableitung der Inhaltsverschlüsselungsschlüssel (Passphrase, Faktordatei, Empfängerschlüssel) | bestehender Core, unverändert |

**Kerninvariante (`Proposed`, verbindlich für alle Folgepunkte):** Ein MFA-Assurance-Ergebnis
leitet, umhüllt oder gibt niemals einen Inhaltsverschlüsselungsschlüssel frei und steuert ihn
nicht durch Wissen. Die Vault-Entsperrung bleibt der einzige Weg zum Klartext; erfolgreiche MFA
ersetzt nie eine Passphrase, Faktordatei oder einen Empfängerschlüssel, und umgekehrt.
Geräteidentität (mTLS) ist keine Benutzer-Authentifizierung; erfolgreiche MFA ist kein
Vault-Entschlüsselungsschlüssel.

**Modusanwendung:** Der lokale Offline-Betrieb benötigt keine MFA und ändert sich in keiner
Weise. MFA gilt nur für Operationen der optionalen zukünftigen P2P- und Client/Server-Modi.

## 5. Modus-Topologie und gemeinsamer Vertrag

`Proposed`.

1. **Lokal offline (unverändert):** Das gesamte heutige CLI-/API-Verhalten bleibt ohne jeden
   Authenticator verfügbar. Ein Ausfall oder Fehlen des optionalen MFA-Stacks blockiert den
   lokalen Archivzugriff nie.
2. **P2P:** Jeder Peer ist der Verifizierer für die Operationen, die er ausführt. Die
   Einschreibung (Enrollment) erfolgt über einen Out-of-Band-Pairing-Ablauf, der bei #214 liegt.
   Peers können unterschiedliche registrierte Faktormengen haben.
3. **Client/Server:** Der Server wirkt als Verifizierer. Dem Server werden **nie**
   Faktorgeheimnisse anvertraut: private Faktorschlüssel bleiben im Authenticator des Benutzers;
   der Server speichert nur öffentliche Credential-Daten. Weil ein TOTP-Verifizierer das geteilte
   Seed halten muss, ist **TOTP nur für P2P** vorgesehen (jeder Peer prüft seine eigenen
   Operationen lokal) und im Client/Server-Modus ausgeschlossen.
4. Beide Remote-Modi teilen **einen** transportneutralen Vertrag für Faktor-Einschreibung,
   Challenge-/Assurance-Austausch und die Assurance-Eingabe an die Autorisierung (#212). Der
   Vertrag ist versioniert (§8) im Stil von #98. Einschreibung und Vertrauenstopologie dürfen je
   Modus unterschiedlich sein.
5. Kein externer Identity-Provider und kein Cloud-Dienst sind erforderlich; ein Ausfall des
   Remote-Modus betrifft den lokalen Betrieb nie.

## 6. Faktorvergleich

Vergleich vor jeder Bibliothekswahl, wie #278 es verlangt. Alle Plattformzeilen sind
`Unverified/External`, bis Folgepunkt 3 native Nachweise sammelt.

| Faktor | Phishing-Resistenz | Offline nutzbar | Speicherung | Wiederherstellungsaufwand | Replay | Bewertung |
|---|---|---|---|---|---|---|
| WebAuthn/FIDO2-Passkey mit User Verification | Stark (Origin-/RP-Bindung) | Ja (Roaming/USB; Plattform-Authenticatoren variieren) | Sicherbar (`BE=1`, kann synchronisiert sein; `BS=1` = derzeit gesichert) oder gerätegebunden (`BE=0`); ein synchronisierter Passkey ist **kein** Nachweis der Freigabe auf einem bestimmten Gerät | Mittel: mehrere registrierte Faktoren nötig | Assertion über den Challenge-Digest; einmalig über Nonce | **Bevorzugt** für interaktives Step-up |
| Hardware-Security-Key (gerätegebundenes FIDO2) | Stark | Ja, mit angeschlossenem Schlüssel | Gerätegebunden | Verlust = Wiederherstellungspfad der Einschreibung | Wie oben | Bevorzugt, wo ein synchronisierter Passkey unzulässig ist |
| Offline-TOTP (optional) | Schwach (geteiltes Secret, phishbar) | Ja | Geteiltes Secret bei Verifizierer und Authenticator | Secret-Material muss sorgfältig gelagert/hinterlegt werden | Code ist nur an ein Zeitfenster gebunden; akzeptabel nur mit verifiziererseitiger Pending-Challenge-Verknüpfung (§7) | Optionale zweite Stufe, **nur P2P** (§5.3); nie alleinige Freigabe für Hochrisiko-Operationen |
| SMS-OTP | — | — | — | — | — | **Ausgeschlossen** (SS7/SIM-Swap, Phishing, Kosten) |

Plattform-Evidenzlücken für Folgepunkt 3, jeweils `Unverified/External`:

- Das native Windows-WebAuthn nimmt vom Aufrufer geliefertes `clientDataJSON` an; es existiert
  keine dokumentierte Plattform-Bindung zwischen Origin/RP-ID und der Identität der aufrufenden
  Anwendung. Das schwächt die Origin-Bindung eines Desktop-Clients und muss nativ neu geprüft
  werden.
- Der Linux-HID-Zugriff auf Security-Keys hängt von udev-Regeln und Geräteberechtigungen ab; ein
  Pfad ohne Adminrechte ist nicht über alle Distributionen hinweg gegeben.
- Das Debian-Paket nutzt bereits `sudo`/`CAP_IPC_LOCK` (SPEC-Vermerk v2.22); jeder
  Authenticator-Helfer darf dieses Berechtigungsmodell nicht erweitern.
- Landlock-/seccomp-Profile können Geräte-, Broker- (z. B. `libfido2`-Daemons) oder
  Socket-Zugriff für sandboxede Prozesse blockieren
  ([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) Zeile 149).
- MSRV 1.88 ([Cargo.toml](../../../Cargo.toml) Zeile 5) begrenzt Kandidaten-Crates.
- Lizenzen müssen die [deny.toml](../../../deny.toml)-Allowlist passieren (kein GPL/AGPL).

**Dieses ADR fügt keine Abhängigkeit hinzu.** Eine Suche im `Cargo.lock`-/Vendor-Bestand des
Basis-Commits zeigt keine WebAuthn-/FIDO2- oder TOTP-Crate; die Bibliothekswahl wird auf
Folgepunkt 3 nach der #89-Plattformreview vertagt. Rust-/Windows-/Linux-Unterstützung und die
`#![forbid(unsafe_code)]`-Auswirkungen jedes Kandidaten (ein FFI-basiertes `libfido2` bräuchte
ein isoliertes, begründetes Modul gemäß SPEC §3.1) müssen vor der Wahl dokumentiert werden.

## 7. Aktionsgebundener Step-up-Challenge-Vertrag

`Proposed` (Vertragsentwurf), außer wo als Standardgrenze markiert.

### 7.1 Challenge-Felder

Eine Step-up-Challenge bindet **die exakte Operation, das Gerät, die Sitzung, das Ziel und die
Gültigkeit**. Feldliste in Prosa mit leichtgewichtiger Pseudostruktur (kein Drahtformat wird hier
definiert; #98 besitzt den Encoding-Umschlag):

```text
challenge := version || domain_tag || operation_id || params_digest ||
             target_id || device_id || session_id || verifier_id ||
             policy_version || verifier_nonce(32) || issued_at || expires_at
```

- `version`: Vertragsversion der Challenge selbst.
- `domain_tag`: ASCII-Domänentrennung (Muster: `PQKeep/mfa/stepup/v1\0`, folgt der
  `PQKeep/…`-Konvention von `SIG_CONTEXT`).
- `operation_id`: die logische Operation, die freigegeben wird (z. B. `pairing.confirm`,
  `key.export`, `vault.share`, `recovery.start`, `sync.pull`).
- `params_digest`: kanonischer Digest (SHA3-256) über die Operationsparameter, sodass die
  Freigabe exakte Bytes deckt, keine Beschreibung.
- `target_id`: das konkrete Ziel (Gerät, Schlüssel, Archiv) der Operation.
- `device_id` / `session_id`: anfragendes Gerät und Sitzung innerhalb der Topologie aus §5.
- `verifier_id`: die prüfende Partei (Peer oder Server), die die Assurance konsumiert.
- `policy_version`: die Assurance-/Richtliniengeneration, unter der die Freigabe beantragt wird.
- `verifier_nonce`: 256-Bit-verifiziererseitige Nonce; das grundlegende Einmalnutzungs-Token.
- `issued_at` / `expires_at`: Gültigkeitsfenster.

### 7.2 Kodierung

`Proposed`: längenpräfixierte, kanonische, domänenseparierte Binärkodierung mit expliziten
Längen und fester Feldreihenfolge — nach den bestehenden Mustern von
[src/sign/format.rs](../../../src/sign/format.rs) (`message()`, Zeilen 85–98, und `push()`,
Zeilen 177–180) und dem v2-Header-Layout
([V2_DRAFT.md](../../../docs/en/reference/V2_DRAFT.md) Zeilen 56–71, sortierte IDs, explizite
Längen). **JSON wird bewusst nicht** für alles verwendet, was gehasht oder signiert wird, da JSON
mehrdeutig formatierbar ist (gleiche Begründung wie beim Signaturformat,
[format.rs](../../../src/sign/format.rs) Zeilen 1–7). Der `params_digest` wird über eine
kanonische Kodierung der Parameter berechnet, nie über eine JSON-Darstellung.

### 7.3 Verifizierer-Regeln

Alle `Proposed`; der letzte Punkt ist eine verifizierte Lücke.

1. **Einmalnutzung** von `verifier_nonce`, atomar unter Nebenläufigkeit (Speicherdesign ist
   Umfang von Folgepunkt 2; Abnahmefälle MFA-A03/A04).
2. **Exakter Vergleich** jedes gebundenen Felds gegen die schwebende Operation; jede Abweichung
   ist eine Ablehnung mit dem zugehörigen Code (MFA-A11–A15).
3. **Ablaufprüfung** mit monotoner Uhr, wo die Plattform es erlaubt; Wanduhrzeit ist eine Angabe,
   kein vertrauenswürdiger Nachweis (gleiche Haltung wie bei Signaturzeitstempeln,
   [format.rs](../../../src/sign/format.rs) Zeilen 46–50). Uhrdrift-Verhalten wird getestet
   (MFA-A07/A08).
4. **Abbruch** invalidiert die Nonce sofort und unwiderruflich (MFA-A16).
5. **Fail-closed:** jeder Parse-, Zustandsspeicher-, Uhr- oder Ressourcenfehler lehnt die
   Operation ab; es gibt keinen schwächeren Rückfall (SPEC §8a Fail-closed-Regel; MFA-A18).
6. **TOTP-Einmalnutzung über Challenges hinweg:** ein akzeptierter TOTP-Code (sein Zeitschritt)
   wird je Faktor genau einmal verbraucht, atomar und über alle schwebenden Challenges; eine
   zweite Vorlage im selben Fenster ist `replayed`, auch für eine andere Challenge (RFC 6238
   §5.2; MFA-A23).

### 7.4 Standardgrenzen und Lücken

- Eine WebAuthn-Assertion über den Challenge-Digest bindet **Bytes**; sie beweist nicht für sich
  die informierte menschliche Freigabe dessen, was die Bytes bedeuten (Standardgrenze von
  WebAuthn). Gegen einen kompromittierten Client oder eine bösartige Relying Party ist die
  Anzeige der Operationsdetails auf einer vertrauenswürdigen Oberfläche („protected display“)
  eine zusätzliche, in Folgepunkt 3 geforderte Kontrolle mit dokumentiertem Restrisiko
  (MFA-T03).
- Ein TOTP-Code ist nur eine verifiziererseitige Verknüpfung mit einer schwebenden Challenge in
  einem Zeitfenster. Er ist **keine Signatur über die Operation**. TOTP allein darf niemals
  Hochrisiko-Operationen oder beliebige Operationen freigeben (MFA-A05, Richtlinienmatrix §9).
- **Offline-Verifizierer-Lücke (`Verified`):** lokaler Replay-Zustand braucht dauerhaften
  Anti-Rollback-Speicher, und ein solches Primitiv existiert heute nicht (§2, der Guard ist
  speicherintern, [guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs) Zeilen 46–50). Bis ein Folgepunkt diesen
  Speicher liefert und nativ nachweist, gelten Einmalnutzungsgarantien nur für einen **laufenden
  Verifiziererprozess**, nicht über Neustarts oder Uhr-Rollback hinweg. Keine
  Offline-Einmalnutzung wird behauptet.

## 8. Fähigkeiten, Ablehnungssemantik, kein Downgrade

`Proposed`.

- **Versionierte Fähigkeitsanzeige:** Verifizierer zeigen unterstützte Vertragsversionen,
  Faktortypen und Assurance-Stufen an. Peers verhandeln vor der Einschreibung und, wo der Modus
  es erlaubt, vor jedem Step-up.
- **Feste Ablehnungsmenge** (generisch, eingabefrei, wie die bestehenden API-Fehlercodes
  ([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) Zeilen 119–135)): `unsupported`,
  `insufficient_assurance`, `expired`, `replayed`, `revoked`, `cancelled`, `busy`, `malformed`.
- **Kein Downgrade:** Verhandlung senkt nie die richtliniengeforderte Assurance. Eine unbekannte
  Version, Fähigkeit oder ein unbekannter Faktortyp führt zur Ablehnung (`unsupported`), nie zu
  einem Rückfall auf einen schwächeren Pfad (SPEC §8a; MFA-A19).
- **Migrations-/Rollback-Regeln:** keine Änderung an `.pqkf` oder `*.key.json`; reservierte
  Zugangstypen 3/4 bleiben für #89-Schlüsselzugriff reserviert
  ([slot_v2.rs](../../../src/files/slot_v2.rs) Zeilen 1–8); jede künftige Formatänderung braucht
  ein eigenes ADR; jede MFA-Funktion kann deaktiviert werden, ohne Benutzer aus bestehenden
  Archiven auszusperren.

## 9. Richtlinienmatrix

`Proposed`; die Durchsetzung liegt bei #212. Assurance-Stufen: `L1` = gültige Sitzung auf einem
eingeschriebenen Gerät; `L2` = Benutzerverifikation an einem eingeschriebenen Faktor; `L3` =
hardwaregebundene Benutzerverifikation (Security-Key oder gerätegebundener Passkey). L3 braucht **sowohl** `BE=0`
**als auch** eine geprüfte Attestierung: die Attestierungsaussage führt zu einer vertrauenswürdigen
Wurzel, und das Authenticator-Modell (AAGUID) steht auf einer Hardware-Zulassungsliste. `BE=0`
allein zeigt nur ein Einzelgeräte-Credential, keinen Hardwareschutz (ein Software-Authenticator
kann es erzeugen); ohne prüfbare Attestierung zählt ein Credential daher höchstens als L2; ein
Credential mit `BE=1` zählt nie als L3, unabhängig vom aktuellen `BS`. Ob die Plattformen nutzbare
Attestierung liefern, ist bis Folgepunkt 3 `Unverified/External` (MFA-A26). Zwei enge Stufen gibt
es nur für Einrichtung und Wiederherstellung: `B` = gültiges Einmal-Einschreibungstoken, vorgelegt von einem noch nicht eingeschriebenen Gerät (§10) und
`R` = gültiger Offline-Wiederherstellungscode (§10); beide erfüllen keine andere Zeile.

| Operation | Erforderliche Assurance | Step-up | Erlaubte Faktoren | Ablaufklasse | Modi | Durchsetzung |
|---|---|---|---|---|---|---|
| Pairing eines neuen Geräts | L3 | Ja | Security-Key / gerätegebundener Passkey | Kurz (Minuten) | P2P, C/S | #212 (Pairing-Ablauf: #214) |
| Vertrauensänderungen (Pinnen, Widerruf von Kontakten) | L2 | Ja | Passkey/Security-Key | Kurz | P2P, C/S | #212 (Vertrauen: #105–#107) |
| Schlüsselexport | L3 | Ja | Security-Key / gerätegebundener Passkey; TOTP ausgeschlossen | Sehr kurz | P2P, C/S | #212 |
| Archivfreigabe (Vault sharing) | L3 | Ja | Wie Schlüsselexport | Sehr kurz | P2P, C/S | #212 |
| Wiederherstellungsstart / Faktor-Neueinschreibung | L2, oder R wenn kein Faktor mehr da ist; dazu Zustimmung + Rate-Limit + Abkühlphase | Ja | Jeder eingeschriebene oder ein Offline-Wiederherstellungscode; nie stiller Bypass | Mittel | P2P, C/S | #212 (Wiederherstellung: §10) |
| Faktor-Einschreibung / -Widerruf | L2; erster Faktor in C/S: B | Ja | Passkey/Security-Key (TOTP nur in P2P) | Kurz | P2P, C/S | #212 |
| Routine-Hintergrundsynchronisation | L1 | Nein | Sitzungs-Berechtigung | Lang, erneuerbar | P2P, C/S | #212 |
| Unbeaufsichtigte Dienste | Schmale, nicht-interaktive Berechtigung | Nein | Widerrufbare beschränkte Berechtigung, mit Ablauf | Begrenzt | C/S (und P2P-Daemons) | #212 |

**Unbeaufsichtigte Dienstberechtigungen (`Proposed`):** eng auf eine feste Operationsmenge
beschränkt, ablaufend, widerrufbar, nicht-interaktiv und **nie** mit dauerhaften
Voll-Vault-Privilegien; sie können nie Step-up-Operationen freigeben. Dies spiegelt die
bestehende Haltung, dass das gemeinsame API-Token Transportzugang ist, keine Benutzeridentität
(§2).

## 10. Wiederherstellung

`Proposed`.

- Mehrere registrierte Faktoren werden empfohlen; die Richtlinienmatrix (§9) markiert
  Faktor-Einschreibung/-Widerruf als Step-up-Operationen.
- **Erster Faktor im Client/Server-Modus (`B`):** Der Betreiber stellt außerhalb der App ein
  Einmal-Einschreibungstoken aus (an das Benutzerkonto gebunden, kurzlebig, einmalig). Ein neuer
  Benutzer hat noch kein eingeschriebenes Gerät und damit keine `L1`-Sitzung; die Vorlage des
  Tokens öffnet daher eine **Einrichtungssitzung**, gebunden an das vorlegende Gerät, die genau
  eine Operation erlaubt: die Einschreibung des ersten Faktors, die zugleich dieses Gerät
  registriert. Sonst ist in dieser Sitzung nichts möglich; sobald ein Faktor existiert, ist das
  Token ungültig und jede weitere Einschreibung braucht `L2` (MFA-A24). Die P2P-Einschreibung bleibt beim Pairing-Ablauf (#214).
- **Offline-Wiederherstellungscodes (`R`):** werden bei der Einschreibung erzeugt und dem Benutzer
  einmal angezeigt; er bewahrt sie außerhalb jedes Servers auf. Der Verifizierer speichert nur
  einen gesalzenen langsamen Hash (Argon2id), nie den Code. Ein gültiger Code wird bei Nutzung
  verbraucht und erlaubt **nur** `recovery.start`: einen Ersatzfaktor einschreiben und die alten
  widerrufen, mit Zustimmung, Rate-Limit, Abkühlphase und Out-of-Band-Benachrichtigung. Er erfüllt
  keine andere Operation (MFA-A20).
- Widerruf und Neueinschreibung erfordern ausdrückliche Benutzerzustimmung, sind ratenbegrenzt
  und nutzen als vorgeschlagene Option eine Abkühlphase mit Out-of-Band-Benachrichtigung.
- **Kein stiller Bypass:** jeder Wiederherstellungspfad ist eine explizite, protokollierte,
  prüfbare Operation (secret-freie Audit-Ereignisse, konsumiert von #212). Ein generischer
  TOTP-Code oder eine Sitzung allein schließt die Wiederherstellung nie ab.
- **MFA-Wiederherstellung stellt niemals Vault-Schlüssel wieder her.** Die „Keine
  Hintertür“-Aussage aus [KEY_MANAGEMENT.md](../../../docs/en/user/KEY_MANAGEMENT.md) bleibt
  wahr: verlorene Authenticatoren können den Zugang zu Remote-*Operationen* kosten, entsperren
  aber nie Archive.

## 11. Geheimnisse und Metadaten

`Proposed`; Verstöße wären `Verified`-Lücken.

- MFA-/Identitätsmetadaten und Faktorgeheimnisse werden getrennt von
  Inhaltsverschlüsselungsschlüsseln gespeichert und übertragen; nichts im MFA-Stack berührt
  `.pqkf`-/`*.key.json`-Bytes (§8).
- Keine Faktorgeheimnisse in Logs, CLI-Argumenten, Umgebungsvariablen, Audit-Einträgen oder auf
  einem Remote-Server (erweitert SPEC §3.1 „kein Logging von Geheimnissen“ und die
  Kein-argv/env-Regel aus SPEC §3.3).
- Faktorgeheimnisse und Wiederherstellungsmaterial nutzen `SecretBytes`-artigen gesperrten
  Speicher; „gesperrt oder Fehler“ gilt (SPEC-Vermerk v2.19;
  [LOCKED_SECRETS.md](../../../docs/en/security/LOCKED_SECRETS.md)).
- Audit-Ereignisse sind secret-frei und werden von #212 konsumiert; sie erfassen Operations-IDs,
  Ablehnungscodes und Assurance-Stufen, nie Challenge-Bytes, Codes oder biometrische Daten.

## 12. Bedrohungsmodell

Grenzen folgen [THREAT_MODEL.md](../../../docs/en/reference/THREAT_MODEL.md): ein vollständig
kompromittierter Host bleibt außerhalb des Umfangs; ein kompromittierter *Client auf einem sonst
intakten Host* ist als Restrisiko im Umfang. Alle Gegenmaßnahmen `Proposed`; Restrisiko je
Eintrag angegeben.

| ID | Bedrohung | Gegenmaßnahme (vorgeschlagen) | Restrisiko | Tests |
|---|---|---|---|---|
| MFA-T01 | Bösartiger Server (C/S-Verifizierer) erfindet Freigaben oder sammelt Faktordaten | Server hält nie Faktorgeheimnisse (§5.3); wo ein Client oder Peer eine Freigabe verbraucht, prüft er die Assertion des Authenticators über die Challenge selbst gegen das registrierte öffentliche Credential, statt einer serversignierten Assurance zu vertrauen (MFA-A25) | **MFA schützt nicht vor einem bösartigen Server bei Operationen, die er selbst ausführt**: er hält seinen eigenen Signaturschlüssel und kann Assurance ohne Faktorfreigabe signieren. Außerdem kann er Dienst verweigern oder innerhalb seines Zustandsfensters wiedereinspielen | MFA-A03/A04, A10, A25 |
| MFA-T02 | Phishing / Weiterleitung der Challenge an einen anderen Origin oder ein anderes Gerät | Origin-/RP-Bindung der Passkeys; Challenge bindet Gerät, Sitzung, Ziel, Params-Digest (§7.1) | TOTP ist phishbar; native Windows-WebAuthn-Origin-Bindung unbelegt (§6) | MFA-A06, A12–A15 |
| MFA-T03 | Kompromittierter Client / Anzeige-Substitution: Benutzer gibt Operation B frei, während der Client A anfordert | Protected-Display-Anforderung am Authenticator; Params-Digest bindet exakte Bytes; Ablehnung bei Abweichung | Einfaches WebAuthn beweist keine informierte Freigabe (§7.4); Malware auf dem Host bleibt außerhalb des Umfangs | MFA-A13, A15 |
| MFA-T04 | Verlorenes Telefon / Synchronisierter Passkey breitet sich aus (BE-Berechtigung taucht auf anderen Geräten auf) | Gerätegebundene Faktoren für L3-Zeilen bevorzugen (§9); Richtlinie darf Hardware-Assurance für Hochrisiko verlangen | Synchronisierter Passkey nutzbar, wo immer sein Sync-Ziel kompromittiert ist | MFA-A05, A09 |
| MFA-T05 | Gestohlenes Gerät / gestohlener Faktor | Benutzerverifikation am Faktor; Widerruf über Wiederherstellungspfad; Sitzungsbindung | Offline-Fenster, bis sich der Widerruf ausbreitet | MFA-A05, A17 |
| MFA-T06 | Uhrdrift zwischen Aussteller und Verifizierer | Monotone Uhr für Ablauf, wo möglich; begrenztes Skew-Fenster; Ablehnung `expired` außerhalb des Fensters | Wanduhr-Abhängigkeit bleibt für langlebige Berechtigungen | MFA-A07, A08 |
| MFA-T07 | Rollback des Verifizierer-Zustands (altes Snapshot wiederherstellen, um verbrauchte Noncen zu beleben) | Bedarf dauerhaftem Anti-Rollback-Speicher — **offene Lücke** (§7.4); bis ein Folgepunkt landet als unerfüllt dokumentiert | Replay über wiederhergestellten Zustand ist heute möglich | MFA-A03, A18 |
| MFA-T08 | Replay / gleichzeitiges Replay einer gültigen Challenge | Atomare Einmalnutzung der Nonce; exakter Vergleich aller gebundenen Felder | Neustart-Fenster gemäß MFA-T07 | MFA-A03, A04 |
| MFA-T09 | Downgrade auf schwächeren Faktor oder ältere Vertragsversion | Fähigkeitsverhandlung ohne Downgrade; unbekannt = `unsupported`-Ablehnung | keines innerhalb des Vertrags | MFA-A19 |
| MFA-T10 | DoS / Sperr-Missbrauch (z. B. gemeinsame Adresssperre hinter einem Reverse Proxy) | Generische Ablehnungen; begrenzter Zustand; dokumentierter Proxy-Hinweis ([middleware.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/middleware.rs) Zeilen 1–9) | Angreifer kann eine gemeinsame Egress-Adresse sperren | MFA-A18 |
| MFA-T11 | Malformed Challenge-/Assurance-Eingabe | Striktes Parsen, Längengrenzen, `malformed`-Ablehnung, Fail-closed | keines | MFA-A18 |
| MFA-T12 | Metadaten-Abfluss über MFA-Einträge | Secret-freies Audit; Faktormetadaten getrennt von Archivmetadaten (§11) | Einschreibungstopologie ist für Peers sichtbar (wie im Umfang von #105–#107) | MFA-A21 |

## 13. Positiv-/Negativ-Testmatrix

Alle Fälle `Proposed` mit stabilen issue-lokalen IDs nach dem Acceptance-ID-Modell von
[REKEY_DESIGN.md](../../../docs/en/security/REKEY_DESIGN.md) (RKEY-001…). Teststufen:
`mock unit`, `property`, `bounded fuzz` (mit Orakel), `race` (deterministischer Checkpoint, nur
thread-scoped Test-Hooks, keine produktiven Fehlersteuerungen — Muster aus
[FILE_IO_RACES.md](../../../docs/en/security/FILE_IO_RACES.md) Abschnitt „Tests“ und
[FAULT_RECOVERY.md](../../../docs/en/security/FAULT_RECOVERY.md)). Fälle wandern nur mit echten
„can-fail“-Nachweisen in die
[ATTACK_TEST_MATRIX.md](../../../docs/en/security/ATTACK_TEST_MATRIX.md) (Schema 2).

| ID | Fall | Erwartete Ablehnung/Ergebnis | Stufe | Owner |
|---|---|---|---|---|
| MFA-A01 | Gültige Freigabe der exakt schwebenden Operation | Freigabe, Assurance erfasst | mock unit | FU 2 |
| MFA-A02 | Assurance an Challenge-Digest gebunden; geändertes Byte lehnt ab | `malformed` | mock unit | FU 2 |
| MFA-A03 | Sequenzielles Replay einer verbrauchten Nonce | `replayed` | mock unit | FU 2 |
| MFA-A04 | Gleichzeitiges Replay (zwei Prüfungen rasen um eine Nonce) | genau eine Freigabe, andere `replayed` | race | FU 2 |
| MFA-A05 | Nur-TOTP-Freigabeversuch einer Hochrisiko-Operation | `insufficient_assurance` | mock unit | FU 4 |
| MFA-A06 | Phishing: falsche RP-ID / Origin / Domain-Tag | `unsupported` | mock unit | FU 3 |
| MFA-A07 | Uhrdrift innerhalb des Skew-Fensters | Freigabe | mock unit | FU 2 |
| MFA-A08 | Uhrdrift außerhalb des Skew-Fensters | `expired` | mock unit | FU 2 |
| MFA-A09 | Geräteübergreifende Substitution (Assurance eines anderen eingeschriebenen Geräts) | `malformed` | mock unit | FU 2 |
| MFA-A10 | Sitzungsübergreifende Substitution | `malformed` | mock unit | FU 2 |
| MFA-A11 | Operationsübergreifende Substitution (Freigabe für andere Operation wiederverwendet) | `malformed` | mock unit | FU 2 |
| MFA-A12 | Zielübergreifende Substitution | `malformed` | mock unit | FU 2 |
| MFA-A13 | Params-Digest-Abweichung (Operationsparameter differieren) | `malformed` | property | FU 2 |
| MFA-A14 | Abgelaufene Challenge | `expired` | mock unit | FU 2 |
| MFA-A15 | Signer-/Verifizierer-Identitätsabweichung | `malformed` | mock unit | FU 2 |
| MFA-A16 | Abbruch invalidiert die schwebende Nonce | `cancelled` | mock unit | FU 2 |
| MFA-A17 | Faktor vor/während schwebender Challenge widerrufen | `revoked` | mock unit | FU 6 |
| MFA-A18 | Fail-closed bei Speicher-/Uhr-/Ressourcenfehler; Malformed-Input-Fuzz | `busy`/`malformed`, keine Freigabe | mock unit + bounded fuzz | FU 2 |
| MFA-A19 | Downgrade-Versuch (ältere Vertragsversion / schwächerer Faktor) | `unsupported`, kein Rückfall | mock unit | FU 2 |
| MFA-A20 | Wiederherstellungsstart mit einem Offline-Wiederherstellungscode (`R`) innerhalb des Rate-Limits; Wiederverwendung, Nutzung für andere Operationen und weitere Versuche abgelehnt | Wiederherstellungsstart; `replayed` / `insufficient_assurance` / Rate-Limit-Ablehnung | mock unit | FU 6 |
| MFA-A21 | Audit-Ereignisse enthalten keine Geheimnisse (Property über alle Ereignisse) | halten | property | FU 5 |
| MFA-A22 | Lokaler Archivzugriff unberührt bei deaktivierten MFA-Funktionen | halten | native (Linux+Windows) | FU 2 |
| MFA-A23 | Derselbe gültige TOTP-Code für zwei schwebende Challenges im selben Fenster (auch gleichzeitig) | genau eine Freigabe, die andere `replayed` | race | FU 4 |
| MFA-A24 | C/S-Einschreibungstoken: erster Faktor von einem neuen Gerät eingeschrieben; jede andere Operation in der Einrichtungssitzung, Wiederverwendung, Ablauf oder Nutzung nach vorhandenem Faktor | erste Einschreibung; danach `insufficient_assurance` / `replayed` / `expired` | mock unit | FU 2 |
| MFA-A26 | `BE=0`-Credential ohne prüfbare Hardware-Attestierung (oder AAGUID nicht zugelassen) für eine L3-Operation | `insufficient_assurance` | mock unit | FU 3 |
| MFA-A25 | Serversignierte Assurance ohne passende Authenticator-Assertion, verbraucht von Client/Peer | `malformed`, keine Freigabe | mock unit | FU 5 |

## 14. Folgeplan

Folgepunkte 2–6 aus #278, als unabhängig prüfbare kleine PRs (Modell von
[SECRET_LIFETIME_REMEDIATION.md](../../../docs/en/security/SECRET_LIFETIME_REMEDIATION.md)). Jeder
braucht eine separate Owner-Freigabe gemäß `CLAUDE.md` im Root (Plan vor Code); Folgepunkte, die
P2P-, Remote- oder GUI-Verhalten ermöglichen, brauchen zusätzlich eine SPEC-Änderung. Folgepunkt 1
ist dieses ADR.

| # | Umfang | Tore | Abnahme | Vorgeschlagenes Feature-Flag (standardmäßig aus) | Evidenzbedarf |
|---|---|---|---|---|---|
| 2 | Transportneutrale Auth-Faktor-/Assurance-Schnittstelle, Challenge-/Verifizierer-Zustandsmaschine, **nur Mock**-Implementierungen, kein Remote-Listener | #98 (Vertragsstil), Owner-Freigabe | MFA-A01–A04, A07–A19, A22, A24 bestehen in Mock-Tests | `mfa-core` | Linux+Windows-CI; Sandbox-Nachzeichnung (keine neuen Sockets) |
| 3 | Passkey/FIDO2-Machbarkeit + isolierte Opt-in-Umsetzung | **#89** (Plattformreview), Owner-Freigabe; SPEC-Änderung | MFA-A06, A09, A12, A26; Plattformmatrix aus §6 nativ aufgelöst | `mfa-passkey` | Native Windows- (WebAuthn-Origin-Bindung) und Linux- (udev/HID, Sandbox) Nachweise; Abhängigkeits- und Lizenzreview; Security-Review + externes Review des letzten Commits (SPEC §5a, §8a) |
| 4 | Optionale TOTP-Einschreibung/-Prüfung + Wiederherstellungsmaterial | Owner-Freigabe; SPEC-Änderung | MFA-A05, A07, A08, A20, A23 | `mfa-totp` | Anti-Bruteforce-Rate-Limit-Tests; Nachweis gesperrten Speichers |
| 5 | Aktionsgebundenes Step-up integriert mit #212-Autorisierung | **#212**, Owner-Freigabe; SPEC-Änderung | MFA-A01, A11–A13, A16, A21, A25 in Richtlinienentscheidungen verdrahtet | `mfa-stepup` | #212-Richtlinienkonsum-Tests; secret-freie Audit-Property-Tests |
| 6 | Offline-Wiederherstellung, Faktorwiderruf, Geräteverlust-Negativtests | #212 (Audit), Owner-Freigabe; SPEC-Änderung | MFA-A17, A20 | `mfa-recovery` | Widerrufs-Ausbreitung, Rate-Limit- und Abkühlphasen-Tests; native Nachweise auf beiden Plattformen |

Rollback-Pfad für jeden Folgepunkt: die Funktion ist unabhängig deaktivierbar
(Standard-aus-Flag), entfernt keine Daten und sperrt Benutzer nie aus bestehenden Archiven aus;
die optionalen Remote-Modi lassen sich abschalten, ohne den lokalen Betrieb zu beeinträchtigen.

## 15. Grenzen und Nicht-Behauptungen

- **Es existiert keine Umsetzung.** Nichts in diesem ADR autorisiert Code, Ports, Listener oder
  Abhängigkeiten.
- **Es wurden keine Plattformnachweise gesammelt.** Alle Plattformzeilen aus §6 sind
  `Unverified/External`.
- **Es existiert keine Offline-Einmalnutzungsgarantie.** Der Replay-Zustand des Verifizierers ist
  nur prozesslebenslang (§7.4); dauerhafter Anti-Rollback-Speicher ist eine offene Voraussetzung.
- **Einfaches WebAuthn liefert keine Garantie informierter Freigabe.** Eine Assertion beweist den
  Besitz einer gebundenen Berechtigung über gebundene Bytes, nicht dass ein Mensch die Operation
  verstanden hat (§7.4).
- Die Faktordatei (#39), das API-Bearer-Token, Absendersignaturen und Kontaktvertrauen
  (#105–#107) sind **keine** Benutzer-MFA oder Gerätevertrauen und werden hier nicht neu
  definiert.
- Dieses ADR korrigiert bewusst nicht die Dokumentationshinweise aus §2 (letzte Aufzählung).

## 16. Referenzen

- Issues: #278 (dieses), #39, #89, #98, #103 (+ #129, #137, #147–#150), #104/#210 → #214,
  #105–#107, #211, #212, #277.
- Spezifikationen und Entwürfe: [SPEC.md](../../../docs/en/reference/SPEC.md),
  [THREAT_MODEL.md](../../../docs/en/reference/THREAT_MODEL.md),
  [V2_DRAFT.md](../../../docs/en/reference/V2_DRAFT.md),
  [API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md),
  [KEY_MANAGEMENT.md](../../../docs/en/user/KEY_MANAGEMENT.md).
- Sicherheits-Vorbilder: [REKEY_DESIGN.md](../../../docs/en/security/REKEY_DESIGN.md),
  [SECRET_PROCESS_CAPABILITY_ADR.md](../../../docs/en/security/SECRET_PROCESS_CAPABILITY_ADR.md),
  [SECRET_LIFETIME_TESTS.md](../../../docs/en/security/SECRET_LIFETIME_TESTS.md),
  [SECRET_LIFETIME_REMEDIATION.md](../../../docs/en/security/SECRET_LIFETIME_REMEDIATION.md),
  [FILE_IO_RACES.md](../../../docs/en/security/FILE_IO_RACES.md),
  [FAULT_RECOVERY.md](../../../docs/en/security/FAULT_RECOVERY.md),
  [ATTACK_TEST_MATRIX.md](../../../docs/en/security/ATTACK_TEST_MATRIX.md),
  [LOCKED_SECRETS.md](../../../docs/en/security/LOCKED_SECRETS.md).
- Quellnachweise: [token.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/token.rs),
  [middleware.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/middleware.rs), [guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs),
  [mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) (api), [serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs),
  [factor.rs](../../../src/crypto/factor.rs), [slot_v2.rs](../../../src/files/slot_v2.rs),
  [format.rs](../../../src/sign/format.rs) (sign),
  [files_replay.rs](../../../tests/files_replay.rs), [Cargo.toml](../../../Cargo.toml),
  [deny.toml](../../../deny.toml), [ARCHITECTURE.md](../../../ARCHITECTURE.md).