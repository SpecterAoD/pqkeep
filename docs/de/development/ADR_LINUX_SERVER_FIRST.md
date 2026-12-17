# ADR: Linux-Server zuerst

[English](../../en/development/ADR_LINUX_SERVER_FIRST.md) | **Deutsch**

Status: **angenommen** (Entscheidung Maintainer, 17.12.2026) · Issues: #474, #475, #476, #477 · Ersetzt
das Gleichheitsziel für Windows aus #404 und die Regel „Windows gleichwertig“ in SPEC §8a.

## Ausgangslage

Bis `v0.1.0-beta.9` zielte PQKeep auf Linux und Windows mit gleichem Schutz, dazu auf Desktop-Nutzung
(Terminal-Menü, Kontextmenü im Dateimanager, grafische Dialoge, `pqkeepw`). Der Großteil der Arbeit seit
Ende November ging in den Windows-Gleichstand (#338, #412, #129, #465, #149) und Desktop-Funktionen;
der verbleibende Windows-Punkt (#130, eine Prozess-Sandbox wie Landlock/seccomp) bräuchte eine eigene
Broker-Architektur. Eine Analyse des Repositorys und vorhandener Werkzeuge (age, GnuPG/OpenPGP,
OpenSSL, rustls, restic/Borg) ergab:

- Die besondere Stärke von PQKeep ist die tiefe, geprüfte Speicher- und Prozesshärtung. Sie zählt auf
  Servern am meisten und ist unter Linux weitgehend erreicht.
- Für den Einsatz in Infrastruktur fehlt nicht Windows, sondern das Hybridverfahren (klassisch +
  ML-KEM), das age, OpenSSL, rustls und OpenPGP (RFC 9980) inzwischen nutzen und das BSI empfiehlt.
- Ein echter Beitrag ist eine einbettbare Bibliothek, keine Desktop-Anwendung.

## Entscheidung

1. **Linux-Server zuerst.** Unterstützt: nur Linux x86_64 und aarch64. Alle anderen Ziele, **auch
   Windows**, verweigern den Bau mit klarer Meldung (`compile_error!`, getestet).
2. **Windows und Desktop sind bis nach 1.0.0 eingefroren** und werden aus `main` entfernt:
   Windows-Unterstützung, Dateimanager-Integration, grafische Dialoge, `pqkeepw`, Startassistent und
   interaktives Terminal-Menü. Schnittstelle bleiben Befehle, `--batch`, Passphrase-Dateien und JSON.
3. **Nichts geht verloren.** Der vollständige Stand vor dem Entfernen bleibt im Branch
   `archive/windows-desktop` und im signierten Tag `archive-windows-desktop-2026-12`. Die Issues sind als
   „not planned“ mit Label `status:frozen` im Meilenstein „Frozen until after 1.0 – Windows & Desktop“
   geschlossen (Suche `is:closed label:status:frozen`) und werden bei der Wiederaufnahme wieder geöffnet.
4. **Richtung für die nächsten Meilensteine:** Hybridverfahren ist Pflicht (#56); nur TLS 1.3 mit
   hybridem Schlüsselaustausch; maximale Härtung inklusive verschlüsseltem Speicher mit bewährten
   Mitteln (`memfd_secret` #480, Key Shielding #481); Interoperabilität mit age (#478) und OpenPGP
   (#479); auf bewährte Implementierungen setzen (age, OpenSSL, OpenPGP, rustls) statt zu erfinden;
   PQKeep ist Ergänzung, keine Konkurrenz.
5. **CI:** keine Windows-Jobs. Eingefrorener Code wird auf `main` weder gebaut noch getestet.

## Was das Archiv enthält

| Bereich | Inhalt zum Zeitpunkt des Archivierens |
|---|---|
| Windows-Plattform-Crate | private Dateien und Ordner mit geschützter ACL (#412), ACL-Prüfung beim Lesen geheimer Dateien (#129), Eigentümerprüfung für Reste (#465), Einschränkung des Prozess-/Thread-Zugriffs (#149 Teil 1, #473), Umbenennen/Löschen über Handles (#338), gesperrter Geheimstack (Fiber) und -heap, Sperrkontingent (#457), WER-NOHEAP, Konsoleneingabe |
| Windows-CLI | PowerShell-Dialoge, Explorer-Kontextmenü (HKCU), „Senden an“, Vervollständigung für PowerShell |
| Desktop (Linux und Windows) | Terminal-Menü, Assistent, Kontextmenü für Nautilus/Nemo/Dolphin/Thunar, zenity/kdialog-Dialoge, Starter `pqkeepw` |
| CI/Release | Windows-Testmatrix, `windows-repro.yml`, Windows-Release-Archive, Plan zur Code-Signierung (#88) |
| Nachweise | Einträge der Nachweis-Matrix mit Windows-Plattformen (u. a. QA1-CLAIM-003/004), Windows-Handtests |
| Bekannte offene Windows-Punkte | #130 Sandbox, #149 PR 1b/2/3 (spätere Threads, WER-Ausschluss, Opt-in-Ausschluss), #88, #259 |

## Wiederherstellen

`git checkout archive-windows-desktop-2026-12` liefert den letzten vollständigen Stand (an diesem Tag
baubar und getestet). Eine Wiederaufnahme nach 1.0 sollte auf der stabilen Core-Crate (#99) aufsetzen und
Windows und Desktop als getrennte Frontends behandeln, statt den alten Code als Ganzes zurückzuführen.

## Folgen

- Kleinere Codebasis und Angriffsfläche; deutlich kürzere CI-Läufe; keine Windows-Laptop-Läufe je Änderung.
- Windows-Nutzer bleiben bei `v0.1.0-beta.9` (letzter Release mit Windows-Archiven), bis später neu entschieden wird.
- Regel 9 in `CLAUDE.md`, SPEC §8a, README, INSTALL, PLATFORM_SUPPORT_PLAN, THREAT_MODEL,
  MEMORY_HARDENING, SECURITY und die Roadmap ändern sich entsprechend; der erste Release nach dem
  Entfernen ist `0.2.0-beta.1`.
