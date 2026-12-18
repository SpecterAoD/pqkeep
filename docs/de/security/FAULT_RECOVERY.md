# Deterministische Fehler und Wiederanlauf

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/security/FAULT_RECOVERY.md) | **Deutsch**

### Umfang und Freigabe

Issue [#152](https://github.com/SpecterAoD/pqkeep/issues/152), M2/P2, folgt auf abgeschlossenes
[#151](https://github.com/SpecterAoD/pqkeep/issues/151) ([PR #251](https://github.com/SpecterAoD/pqkeep/pull/251)).
Der Maintainer hat Gesamtentwurf und Schritt A am 17.11.2026 (Europe/Berlin) freigegeben.
B wurde am 17.11.2026 separat freigegeben: Scoped-I/O, Envelope-/STREAM-Fehlertests sind lokal
implementiert. C wurde am 17.11.2026 separat freigegeben und ist lokal implementiert:
Faktor-/Archiv-/Entschlüsselungs-/Cleanup-/Unix-Eltern-sync-Fehler und Windows-Sharing-Locktests.
Native Ausführung ist auf der Nachweisseite erfasst. D am 17.11.2026 separat freigegeben:
bestätigte Child-Abbrüche/Neustart-/Mehrstufentests lokal implementiert. E am 20.11.2026 freigegeben;
[Ausführungsnachweise](FAULT_RECOVERY_EVIDENCE.md). Dies ist eine Architekturentscheidung
für Tests, keine neue Speicher-/Recoverygarantie. Geprüfte Basis ist
`53b0ddf9f563d62f48509ae3db1a54264e7f5152`; bestehendes Threat Model, Formate, D1–D4 und Katalog
gelten gemeinsam (Links oben). Keine Krypto-/Format-/Abhängigkeits-/öffentliche API-/Sandboxänderung.
#109/#124 bleiben spätere Prüfgegenstände; Registrierung, Integrationsmanifeste und Registry außen vor.

### Bestehende Grenzen und Invarianten

Die englische Pfadtabelle bezeichnet dieselben geprüften Schreibwege: Envelope für Schlüssel,
öffentliche Schlüssel, Tokenhash und CLI-Signaturausgabe; Faktor-Erzeugung; Archiv/STREAM-Ausgabe;
Extraktion über TempOutput; gemeinsame fsutil-Veröffentlichung und getaggtes CLI-Abbruch-Cleanup.
Exklusive benachbarte Temps, Unix-Dateirechte 0600/Ordner 0700, Datei-sync und Vollprüfung vor
Publish bestehen. Unix-Eltern-sync ist best effort, nicht-Unix leer. Unterordner werden nicht
rekursiv synchronisiert. Verzeichnis-/FAT-Publish und Source-TOCTOU haben dokumentierte Rennen.
Metadaten gehören zur authentifizierten Datei, kein Recoveryjournal. API generate persistiert
keinen Schlüssel; Archive sind keine REST-Endpunkte. Kein allgemeiner Startup-Scavenger oder
automatisches Übernehmen unvollständiger Temps. Drop/ignorierte remove-Fehler beweisen kein Crash-Cleanup.

Assets: gültige Schlüssel/Faktoren/Archive/Quellen und authentifizierte Ausgabe. Fehlerquellen:
lokale I/O-Fehler und Tod nur eines isolierten Testkindes. Fremde Eingaben: gekürzte Header,
ungültige Längen/Versionen, kaputte Metadaten/Tags/Archive, belegte Ziele und fremde Temps.
Nur private synthetische Testroots; keine Nutzerdaten, vollen Laufwerke, Mounts, Dienstneustarts/OOM.

- **I1:** Vor Commit bestehende gültige Datei bytegleich und nutzbar, Quellen/Faktoren/Archive erhalten.
  Nach ausdrücklich erlaubtem Replace ist die vollständige neue Datei zulässig; kein Extra-Backupversprechen.
- **I2:** Primäre Write-/Flush-/Datei-Sync-/Publishfehler liefern Fehler; kill ist nie Erfolg.
  Best-effort-Eltern-sync und sekundäres Cleanup bleiben ausdrücklich getrennt.
- **I3:** Kein endgültiges Klartextziel vor Vollprüfung; nach Publish vollständig und gültig.
  Bereits geprüfte STREAM-Blöcke sind keine Veröffentlichung durch die Datei-API.
- **I4:** Keine Laufzeit-Geheimnisse in Logs/Fehlern/Assertion-Diffs/Uploads. Temporärer Klartext nach
  kill bleibt mögliche Produktgrenze; Parent prüft ihn vor eigener Testbereinigung.
- **I5:** Gleicher Ausgangszustand/Punkt/Byte- oder Vorkommensindex ergibt denselben Zustandsbefund.
  OS-Zufall bleibt zufällig; unabhängige Chiffrate müssen nicht bytegleich sein.
- **I6:** Kein Übernehmen beschädigter Temps; gültige Dateien öffnen, unvollständige Metadaten
  abweisen, Fremdes erhalten und nur bekannte eigene synthetische Reste entfernen.
- **I7:** v1/v2, CLI/API, KAT und Replay bleiben kompatibel; synthetische Altdateien nach Änderung
  und Revert lesbar. Kein dadurch behaupteter Lauf historischer Release-Binaries.

Commit = erfolgreicher Hardlink/Rename, nicht erfolgreiche Rückkehr zum Aufrufer. Nach Commit
kann das Kind vor Erfolgsmeldung sterben; nach Hardlink kann Temp-Unlink mit Err scheitern, obwohl
das Ziel vollständig ist. Cleanup darf dieses Ziel nicht zerstören. Vor Replace-Commit bleibt
der alte Schlüssel; danach darf der vollständige neue gelten.
Prozesscrash lässt den Kernel laufen, OS-Crash verliert flüchtigen Kernelzustand, Stromverlust
betrifft zusätzlich Geräte-/Controllercache. Kill beweist nur Ersteres. Rename/Datei-sync/
Best-effort-Eltern-sync beweisen keine OS-/Stromausfall-Dauerhaftigkeit. Echter Panic-Abort/OOM,
WER/Hibernation, Antivirus, alle Linux-FS, echtes FAT/Netz-FS, Windows-ACL/Reparse und ARM64 mit
64-KiB-Seiten brauchen eigene Nachweise. Neue Lücken privat nach SECURITY.md behandeln; keine
automatische Reparaturfreigabe, öffentliche PoCs oder abgeschwächten Testerwartungen.

### Architekturentscheidung und geplante Nachweise

Bestehende Read/Write-Generics für kurze Writes, Interrupted/WriteZero und Flushfehler nutzen.
Interne Ausgabedatei-Bindung: normal std::fs::File, nur unter cfg(test) echter Dateiwrapper für
Write/flush/sync_all. Normale Syscallreihenfolge/Fehlerverträge erhalten; nur testgebundene Punkte.
Keine Cargo-Features, CLI-/Umgebungs-Hooks, öffentliche API, Remote-Steuerung, Krypto-/RNG-Hooks,
neuen Crates oder unsafe. Normale Debug-/Release-Binaries und Integrationstest-Library ohne Hooks;
instrumentierte Lib-Tests und normale CLI/API-Nachweise getrennt halten.
Threadlokale RAII-Pläne mit privatem Root, Punkt, Byte-/Vorkommensindex und Aktion; Verbrauch und
Restaurierung prüfen, unzulässiges Verschachteln/unerreichte Punkte scheitern lassen. Echte zufällige
Tempnamen erhalten; ENOSPC/EACCES/write/flush/sync/link/rename/remove plattformgerecht simulieren,
sonst echtes Dateisystem. Benannte Punkte, Grenzgrößen und zwölf reservierte IDs stehen oben;
alle gelten für beide Sprachen. REC-005/015 sind in B, REC-006–009/014 und FS-009 in C
implementiert; D ergänzt REC-010–013. E belegt alle zwölf begrenzten neuen Fälle nativ
(covered); breite Altlücken bleiben offen. BeforeHardLink/BeforeRename
unterscheiden Publish-Pfade; BeforeDirSync ist Unix-only. AfterFirstOperation liegt in einer
testgesteuerten Folge echter Envelope-Aufrufe; Pause/PauseAfter blockieren nur das Testkind.
Geordnete Mehrfachpläne prüfen jeden Verbrauch.

Parent startet eigenes Libtest-Binary mit exaktem Testnamen, übergibt begrenztes stdin-Protokoll
und Secrets nur über Pipe/Speicher. Kind bestätigt Punkt ohne Inhaltsausgabe und wartet; erst
dann kill/wait (Linux SIGKILL, Windows harter Abbruch). Fristen sind Watchdogfehler, keine
Zeitsteuerung/erfolgreichen Skips. Child-Guard beendet/wartet auch bei Testfehlern; Parent besitzt
TempDir, prüft Zustand und räumt nur synthetische eigene Daten auf. Kinder vor Secrets härten.
Keine abort-Tests mit WER/Minidumps; Windows share_mode(0) prüft Dateisperren, kein echtes AV.
Keine Rohfixtures/Dumps hochladen. Zeitabbruch ist nicht deterministisch, reine Read/Write-Mocks
erreichen Commit/Cleanup nicht, globale Hooks stören Paralleltests, produktive Fault-Features
widersprechen dem Scope. Keine automatische Recoveryfunktion hinzufügen.

A dokumentiert; B Adapter/Envelope/STREAM; C Faktor/Archive/Decrypt/Cleanup/Windows-Locks;
D bestätigte Crashes/Neustart/Mehrstufen; E Nachweise/CI/Doku/Rollback. Jeweils erneut freigeben.
Produktionsdateien nur lib.rs, fsutil.rs, envelope/io.rs, crypto/factor.rs und files/output.rs,
encrypt.rs, decrypt.rs für Testbindung/Punkte. B ändert lib.rs/fsutil/envelope sowie mechanische
output/decrypt-Typbindungen. C ergänzt nur Faktor-/Output-/fsutil-Punkte und Lib-Verdrahtung;
gemeinsame Ausgabepfade vermeiden weitere encrypt/decrypt-Edits. D ändert nur Lib-Testverdrahtung,
Testhelfer und CLI-Tests, keine weiteren produktiven I/O-Pfade. Unerwartete Architekturänderungen
erneut vorlegen; Tests separat innerhalb bestehender Zeilenlimits.
E finalisiert Matrix/Baseline 1.1.0: 59 Fälle, 36 covered, 11 partial, 8 missing, 2 manual,
2 not-applicable; Schema 1, stabile QA1-IDs und #152. Ursprüngliche 47 Altfälle/V-C-U und elf
historische Nachweise bleiben unverändert. Sechs bestandene native Datensätze sowie der erste
fehlgeschlagene Windows-Fehlertyp-Test erfassen echte Checkouts; signierte Quelle/Baumgleichheit
stehen auf der Nachweisseite. Nur neue begrenzte Fälle nach allen anwendbaren Testnachweisen
covered; lokale uncommittete Schritte extern über Patch-/Dateihashes, nie erfundene Test-SHA.
Breite FS-007/008-, REC-002/003-Lücken und echter OOM MEM-006 bleiben sichtbar.
Nur echte Läufe mit SHA/UTC/OS/Runner/Features/Run/Job/Attempt/Tests/Grenzen erfassen. Bestehende
native Linux-x86_64/ARM64-/Windows-x86_64-CI nutzen; No-default-Runtime auf Ubuntu latest/Windows.
Keine neuen Workflows/Jobs/Rechte/Uploads, Entdeckung über cargo test. CodeQL ignoriert Testdateien,
explizites Review bleibt nötig. Kompilierung/cfg-Ausnahmen/interne Rücksprünge sind keine bestandenen
Assertions. Zwei ignorierte private Child-Einstiege werden von Parent-Tests explizit gestartet,
aber nicht als bestandene Szenarien gezählt. Kindausgaben sind begrenzt/protokollgeprüft, ohne
Payload. Lokale Linux-SIGKILL-Nachweise ersetzen keine native Windows-/ARM64-CI oder
OS-/Stromausfallgarantie. CLI-Cleanup nutzt synthetische, tatsächlich im Kind erzeugte Abbruchreste.

### Rückweg und Abschluss

Betroffene Dateien/Rechte vor freigegebenen Edits außerhalb Worktree sichern, Hashes prüfen;
kleine signierte Commits. Praktische Revertprobe im separaten Worktree: nur eigene Arbeit zurück,
Basisbaum vergleichen, fmt/Limits/Smoke, synthetische v1/v2-Schlüssel/Faktoren/Archive mit
unveränderten Hashes erneut öffnen/check/decrypt: in E praktisch bestanden. Nach Merge
separater signierter Revert-PR mit CI/Freigabe, keine Datenmigration.
Done verlangt freigegebene Schritte, Invarianten im Scope, Positiv-/Negativ-/Grenz-/Tamper-/Crash-/
Neustarttests, echte native Linux-/Windows-Ergebnisse, Pflichtchecks, DE/EN-Doku, ehrliche Matrix,
Review und Rollbacknachweis. Draft-PR zunächst Refs #152; kein automatischer Merge/Release/
Issue-Abschluss. Dokumentationsfreigabe allein schließt die Implementierung nicht ab.
