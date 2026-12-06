# Nachweise für Fehler und Wiederanlauf

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e6cd070ef05bfeab120c1ac62ac3ffb634d0ddf41d668a8fe0fee3af5c3d3c74 -->

[English](../../en/security/FAULT_RECOVERY_EVIDENCE.md) | **Deutsch**

## Wiederanlauf in #338 (Arbeitsstand auf Basis `d62ffa1`)

Unter Linux bleiben Kandidat und Elternordner während der Rückfrage geöffnet. Vor dem Entfernen werden Identität, Eigentümer und Alter geprüft; bei Ordnern muss außerdem ein begrenzter Baum geschützter eigener Einträge auf demselben Gerät vorliegen. Ausgetauschte Kandidaten bleiben erhalten. Beim Abbruch eines laufenden Vorgangs prüft ein separater Pfad die Vorgangskennung und den geschützten Baum. Ist das sichere Entfernen nicht möglich, bleibt der Rest liegen. Vorauswahl Nein und der reine Hinweis ohne Terminal bleiben erhalten.

Ein Test unter Linux x86_64 bestätigte, dass ein Ersatz nach Zustimmung erhalten bleibt. Im Integrationslauf mit sechs Testzielen bestanden Prozessabbruch und Rekey. Zwei Restedialog-Prüfungen schlugen auf diesem Host ohne Landlock fehl. Native Windows-Nachweise für Löschmarkierung, Abbruch und Integration mit #412 fehlen. Prozessabbruch belegt weder Beständigkeit bei Stromausfall noch physisches Löschen.


<!-- /coderabbit-ai-generated:v1 -->

Issue #152: A–D am 17.11.2026, E am 20.11.2026 freigegeben. PR #279 erfasst finale lokale
Prüfungen und PR-CI; Merge und Issue-Abschluss am 21.11.2026 ausdrücklich freigegeben.
Kein Produktionsdeployment. Nachträgliche Testtreiberkorrektur: PR #280 (oben verlinkt).

Signierte Implementierung, main-Basis, tatsächlicher CI-Checkout und Joblinks stehen oben.
Vier fachliche Commits plus separate Windows-Testkorrektur gültig GitHub-signiert. Der
CI-Checkout ist vollständig bytegleich zur signierten Quelle; Nachweis-/Dokucommits in PR #279
lassen Produktivcode, Tests, Abhängigkeiten und Workflows unverändert.

Native Ergebnisse: Linux Default je 581; No-default Ubuntu latest 542. Windows 519/482.
Alle Suiten ohne Fehler; jeweils zwei ignorierte private Child-Einstiege werden explizit von
Parenttests gestartet, zählen aber nicht als bestandene Angriffsfälle. Jeder anwendbare neue
Testverweis ist im jeweiligen Plattform-/Featurelog als bestanden nachgewiesen. Unix-only-
Assertions zählen unter Windows nicht als Erfolg. ARM64 mit Linux 6.8.0-1070-azure, 4096-Byte-
Seiten, rustc 1.100.0; nicht ausgegebene Umgebungswerte unknown. Keine Windows-ARM64-/64-KiB-Probe.

Alle zehn CI-Jobs, CodeQL und Dependency Review erfolgreich. Bestehende CI erkennt die Tests;
keine neuen Jobs, Crates, Rechte oder Rohuploads. Workflow-Prüfung mangels betroffener Pfade
nicht gestartet, lokaler Validator in den Abschlusschecks. Testcode trotz CodeQL-Ausnahme
explizit geprüft. Erste Windows-Sperrtests erwarteten fälschlich PermissionDenied statt
Uncategorized. Korrektur fordert zunächst nativen OS-Fehler 32 unter derselben Sperre und danach
exakte ErrorKind-Weitergabe. Bestandsschutz, keine finale Teilausgabe und Retry bleiben bestehen.
Der fehlgeschlagene Lauf bleibt nachvollziehbar erfasst; keine Produktivcode-Reparatur.

Matrix/Baseline 1.1.0: 59 Fälle (36 covered, 11 partial, 8 missing, 2 manual, 2 not-applicable).
Ursprüngliche 47 Fälle und elf historische Nachweise unverändert. Zwölf neue begrenzte Fälle
REC-005–015/FS-009 erst nach nativen Einzelnachweisen covered. Sechs bestandene Datensätze plus
erster Windows-Fehllauf ergeben insgesamt 18. Historische Ergebnisse gelten für ihre Quellen.

Punkt-/Byte-/Vorkommenswahl, ACK vor kill/wait, begrenzte Pipes, geheime Inhalte nicht in Logs
und Child-Reaping bei Parentfehlern. Fristen nur Fehlergrenzen. Windows-Sharing-Locks sind kein
Antivirusnachweis, testgesteuerte Core-Saves keine produktive Batch-/UI-Transaktion. Prozesskill
bei laufendem Kernel; Eltern-sync bleibt best effort, private Klartext-Temps können verbleiben.
Breite OOM-/Race-/WER-/AV-/ACL-/Reparse-/OS-/Stromverlustlücken bleiben offen. Keine Rohsecrets,
Fixtures, Klartexte oder Dumps hochladen; normale Builds haben keine aktivierbaren Fault-Hooks.

Praktische A–D-Rücknahme im eigenen Worktree ergibt exakt die main-Basis. fmt, Limits, Build
und Smoke bestanden. Synthetische v1/v2-Schlüssel und Passphrase-Archive, v2-Faktor sowie
Empfängerarchive vor Änderung, mit Implementierung und nach Revert geöffnet/geprüft/entschlüsselt;
Schlüssel tatsächlich über Empfängerarchive entsperrt. Quellen-/Schlüssel-/Faktor-/Archivhashes
unverändert, private temporäre Fixtures entfernt. Kein historischer Release-Binarytest.
Finale Test-/Berichtsänderungen gehören zum abschließenden PR-Rücksetzreview. Nach Merge
separater signierter Revert-PR mit CI und ausdrücklicher Freigabe, keine Nutzerdatenmigration.

## Nachträgliche Testtreiberkorrektur

Der verlinkte Main-CI-Lauf zeigte ein BrokenPipe-Rennen: Ein Neustart-Kind ohne Haltepunkt
konnte vor dem unnötigen Fortsetzungsbyte enden. Testprotokollfehler, kein Speicherfehler.
Freigegebene reine Testkorrektur in #280: Fortsetzung nur nach bestätigtem Haltepunkt.
Regression erzwingt Child-Exit vor finish und scheiterte mit altem Treiber deterministisch.
Exitstatus, begrenzte Ausgabe, Secret- und ACK-vor-Kill-Prüfungen bleiben erhalten; kein
ignorierter BrokenPipe, Retry, zeitgesteuerter Ablauf oder Produktivcode-Edit. Finale Ausführung
in PR #280; historische Nachweise oben behalten ihre Quellrevisionen und Testzahlen.
