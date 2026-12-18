# Bedrohungsmodell

[English](../../en/reference/THREAT_MODEL.md) | **Deutsch**

> Dieses Dokument beschreibt den Grundaufbau (Format v1). Spätere Formatversionen (v2–v4) stehen in der [Versionsübersicht](FILE_FORMAT.md#versionen-im-überblick).

## Schutzziele

- Vertraulichkeit und Integrität gespeicherter **privater Schlüssel** bei Verlust oder Diebstahl der
  Schlüsseldatei (Offline-Angreifer).
- Vertraulichkeit und Integrität **verschlüsselter Dateien und Ordner** (`.pqkf`), auch gegenüber
  künftigen Quantenrechnern (ML-KEM, AES-256).

## Im Rahmen (in scope)

| Bedrohung | Maßnahme |
|---|---|
| Brute-Force auf die Passphrase | Argon2id mit hohen Mindestparametern, Passphrase-Regeln (≥ 128 Bit geschätzt, wählbar bis 256), Generator |
| Manipulierte Schlüsseldateien | AEAD mit vollständigem Header als AAD, strenger Parser, Downgrade-Schutz, Ableitung des öffentlichen Schlüssels beim Entsperren |
| Manipulierte `.pqkf`-Dateien | STREAM-Konstruktion (Kippen, Vertauschen, Abschneiden, Anhängen), Header-Hash als AAD, Prüfsummen |
| **Bösartige, korrekt verschlüsselte Archive** (Empfänger-Modus: jeder mit dem öffentlichen Schlüssel kann sie bauen) | Strenge Pfadregeln, keine Symlinks/Geräte, Grenzen, Ausgabe nur über Temporärordner, keine Teilausgabe, kein Überschreiben |
| Gefälschter Absender einer `.pqkf` (Empfänger-Modus: jeder kann für einen öffentlichen Schlüssel verschlüsseln) | Optionale Absender-Signatur (Format v3, #44): ML-DSA-87 über Header samt Empfängern und Chiffrat, Schlüsselbindung gegen unterschiedliche Klartexte je Empfänger, Prüfung vor jeder Ausgabe, `--signer` erzwingt einen bestimmten Absender; die Identität hinter dem Fingerabdruck bleibt eine externe Vertrauensfrage |
| Fehlerhafte/bösartige Eingaben (CLI, API) | Validierung, Größen- und Längengrenzen, Property-Tests „keine Panik“ |
| Ressourcenerschöpfung über die API | Body ≤ 64 KiB, Header-Timeout 10 s, Gesamt-Timeout 30 s, kein Keep-Alive, max. 64 Verbindungen, Rate-Limit je Client, Speicherbudget für Argon2 (sonst 503); keine Dateiverschlüsselung über die API (`API.md`) |
| Unbefugter API-Zugriff, Token-Raten | Standard nur 127.0.0.1, 256-Bit-Token nur als Hash gespeichert, Vergleich in konstanter Zeit, Sperre nach 5 Fehlversuchen; Netzwerkzugriff nur hinter Reverse Proxy mit TLS |
| Webseite im Browser spricht die lokale API an (Aussperren, DNS-Rebinding, #253) | Browser-Anfragen (`Origin`/`Sec-Fetch-Site`) → 403, ohne `--allow-remote` nur lokale `Host`-Werte, Anfragen ohne Token zählen nicht zur Sperre |
| Rückschlüsse aus der Antwortzeit von `/v1/validate` | Jede Antwort wird auf eine feste Mindestdauer aufgefüllt |
| Ausnutzen einer Lücke in pqkeep oder einer Bibliothek (Parser) | Sandbox unter Linux: Landlock (nur genannte Pfade, API gar keine) und Seccomp (kein `execve`/`fork`/`ptrace`, kein Netzwerk in der CLI, keine neuen Sockets in der API), Menü-Aktionen als eigene Prozesse (`SANDBOX.md`) |
| Passphrase im Kontextmenü (Fenster-Modus) | Weg nur per Pipe vom Passwortfenster in den Kindprozess mit Sandbox, nie über Argumente/Umgebung; Grenze: zenity/kdialog bzw. PowerShell/.NET halten sie kurz ungenullt im eigenen Speicher (`INTEGRATION.md`) |
| Geheimnisse in Swap/Core Dumps | Speichersperre, Core-Dump-Sperre (Linux), kein Prozess-/Debugger-Zugriff durch dasselbe Konto (Linux und Windows, #149), sofortiges Nullen (best effort, siehe `MEMORY_HARDENING.md`) |
| Lieferkette | Gesperrte Abhängigkeiten, `cargo deny`, wöchentliches Audit, signierte Commits/Releases |

## Nachweise und Grenzen (#151)

Die [Angriffstest-Matrix](../security/ATTACK_TEST_MATRIX.md) trennt implementiert, abgedeckt und
tatsächlich ausgeführt. Gültige alte Schlüsseldateien und `.pqkf` bleiben lesbar: kein Replay-
Register, kein vertrauenswürdiger Frischezähler und kein globaler Mindestversionszustand. Frische
Nonces verhindern kein Replay der gesamten Datei. Versionsumschreiben/KDF-Absenken/Slot-Manipulation
werden separat geprüft; v1 bleibt unterstützt. Neuverschlüsselung widerruft keine alten Kopien.
Normales Fehler-Cleanup beweist keine Crash-/OOM-/Stromausfall-Recovery: bei Abort/SIGKILL läuft
Drop nicht, temporärer Klartext kann bleiben. Windows ohne Sandbox/eigene ACL-Prüfung; Landlock bleibt kernelabhängig.
Secret-Speicher muss vollständig gesperrt sein, sonst Fehler (siehe security/LOCKED_SECRETS.md). Source-/Publish-/FAT-Rennen siehe FILE_FORMAT.md
und FORMAT.md. STREAM-Puffer sind begrenzt, Source-/Pfadlisten und Argon2 benötigen weiteren Speicher.

Der freigegebene [Fault-/Recovery-Testentwurf](../security/FAULT_RECOVERY.md) (#152) definiert
Commitgrenze, Bestandsschutz und isolierte Prozessabbrüche. Schritt B implementiert lokale
Envelope-/STREAM-Fehlertests; C ergänzt Faktor-/Archiv-/Decrypt-/Cleanup- und Eltern-sync-Fehler
sowie Windows-Sharing-Locks. D ergänzt bestätigte Child-Kills und frische Prüfprozesse.
[Native Nachweise](../security/FAULT_RECOVERY_EVIDENCE.md) liegen vor; OS-/Stromausfallgarantien bleiben offen.

## Sichtbar trotz Verschlüsselung

- Schlüsseldatei: Metadaten (Name, Organisation …), öffentlicher Schlüssel, Algorithmus, Zeitpunkt.
- `.pqkf`: Modus, KDF-Parameter bzw. Empfänger-ID, ungefähre Gesamtgröße.

## Außerhalb des Rahmens (out of scope)

- **Kompromittierter Rechner:** Schadsoftware mit Speicherzugriff, Keylogger, manipulierte
  Systembibliotheken. Wer den laufenden Prozess beobachten kann, sieht Passphrasen und Klartext.
- **Seitenkanäle auf Hardware-Ebene** (Strom, elektromagnetische Abstrahlung, Cache-Angriffe von
  Mitbenutzern auf derselben Hardware). Die Krypto-Crates zielen auf konstante Laufzeit; garantiert
  ist das nicht.
- Lokale Angreifer mit Schreibrechten im Quellordner während des Verschlüsselns (TOCTOU, siehe
  `FILE_FORMAT.md`).
- **Kontextmenü-Einträge** (Linux `~/.local/share`, Windows `HKCU\Software\Classes`): Programme des
  eigenen Benutzerkontos können sie verändern und so einen anderen Befehl unterschieben. Das entspricht
  dem kompromittierten Rechner; `integrate status` meldet geänderte Einträge (`INTEGRATION.md`).
- Sicheres Löschen von Originalen (auf SSDs unzuverlässig; Verschlüsselung statt Löschen).
- Nicht FIPS-140-validiert, nicht extern auditiert.

---

Alten Schutz vor Schreibzugriffen authentifizieren, neue starke Passphrase und denselben
v2-Faktor verlangen. Identität/Format erhalten, keine KDF-Absenkung. Neue Ziele/Sicherungen strikt
ohne Ersetzen; bestätigter Austausch erst nach exakter verschlüsselter Altsicherung. Keine Temps
übernehmen oder bestehende Sicherung ersetzen. Vertrauenswürdige Verzeichnisse/ein Schreiber
nötig: Snapshotprüfung ist kein atomarer CAS/Prozesslock. Prozessabbrüche belegen keine OS-/
Stromverlustgarantie, Eltern-sync bleibt best effort. Windows-Sperrtests ergänzen keine AV-/
Reparse-/ACL-Garantie. Alte Kopien behalten alten Schutz, werden nicht widerrufen/sicher gelöscht.
Siehe [REKEY.md](../user/REKEY.md) und [Entwurf/Testinvarianten](../../en/security/REKEY_DESIGN.md).
Explizite Metadatenfreigabe über `list`: Nutzdaten verwerfen, Namen/Größen erst nach
vollständiger Integritäts-/Strukturprüfung, begrenzte Sammlung ohne Disk-Spool. Fehler enthalten
keine Archiv-Inhaltspfade; nur der ausdrücklich angeforderte List-Vertrag zeigt diese nach Erfolg.
Integrität beweist keine Absenderidentität. Pfadkonflikte werden unabhängig von Eintragsreihenfolge
geprüft. Metadaten/PathSet brauchen zusätzlichen begrenzten Speicher; keine vollständige
RAM-Lösch-/OOM-Garantie. Vorhandene Source-/OS-Grenzen gelten weiter. [Grenzen](../user/LIST.md),
[Abgrenzung und Tests](../../en/security/LIST_DESIGN.md).
