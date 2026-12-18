# Nachweise zu Geheimstack und Vendor-Wipe (#411)

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

Diese Matrix erfasst beobachtete Ergebnisse der betroffenen Schutzpfade. Ein erfolgreicher
Cross-Build ist keine native Ausführung. Die [übergreifende Nachweismatrix](EVIDENCE_MATRIX.md)
behandelt weitere Aussagen, darunter die getrennte Arbeit an #338.

| Aussage | Rote Kontrolle vor der Korrektur | Grüner Test nach der Korrektur | Grenze |
|---|---|---|---|
| Linux-Stack lehnt Fehler von `MADV_DONTDUMP` oder `MADV_WIPEONFORK` vor dem Callback ab und gibt die Abbildung frei | `each_rejected_advice_refuses_job_and_discards_mapping` scheiterte: Callback lief | Derselbe Test bestand nativ auf Linux x86_64 und aarch64 in CI; `mincore` ergab `ENOMEM`, der nächste Stack war frisch | Die Advice-Verweigerung ist nur im Test vorhanden und threadlokal; der echte Kernelfehler bleibt erhalten. |
| Linux-Stack-Wipe, Pool-Wiederverwendung, Panic und verschachtelte Aufrufe | Bestehende Regressionen, keine neue rote Kontrolle | 24 Plattform-Unit-Tests bestanden nativ auf Linux x86_64 | Ein vom Betriebssystem beendeter Prozess kann nicht bereinigen. |
| Linux-Kindprozess darf den geerbten Pool ohne geerbte Sperre nicht verwenden | `a_forked_child_never_reuses_the_parents_unlocked_pool` scheiterte: Kind verwendete geerbten Pool | Derselbe native Kindprozesstest bestand nach PID-Ownership-Prüfung; Handmutation `s.pid == pid` → `s.pid != pid` wurde vom selben Test erkannt | Das Kind muss vor dem Callback einen frischen Stack anlegen und sperren. |
| Abgelehnter oder zu kleiner serde-JSON-Scratch wird vor Ende der Schutz-Ownership gelöscht | `rejected_populated_scratch_is_wiped_before_unlock` scheiterte mit null Wipe-Aufrufen | Drei `protected_rejection`-Tests bestanden lokal | Tests beobachten Allokation und Destruktorreihenfolge; Compilerkopien sind nicht erfasst. |
| Argon2-Finalblock und Byte-Scratch sind vor der Rückgabe leer | `finalization_clears_block_bytes_and_final_block_before_return` scheiterte wegen Restbytes | Erfolgs- und Fehlerpfadtests bestanden lokal | Die Aussage betrifft diese Finalisierungsfelder, nicht alle Provider-Zwischenwerte. |
| HMAC-In-place-Finalisierung erhält den Schlüsselzustand für Wiederverwendung | `finalize_in_place_remains_keyed_for_the_next_message` scheiterte gegen einen frischen Schlüsselzustand | Derselbe Test bestand lokal | Algorithmus und Ausgabeformat bleiben unverändert. |
| Teilweises Landlock sperrt private Arbeit | `partial_landlock_refuses_before_seccomp_installation` scheiterte beim bisherigen Warnpfad | Beide Statustests bestanden nativ auf Linux x86_64 | Vollständige Landlock-ABI ist erforderlich; ältere Kernel verweigern geschützte Operationen. |
| Fehler bei Linux-Secret-Heap-Freigabe sind fatal | `failed_heap_release_aborts` scheiterte, weil ungültiges Unlock/Unmap normal zurückkehrte | Derselbe Kindprozesstest bestand nativ auf Linux x86_64 | Der Test verwendet nur eine ungültige Adresse im eigenen Kindprozess, keine echten Geheimnisse. |
| Linux-Secret-Heap muss die Seitengröße vor privater Arbeit ermitteln | `unavailable_page_size_refuses_private_operation` scheiterte, weil eine 4-KiB-Schätzung den Callback zuließ | Derselbe deterministische native Linux-x86_64-Test bestand nach fallibler Abfrage | Die Abfrageverweigerung existiert nur in Test-Builds. |
| Registry-basierte Geheimnissperren dürfen Fehler von `LockGuard`-Unlock nicht im Release-Build ignorieren | Lokaler Test `region::lock::tests::failed_guard_drop_aborts` scheiterte: Debug-Assertion statt Prozessabbruch; Release-Builds ließen die Assertion weg | Derselbe Linux-Kindprozesstest bestand mit SIGABRT; der Windows-Kindprozesstest bestand in [nativer CI](https://github.com/SpecterAoD/pqkeep/actions/runs/48620485451); 32 Region-Unit-Tests und Linux-/Windows-`no_std`-Cross-Checks bestanden | PQKeep nutzt `region::LockGuard` für geheime Seitensperren. Vendor-`ProtectGuard` und `Allocation` werden hier nicht genutzt. |
| Windows-Fiber hat keinen nutzbaren ungesperrten Rand | Nativer Windows-CI-Test `entire_fiber_stack_is_locked_above_a_hard_barrier` scheiterte vor der Änderung an einer reservierten 8-KiB-Seite ([Lauf 48551422757](https://github.com/SpecterAoD/pqkeep/actions/runs/48551422757)) | Native Windows-Plattformtests und Geheimstack-Schritt bestanden auf geändertem Stand `24b2952` ([Lauf 48554089423](https://github.com/SpecterAoD/pqkeep/actions/runs/48554089423)) | Grenzen, Commit, untere Guard-Page, Arbeitssatz und Sperrbit werden über Windows-APIs gelesen; gesamte CI ist getrennt zu bewerten. |
| Fehler bei Windows-Secret-Heap-Freigabe sind fatal | Nativer Windows-Test `failed_heap_release_aborts` scheiterte, weil ungültiges Unlock/Free normal zurückkehrte; 71 andere Plattformtests bestanden ([Lauf 48555710473](https://github.com/SpecterAoD/pqkeep/actions/runs/48555710473)) | Native Windows-Plattformtests bestanden auf korrigiertem Stand `d188059` ([Lauf 48557235502](https://github.com/SpecterAoD/pqkeep/actions/runs/48557235502)) | Der Kindprozess nutzt eine ungültige Adresse, kein Geheimnis. |

Der Windows-Fiber-Pfad committed und prüft vor dem privaten Callback den gesamten reservierten
Stackbereich, belässt eine unzugängliche untere Seite, sperrt alle übrigen Seiten und löscht
und entsperrt sie vor dem Löschen des Fibers. Der native Windows-Plattformtest bestand;
externes Review des letzten Commits bleibt getrennt. Der Linux-Stack verlangt beide Advice-Aufrufe vor Aufnahme
in den Pool. Eine fehlgeschlagene Bereinigung beendet den Prozess statt Erfolg zu melden.

Der vollständige Lauf auf `109aa89d` bestand auf `ubuntu-latest` und Windows. Die
Ubuntu-22.04-Jobs für x86_64 und aarch64 scheiterten dagegen in `cli_anonymous`:
Die Schlüsselerzeugung meldete `sandbox could not be enabled`. Eine isolierte lokale
Wiederholung bestätigte die Landlock-Verweigerung. Mit Freigabe des Maintainers
führen die Alt-Kernel-Jobs nun Bibliotheks-, Plattform-, Speicherrückstands- und
Sicherheitsrichtlinientests sowie den nativen Test
`incomplete_landlock_abi_refuses_key_generation` aus. Dieser bestand lokal und
fordert Exit-Code 1, die Sandbox-Fehlermeldung und das Ausbleiben einer Schlüsseldatei.
Null ausgewählte Tests lassen das CI-Profil scheitern. Die vollständigen CLI-Tests
bleiben auf aktuellen Linux- und Windows-Runnern. Der [CI-Lauf auf Implementierungscommit `37a8725d`](https://github.com/SpecterAoD/pqkeep/actions/runs/48620485451) bestand auf aktuellem Linux, Windows und Ubuntu 22.04 x86_64/aarch64, einschließlich des nativen Windows-Guard-Tests. CodeQL, Fuzzing, Dependency Review, Workflow-Policy, cargo-deny, Gitleaks und Binärhärtung bestanden ebenfalls.
Backup-Monitoring mit Fake-Provider läuft weiter auf alten Kerneln; reale CLI-Fixtures
und interaktive Terminal-Erfolgsfälle laufen auf aktuellem Linux und Windows.

Die ausdrückliche Nutzeroption `--no-sandbox` bleibt ein getrennter Modus. Die Windows-
Prozess-Sandbox wird in #404 bearbeitet; #411 behauptet weder AppContainer noch einen
eingeschränkten Token. Core-Dump-Policy, Compiler-/Registerkopien und Prozessabbruch bleiben
Betriebssystem- und Bedrohungsmodellgrenzen aus [LOCKED_SECRETS.md](../../en/security/LOCKED_SECRETS.md).
