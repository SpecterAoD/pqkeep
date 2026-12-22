# Speicher- und Prozesshärtung

> **Hinweis (0.2.0):** PQKeep unterstützt nur Linux. Hier beschriebene Windows- und Desktop-Teile (Kontextmenü, Dialoge, Menü, `pqkeepw`) sind bis nach 1.0 eingefroren und im Zweig `archive/windows-desktop` aufbewahrt ([ADR Linux-Server first](../development/ADR_LINUX_SERVER_FIRST.md)).

[English](../../en/reference/MEMORY_HARDENING.md) | **Deutsch**

Feste HKDF/HMAC-Zustände und -Scratch sowie Archiv-Framing/Eintragsdatensätze
verwenden SecretWorkspace: Der innere Pufferdescriptor wird vor Allokation und
privater Befüllung stabil gesperrt. Hashausgabe, HKDF-PRK und -Ergebnis entstehen
direkt in exakt großen SecretBytes über eine geprüfte mutable Output-Leihsicht;
kein zusätzlicher typisierter Ausgabe-Vec oder private Rückkopie. Konkrete
Drop-Marker bleiben an geprüfte Payloadtypen gebunden. Kein ungesperrter Fallback.

Feste typisierte 32-/64-Byte-Caller-Seeds nur als geprüfte Leihsicht aus
vorab gesperrten SecretBytes verwenden. Exakte Längenprüfung vor Konstruktion;
Descriptor und Payload vor privater Kopie sperren. Die Payload war bereits gesperrt;
zusätzliche innere Seed-Vec-Descriptoren entfallen. Kein ungesperrter Ersatz bei Fehlern.

Interne Pfadprüfungen verwenden vollständig vorab geprüfte geliehene Iteratoren
statt gewöhnlicher Pfadteil-Referenzlisten. Normalisierte Schlüssel bleiben gesperrt;
öffentliche validate()-Ergebnisse gehören weiterhin dem Aufrufer. Quell-/Ausgabepfade,
Baum-/Skalarmetadaten und Stack-/Compilerkopien bleiben offen.

Terminalpasswörter auf Linux direkt mit rustix in gesperrte SecretBytes lesen;
kein gepufferter Stdin-Reader oder console-Key-/Escape-Vec im privaten Leseweg.
Windows-Records, UTF16-Zustand und UTF8-Scratch vor erstem Read sperren. Die FFI
wählt einen ausgerichteten, größenprüften Bytebereich ohne Referenz-Transmute; vollständiger
volatiler Record-Wipe einschließlich Padding vor sicherem Bytezugriff/Rückgabe,
auch bei Fehler/Unwind. Keine private Record-Rückgabe per Wert.
Modussteuerung über eigenes Read/Write-Handle; beide Handles nachprüfen.

Erst erfolgreicher nativer Read mit genau einem Record erzeugt eine geliehene
initialisierte Sicht. Ihr exklusiver Guard-Borrow verhindert erneutes Überschreiben;
EventType vor Key-Union prüfen und normale Felder sicher lesen. Kein Record als
Wertkopie. Native Aufrufe, Union-Zugriffe und volatiler Padding-Wipe bleiben begründet.

**Secret-Speichersperren sind zwingend**: Scheitert die Sperre eines verwalteten Secret-Typs,
wird seine Konstruktion verweigert. Das ist noch kein Nachweis für alle vorgelagerten Kopien:
[Audit #147](../../en/security/SECRET_LIFETIME_AUDIT.md) erfasst offene I/O-/AEAD-/Rekey-/API-Pfade.

Feste Sperrbereichsdatensätze ersetzen die zusätzliche gewöhnliche Seitenadressliste
je Bereich. Überläufe verweigern vollständige Sperren; Teilsperren werden präzise
freigegeben. Eigene Bereichsfelder nach Freigabe zeroisieren. Gemeinsame Registry und
temporäre Stack-/Compilerkopien bleiben offen, siehe [Teilplan](../../en/security/archive/LOCK_RANGE_PLAN.md).

## 1. Speichersperre (kein Swap)

- Jeder `SecretBytes`-Puffer (Seeds, abgeleitete Schlüssel, Passphrasen, gemeinsame Geheimnisse)
  wird beim Anlegen gesperrt: Linux `mlock`, Windows `VirtualLock`.
- Der variable Bytepuffer-Descriptor liegt vor privater Befüllung in einem stabilen
  gesperrten SecretState, auch bei leeren Bytes. Payloadallokation und Sperre erfolgen
  direkt darin; from_slice kopiert erst danach. new(Vec) übernimmt Callerbytes ohne
  Payloadkopie, schützt aber nicht rückwirkend dessen Quelle. Drop zerstört den Puffer
  gesperrt und löscht danach die gesamte ehemalige Descriptorallokation vor Unlock.
  Geprüfte typisierte Zeichen-/Offset-/Masken-/Span-/Listen-/u16-Descriptoren nutzen
  denselben Ownervertrag über SecretWorkspace; Reserve/Defaults erst im gesperrten
  Descriptor. Konkrete Drop-Marker statt generischer Zusage. Andere skalare, Pfad-/
  Baum-/Ausgabezustände und Compiler-/Registerkopien bleiben getrennte Grenzen.
- Gesperrt wird pro Speicherseite. Ein **Seitenzähler** sorgt dafür, dass eine Seite erst entsperrt
  wird, wenn kein Geheimnis mehr darauf liegt.
- Freigabe in fester Reihenfolge: **nullen → entsperren → Speicher freigeben**.
- Schlägt das Sperren fehl, liefert der Konstruktor `Error::MemoryLock`; keine ungesperrte Instanz.
- Typisierte Argon2-Blöcke, HKDF/HMAC-Zustände und Zwischenwerte sowie explizite SecretBytes-
  Archiv-/STREAM-Puffer sind gesperrt. Zusätzliche Standard-/Providerkopien sind damit nicht
  pauschal abgedeckt. Löschen bleibt erhalten. Details: [LOCKED_SECRETS](../../en/security/LOCKED_SECRETS.md).

**Grenzen:**
- Linux erlaubt normalen Benutzern meist nur wenige MiB gesperrten Speicher (`ulimit -l`, oft 8 MiB).
  Das Budget muss jetzt auch den gesamten KDF-Arbeitspuffer abdecken; sonst sicherer Fehler.
  Das Programm erhöht unter Linux weder Limits noch Rechte. Das **Debian-Paket** gibt deshalb nur
  `/usr/bin/pqkeep` die Fähigkeit `CAP_IPC_LOCK` (Speicher sperren, #325; nur „permitted“, beim
  Start wirksam gemacht); bei tar.gz einmal von
  Hand (`docs/de/user/INSTALL.md`, Abschnitt „Gesperrter Speicher“). Ohne sie: klare Meldung mit Limit und
  Abhilfe, sicherer Abbruch. Windows fordert nur Working-Set-
  Kapazität im eigenen Prozess an; Verweigerung führt ebenfalls zum Fehler. Seitensperren, Geheimstack und
  Heap-Bereich teilen sich ein prozessweites Kontingentbuch (`pqkeep_platform::lock_quota`), damit gleichzeitige
  Sperren sich das Kontingent nicht wegnehmen (#456, Tests `concurrent_*_at_the_same_time`, `lock_quota::tests`).
- Der **Arbeitsspeicher von Argon2id** (256 MiB – 1 GiB) liegt nun in typisiertem gesperrtem
  Secret-Speicher des Aufrufers und wird vor dem Entsperren vollständig gelöscht.
- Interne Puffer der Krypto-Crates (z. B. expandierte ML-KEM/ML-DSA-Schlüssel, AES-Schlüsselplan)
  können vorübergehende Stack-/Registerkopien erzeugen; AES-/HMAC-Dauerzustände sind gesperrt.
  Die aktivierten Provider-zeroize-Merkmale bleiben zusätzlich erhalten.
- Noch offene vorgelagerte Kopien sind Befunde, keine erlaubten ungesperrten Fallbacks;
  ein nachträglich gesperrtes Ziel schützt sie nicht rückwirkend (Audit A1–A7).
- **Ruhezustand/Hibernation** schreibt auch gesperrten Speicher auf die Platte.

**Empfehlung:** verschlüsselter Swap bzw. verschlüsselte Auslagerungsdatei (unter Windows
Standard bei BitLocker), Ruhezustand auf Rechnern mit Schlüsselmaterial deaktivieren oder nur mit
Festplattenverschlüsselung nutzen.

## 2. Core-Dump-Sperre

Die CLI ruft `hardening::harden_process()` früh auf, auch vor `serve`. Unter Linux prüft sie
anschließend die gesetzten Core-Limits und Dumpability durch erneute Abfragen. Scheitern
Setzen oder Abfragen oder fehlt die Bestätigung, bricht sie vor der Verarbeitung von
Argumenten, Dialogen und Passworteingaben ab. `observe_process()` liest die aktuelle Policy,
ohne sie zu ändern. Direkte Library-/Router-Aufrufer legen ihre Prozesspolicy selbst fest
(Audit A8); die Windows-Grenzen bleiben gesondert beschrieben.

- **Linux:** `RLIMIT_CORE` = 0 (keine Core-Dateien) und `PR_SET_DUMPABLE` = 0. Letzteres verhindert
  zusätzlich, dass andere Prozesse desselben Benutzers ohne root-Rechte den Speicher per `ptrace`
  lesen (z. B. Debugger, `/proc/<pid>/mem`).
- **Windows:** `harden_process()` schränkt die Zugriffslisten des eigenen Prozesses und aller zu
  diesem Zeitpunkt vorhandenen Threads ein: Eigenes Konto und OWNER RIGHTS dürfen nur warten,
  eingeschränkt abfragen und beenden (Threads: nur warten), SYSTEM behält Vollzugriff; jede Liste
  wird zurückgelesen, `not_dumpable` ist erst danach wahr (#149). Ein anderer Prozess desselben
  Kontos kann PQKeep damit weder lesen noch beschreiben, keine Handles kopieren, nicht debuggen oder
  dumpen – das Gegenstück zu `PR_SET_DUMPABLE`. Offen: Später entstehende Threads (Argon2-/rayon-
  Lanes, tokio in `serve`) behalten die Standard-DACL; ihre Register bleiben für dasselbe Konto
  lesbar bis #149 PR 1b (ihr Speicher ist über die Prozess-DACL geschützt). Grenze: Ein Admin mit aktiviertem `SeDebugPrivilege` umgeht jede Zugriffsliste
  (wie root unter Linux; eine erhöhte OpenSSH-Sitzung hat es z. B. aktiv). Zusätzlich ergänzt
  `harden_process()` WER-NOHEAP und prüft die Flags erneut. Der Berichtswert
  `wer_heap_reporting_disabled` bestätigt ausschließlich diese Heap-Berichtsminderung, keine
  vollständige Dumpsperre. `complete` und `core_dumps_disabled` bleiben falsch. Vorhandene Flags
  bleiben erhalten; keine Registry- oder Systemänderung. `DumpType=0` bedeutet
  **Custom Dump**, nicht „aus“. LocalDumps sind von der WER-Abschaltung unabhängig.
  Globale und anwendungsspezifische Dump-/Debugger-Policies müssen für den konkreten
  Betrieb administrativ geprüft werden; keine Registry-Änderung allein aus diesem Hinweis.
  Verträge: [WerSetFlags](https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-wersetflags),
  [WerGetFlags](https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-wergetflags).
  Quelle: [Microsoft LocalDumps](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps).

## 3. Sofortiges Nullen

- Die verwalteten Secret-Typen werden beim Freigeben genullt (`SecretBytes`, `Passphrase`,
  `StrongPassphrase`, aktivierte Provider-`ZeroizeOnDrop`-Typen). Das [Inventar](../../en/security/SECRET_LIFETIME_INVENTORY.md)
  benennt Kopien außerhalb dieser Typen; diese benötigen weitere Behebung.
- Abgeleitete Schlüssel werden direkt nach der letzten Nutzung freigegeben (z. B. in `protect`/
  `unprotect` vor der Rückgabe).
- Zwischenkopien werden vermieden oder genullt: Seeds beim Laden, gemeinsame Geheimnisse nach dem
  Kopieren, Zeichenkopien bei der Passphrase-Prüfung, Puffer des Generators. Die NFKC-Normalisierung
  reserviert die exakte Größe vorab, damit beim Wachsen keine Kopien im freigegebenen Speicher bleiben.
- **Grenze:** Der Compiler kann Werte in Registern oder auf dem Stack kopieren; das lässt sich in
  Rust ohne `unsafe` nicht vollständig verhindern.

## 4. Verhalten bei Panik (`panic = "abort"`)

Der Release-Build beendet sich bei einer Panik sofort, ohne Stack-Unwinding. Das verkleinert die
Angriffsfläche und verhindert, dass Programmteile nach einem Fehler weiterlaufen. **Nachteil:**
Destruktoren laufen dann nicht, Geheimnisse werden also nicht genullt. Der Speicher geht an das
Betriebssystem zurück. Auf Linux sind Core Dumps nur bei erfolgreicher Prozesshärtung gesperrt;
Windows-WER, Swap und Ruhezustand sind dadurch nicht abgesichert. Auch temporärer Klartext kann
bei Abort/SIGKILL zurückbleiben. Die [Angriffsmatrix](../security/ATTACK_TEST_MATRIX.md) erfasst diese
Grenzen; normale Cleanup-Tests beweisen keine Crash-/OOM-Recovery.
Tests laufen weiterhin mit Unwinding (Testprofil).

## 5. Binär-Härtung

Ein CI-Job prüft am Release-Binary (`scripts/check_binary.py`): Linux PIE, Full RELRO, nicht
ausführbarer Stack; Windows ASLR (High Entropy), DEP und Control Flow Guard
(`.cargo/config.toml`). Hinweis: `strip` entfernt Symbole und verkleinert die Datei; bei einem
Open-Source-Projekt erschwert das Reverse Engineering kaum, da der Quelltext öffentlich ist.

## Geheimstack (#383)

`pqkeep-platform` hat ein Feature `secret-stack` mit `secret_stack::run(size_kib, f)`: Es führt `f` auf einem eigenen Stack
aus (Guard-Page darunter, gegen Auslagerung gesperrt, aus Speicherabzügen ausgenommen), überschreibt danach den ganzen
Stack. Linux hält je Thread einen wiederverwendeten Stack und nutzt `memfd_secret`-Speicher (#480) mit `psm::on_stack`; Windows legt je Aufruf
einen Fiber mit eingeblendetem, gesperrtem Stack an. Ein Panic in `f` wird auf dem fremden Stack abgefangen und nach dem Zurückwechseln
weitergereicht; ein Überlauf endet abrupt an der Guard-Page. Gemessene Tiefen und empfohlene Größen stehen in
`secret_stack::sizes`. Danach löscht er die Vektorregister (#384, siehe unten). Heap-Speicher des Aufrufs deckt der Heap-Bereich ab (unten); nicht abgedeckt: Kopien im Kernel. Der Einbau erfolgt
schrittweise über `hardened::run` unter #382/#386 (AEAD seit Schritt 3) und nur dort, wo `tests/memory_residue.rs` und
`tests/secret_stack.rs` grün bleiben.

### `memfd_secret` für Geheimstack und Heap-Bereich (#480)

Unter Linux sind beide Bereiche `memfd_secret`-Speicher: Ihre Seiten sind aus der Direktabbildung des Kernels
entfernt, daher erreichen `/proc/<pid>/mem` (auch für root), `ptrace` und Kernel-Lesefehler über die
Direktabbildung sie nicht (Tests `the_secret_stack_cannot_be_read_through_proc_self_mem`,
`the_region_cannot_be_read_through_proc_self_mem`; der Rückstandsscanner verlangt für diese Bereiche `EIO`).
Sie werden nie ausgelagert, fehlen in Speicherabzügen und werden nach `fork` nicht vererbt. **Nicht**
abgedeckt sind Register und die `SecretBytes`-Puffer samt Argon2id-Arbeitsspeicher; diese bleiben per
`mlock` gesperrt.

Der Kernel rechnet den Speicher je Benutzer auf `RLIMIT_MEMLOCK` an; `CAP_IPC_LOCK` hebt das nicht auf. Ein
überschrittenes Kontingent meldet er erst beim ersten Zugriff (`SIGBUS`); PQKeep prüft deshalb jede Seite
vorher im Kernel und liefert stattdessen `Error::MemoryLock`, ohne Signalhandler und unabhängig von der
Signalmaske des Aufrufers (Test `a_taken_quota_is_refused_while_the_caller_blocks_sigbus`). **Fail-closed:** Ohne `memfd_secret` oder
Kontingent läuft nichts. Nur `--allow-without-secretmem` (Bibliothek:
`hardening::memlock::allow_without_secretmem`) erlaubt diesem Prozess nur gesperrten Speicher, mit Warnung;
scheitert auch das Sperren, bricht er weiterhin ab (Tests `tests/cli_secretmem_fallback.rs`,
`the_locked_fallback_needs_explicit_permission`, `the_fallback_never_returns_unlocked_memory`).

### Vektorregister (#384)

`clear_regs::clear_vector_registers()` setzt alle Vektorregister auf null; `secret_stack::run` ruft es bei jedem Verlassen
auf, auch nach einem Panic. `x86_64`: `vzeroall` (AVX) oder `pxor` auf xmm0–15; `aarch64`: `movi` auf v0–v31; andere
Architekturen verweigern den Bau, wenn dieses Modul gebaut wird (Feature `secret-stack`, `compile_error!`; allgemeine
Bauverweigerung: #404, Test `tests/test_unsupported_arch.py`; **unbelegt**: kein Mutationsergebnis, siehe QA1-CLAIM-001 in der
[Nachweis-Matrix](../security/EVIDENCE_MATRIX.md)). Alle Register sind als verändert erklärt, daher sichert und stellt der
Compiler die Register wieder her, die die ABI dem Aufrufer zusichert (Windows xmm6–15). Nicht abgedeckt: AVX-512
(zmm16–31, Maskenregister) und SVE. Nach einem Panic nutzt der Unwinder selbst Register; der Test verlangt dort nur,
dass das Muster des Aufrufs verschwunden ist. Der Test füllt jedes Register mit eigenem Muster, liest es als
Positivkontrolle zurück, löscht und liest erneut. `aarch64` wird nur in der CI gebaut und getestet, nicht auf einem
eigenen Gerät.

### Gesperrter Heap-Bereich (#384)

`secret_heap::scope(size_kib, f)` (Feature `secret-heap`) bedient alle Zuweisungen des aufrufenden Threads aus einem eigenen
Bereich, solange `f` läuft: `memfd_secret` (#480)/`VirtualAlloc`, nie ausgelagert, aus Speicherabzügen ausgenommen (Linux), im
Kindprozess nach `fork` nicht vorhanden (Linux), je Aufruf angelegt und danach vollständig überschrieben. Freigegebene Blöcke bis 1 MiB
werden sofort genullt und nach Zweierpotenz-Größenklassen wiederverwendet, nur vom Thread des Bereichs; so bleiben
Streaming-Leser (anfordern, nutzen, freigeben) begrenzt (#479). Das Programm setzt den
Allokator selbst (`#[global_allocator] static A: SecretAlloc = SecretAlloc;`); `pqkeep-platform` tut das nie. Das Crate `pqkeep`
tut es mit seinem Standard-Feature `secret-alloc`, siehe [Pflicht zum Allokator](#pflicht-zum-allokator). Der Rückgabewert
muss zeigerfrei sein (`Plain`: Zahlen, Felder, Tupel; `Vec`, `Box`, Referenzen und Rohzeiger werden zur Übersetzungszeit
abgelehnt, geprüft durch den [Plattform-Integrationstest](../../../platform/pqkeep-platform/tests/compile_fail_tests.rs)
unter Ubuntu x86_64 und Windows x86_64 mit Stable-Rust). Ein Panic in `f` wird mit fester Meldung weitergereicht, nachdem die Nutzlast im
Bereich verworfen wurde. Fail-closed: Ein voller Bereich liefert null (infallible Zuweisungen brechen den Prozess ab, `try_reserve` meldet den Fehler), ohne
`SecretAlloc` als globalen Allokator liefert `scope` `NotInstalled` und führt nichts aus, fehlender Dump-Ausschluss oder fehlendes
Leeren im Kindprozess (Linux) lässt die Bereitstellung scheitern, und eine nach dem Aufruf noch lebende Zuweisung (Zwischenspeicher,
`Box::leak`, anderer Thread) beendet den Prozess, bevor der Bereich berührt wird. Ein Panic wird nur bei Unwinding weitergereicht;
ein panickender Nutzlast-Destruktor bricht ab. Gemessener Bedarf und empfohlene Größen stehen in `secret_heap::sizes` (ML-DSA-87 etwa 183 KiB, AES-256-GCM
etwa 8 KiB, Argon2id ein Block von `memory_kib`).
`secret_heap::outside(f)` lässt Puffer, die sich selbst sperren und überschreiben (`SecretBytes` und Verwandte), innerhalb eines Bereichs aus dem System zuweisen; nur die Zwischenspeicher des Anbieters bleiben im Bereich (#386, Schritt 1).
Nicht abgedeckt: andere Threads (Argon2 `parallel`; den `rayon`-Pool vor dem ersten Aufruf im Bereich starten), `async`,
die eigenen `SecretBytes` von PQKeep (sie sperren Seiten selbst und gehören außerhalb eines Bereichs), Kopien im Kernel.
Der Test (`tests/secret_heap.rs`) zeigt das Muster im gesperrten Bereich, solange der Aufruf läuft (Positivkontrolle), und
danach nirgends, und prüft Erschöpfung, eine liegen gebliebene Zuweisung und den Standard-Panic-Hook in Kindprozessen.
Aufgerufen über `hardened::run` (AEAD seit #386 Schritt 3).

### Eintrittspunkt `hardened::run` (#386, Schritt 2)

`pqkeep_platform::hardened::run(kind, f)` (Feature `hardened`) führt `f` auf dem Geheimstack mit gesperrtem Heap-Bereich aus und löscht danach
Stack, Bereich und Vektorregister. `Kind` (`Aead`, `Kdf { memory_kib }`, `Kem`, `Dsa`) wählt die Größen aus den `sizes`-Tabellen beider Module (ML-KEM: Heap-Bedarf noch nicht gemessen, es gilt der Wert von ML-DSA). Der Heap-Bereich liegt innen, weil der Stack-Pool eigene Blöcke anlegt, die den Bereich überleben würden. Fehler (`HardenedError`) treten vor dem Lauf auf, auch `NotInstalled` ohne `SecretAlloc`. Es gelten die Grenzen beider Teile. Seit Schritt 3 ruft AEAD ihn auf (unten).

### AEAD über `hardened::run` (#386, Schritt 3)

Schlüsselaufbau (`aead::cipher`), Verschlüsseln (`aead::seal_locked`, vom Stream-Format auch je Block genutzt) und
Entschlüsseln (`aead::open`, `Stream::open`) von AES-256-GCM laufen in `hardened::run(Kind::Aead, …)`. Chiffrierzustand
(`SecretState`) und Klartextpuffer (`SecretBytes`) sind vor dem Aufruf gesperrt; innen läuft nur die Rechnung, zurück kommen
nur ein Erfolgsflag und der Tag (zeigerfrei). Scheitert die Bereitstellung, ist das ein Fehler, nie ein ungeschützter Lauf:
`Error::AllocatorMissing` ohne `SecretAlloc`, sonst `Error::MemoryLock`. Jeder Aufruf sperrt zusätzlich einen frischen
Heap-Bereich von 64 KiB und läuft auf einem Geheimstack von 64 KiB; unter Linux bleibt der gelöschte Stack je Thread zur
Wiederverwendung gesperrt, jeder Thread, der AEAD genutzt hat, belegt also 64 KiB des Sperrbudgets. Aufrufe dürfen nicht verschachtelt werden: Unter Windows scheitert ein `hardened::run` in einem anderen (oder in
`secret_stack::run`), weil der Thread schon ein Fiber ist (`Error::MemoryLock`); spätere Ketten dürfen AEAD deshalb nicht in
einen eigenen gehärteten Lauf einschließen. Andere Zielsysteme als Linux und Windows haben keinen Eintrittspunkt; dort läuft AEAD direkt wie vor #386. Die mitgelieferten AES/GCM-Patches bleiben, bis Schritt 4 sie einzeln entfernt; `tests/memory_residue_aead_stack.rs`
muss dann grün bleiben.

### Pflicht zum Allokator

Der gesperrte Heap-Bereich braucht `SecretAlloc` als globalen Allokator des Programms. Die Bibliothek `pqkeep` setzt ihn mit
dem Feature `secret-alloc` (Standard) selbst; CLI, Server und Bibliotheksnutzer mit Standard-Features verhalten sich daher
gleich. Ohne das Feature muss ein Programm selbst `#[global_allocator] static A: SecretAlloc = SecretAlloc;` deklarieren,
sonst scheitert jede AEAD-Operation mit `Error::AllocatorMissing` (fail-closed, kein schwächerer Weg). Die Binärdateien von
`pqkeep` bauen ohne das Feature nicht; eine reine CLI ohne Netzwerkcode entsteht mit
`--no-default-features --features secret-alloc`. Programme mit eigenem globalen Allokator (z. B. `mimalloc`) können ihn noch
nicht mit `SecretAlloc` kombinieren (#402).

Die Positivkontrolle der Stackprobe hält ihren Testschlüssel nach der Rückkehr aus AEAD
während der Suche lebend. Ein verlassener Frame ist keine zuverlässige Kontrolle:
Spätere Aufrufe können ihn überschreiben. Nach dem geschützten Aufruf sind weiterhin
null Treffer auf dem Aufruferstack erforderlich; eine fehlende Positivkontrolle wird
weder akzeptiert noch übersprungen.

Unter Linux fragt die Testprobe die tatsächlichen eigenen pthread-Stackgrenzen
über einen schreibfreien, per Feature begrenzten Plattform-Testadapter ab. Eine
`/proc`-VMA wird nicht mit dem Threadstack gleichgesetzt. Jede Suche schneidet
aktuelle lesbare Mappings mit diesen Grenzen und verbindet benachbarte Teile,
damit Grenztreffer erhalten bleiben. Lesefehler führen zum Fehler, nie zu einem
vermeintlichen Nulltreffer einer unvollständigen Messung. Die drei isolierten
FFI-Blöcke lesen bzw. zerstören nur eigene Attributobjekte; keine Threadeinstellung
wird verändert. Siehe [pthread_getattr_np](https://man7.org/linux/man-pages/man3/pthread_getattr_np.3.html).
Die gezielte Stackregression läuft vor den unveränderten vollständigen CI-Suiten
über den bestehenden freigegebenen Runner mit eigenem Prozess-Sperrbudget.

## Tests

`tests/hardening_*.rs` und `src/hardening/memlock_tests.rs`: Sperren und Freigeben (Linux zusätzlich
über `VmLck` in `/proc/self/status`), gemeinsame Seiten mit Zähler, Abweisung bei verbotenem
Sperren (`RLIMIT_MEMLOCK` = 0), Core-Dump-Grenze und „nicht dumpbar“ nach dem Start.
Die [Auditproben](../../en/security/SECRET_LIFETIME_TESTS.md) trennen gemessene Restkopien von behobenen Pfaden.

---

`tests/memory_residue.rs` (#385) ist der Rückstandstest: Nach ML-KEM-1024, ML-DSA-87, AES-256-GCM und Argon2id über die
echten Codepfade durchsucht er den Prozessspeicher (Linux: `/proc/self/smaps` und `mem`; Windows: `VirtualQuery` und das
Working-Set-Bit `Locked`, Scanner in `pqkeep-platform` hinter dem Feature `residue-scan`) nach 16-Byte-Mustern von Seed,
Schlüssel, Passphrase und abgeleiteten Geheimnissen, solange die Objekte leben und nach dem Freigeben. Treffer in
gesperrten Seiten sind erlaubt, Treffer anderswo lassen den Test fehlschlagen. Unvollständiges Lesen oder eine
fehlgeschlagene Speicherbereichsabfrage macht die Messung ungültig; Muster über benachbarte Bereiche werden erfasst.
Linux-Guard-Seiten, die glibc innerhalb einer als beschreibbar gelisteten Zuordnung anlegt, werden nur bei gesetztem
Guard-Marker in `/proc/self/pagemap` (Bit 58) ausgeschlossen; eine fehlende Pagemap-Antwort macht die Messung ungültig.
Diesen Marker meldet der Kernel erst ab Linux 6.15. Legt eine glibc solche leichten Guards unter Linux 6.13/6.14 an,
bleibt der unmarkierte Guard im Scan, das Lesen scheitert und der Rückstandstest scheitert fail-closed (eine unlesbare
Seite gilt nie als Guard). Die Rückstandstests daher auf einem Kernel ≥ 6.15 oder mit einer glibc mit herkömmlichen
Guard-Zuordnungen ausführen.
Die Muster liegen nur invertiert vor; eine absichtliche Heap-Kopie dient als Positivkontrolle. Prozessweite
Rückstandsfälle laufen in der CI einzeln, weil andere Testthreads während einer Messung Bereiche entfernen können.
Die Probe liest Stack und Heap über flüchtige Rohzeigerzugriffe, ohne Slices über die Messbytes zu bilden.
Nicht bewertet: der Stack des Testthreads, Werte nur während der Operation, Kopien im Kernel, Auslagerung und Dumps.
Die alten Belege zu #385/#386/#403 müssen am finalen Stand unter Linux und Windows neu erhoben werden (#413).

`tests/memory_residue_aead_stack.rs` (#386) bewertet zusätzlich den Stack des aufrufenden Threads: Nach `aead::seal` und
`aead::open` mit Schlüssel und Klartext in `SecretBytes` darf kein 16-Byte-Präfix des Schlüssels (zugleich Rundenschlüssel 0)
oder des Klartexts auf diesem Stack oder sonst außerhalb gesperrter Seiten liegen; eine absichtlich lebende Stack-Kopie ist
die Positivkontrolle.

Die Arbeitsnotizen des Secret-Lebensdauer-Audits (#147: Arbeitsbereiche, Owner, geliehene Codecs) liegen im [Archiv](../../en/security/archive/MEMORY_HARDENING_147_NOTES.md).
