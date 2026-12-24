# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning: [Semantic Versioning](https://semver.org/) (pre-1.0: formats and options may still change).

## [Unreleased]

### Removed
- **Built-in sandbox** (Landlock and seccomp, option `--no-sandbox`). This is **less protection**: PQKeep no
  longer confines an exploited bug. [SERVER.md](docs/en/user/SERVER.md) has a tested systemd unit with similar
  limits; a call in a terminal has no replacement. Kernels before 6.12 now work if they offer `memfd_secret`.
- **Weekly preview builds.**
- **REST API** (`pqkeep serve`, feature `api`) with all network code.
- **Own file format** `.pqkf` (`encrypt`, `decrypt`, `check`, `list`).
- **Own signature format** `.pqsig` (`sign`, `verify`).
- **Own key kinds** ML-KEM, ML-DSA and AES-256 (`generate`, `export`).
- **Factor file** and key container version 2 (`factor`).
- **German documentation** except the README.

### Fixed
- **age encryption to a full disk:** a short write inside the header is continued and reported as `StorageFull`
  instead of an unspecific I/O error.
- **age and OpenPGP sources** (#397): encrypting and signing abort with `source_changed` if the source
  file changes while it is read, even at equal length.
- **Generated passphrase and key files** (#397): `pqkeep passphrase` writes directly to stdout instead of
  leaving a copy in an unlocked buffer, and reports a write error instead of panicking. Key files must be
  regular files (links are fine): a named pipe is refused instead of blocking forever, and so are process
  substitution and a piped `/dev/stdin`.

### Changed
- **Argon2id runs on one thread** and new keys use `p` = 1 instead of the number of cores: the protection of
  secret memory ends at other threads. Creating and opening a key takes longer on machines with several cores.
  Keys with a higher `p` can still be opened.
- **Library split:** the key container is the crate `crates/pqkeep-container`, age files are `crates/pqkeep-age`,
  OpenPGP is `crates/pqkeep-openpgp`, the program is `crates/pqkeep-cli`; the package `pqkeep` still offers their modules.
- **Library API for key algorithms:** `KeyAlgorithm` is a description instead of an enum, with `AGE_HYBRID` and
  `PGP_HYBRID` as its two values. Reading a key file takes the accepted algorithms, e.g. `KEY_ALGORITHMS`.
- **Library API for passphrases:** `assess` is a function and can fail, `StrongPassphrase` reports `CheckError`, and
  the key container accepts `StrongPassphrase` or, visibly, `UncheckedPassphrase`.
- **Global allocator** (#402): the library no longer installs `SecretAlloc`, the feature `secret-alloc` is gone.
  Programs using the library declare it themselves; without it operations fail with `Error::AllocatorMissing`.
- **License of the hardening library:** `crates/secretrun` is `MIT OR Apache-2.0`; everything else stays Apache-2.0.
- **Secret stack and heap in `memfd_secret`** (#480): removed from the kernel's direct map, unreadable through
  `/proc/<pid>/mem` even for root. Its quota counts per user against `RLIMIT_MEMLOCK`, `CAP_IPC_LOCK` does not
  lift it; if it is missing or exhausted PQKeep stops. New option `--allow-without-secretmem` (weaker, with a
  warning) and memlock templates for limits.d and systemd; PQKeep never raises the limit itself. See
  `docs/en/user/INSTALL.md`. DE: **Geheimstack und -Heap in `memfd_secret`** (#480): auch für root nicht über
  `/proc/<pid>/mem` lesbar; bei fehlendem Kontingent Abbruch, schwächer nur mit `--allow-without-secretmem`;
  Vorlagen für limits.d und systemd liegen bei.
- **MSRV 1.89** (was 1.88), needed by rPGP 0.23 for OpenPGP RFC 9980 (#479). DE: **MSRV 1.89** (vorher 1.88), nötig für rPGP 0.23 (OpenPGP RFC 9980, #479).
- **Locked heap region reuses freed blocks** (#479): blocks up to 1 MiB are wiped on release and reused by
  size class, only by the thread owning the region, so streaming providers (e.g. OpenPGP decryption) no
  longer exhaust the region for large inputs. DE: **Gesperrter Heap-Bereich verwendet freigegebene Blöcke
  wieder** (#479): genullt, nach Größenklassen, nur vom eigenen Thread; große Streams erschöpfen ihn nicht mehr.

### Added
- **OpenPGP expiry and revocation** (#499): encryption refuses expired or revoked certificates and subkeys;
  `pgp verify` accepts a signature only if the key was valid when it was made, and never from a key revoked
  as compromised; `--strict` also requires the key to be valid now. DE: **Ablauf und Widerruf bei OpenPGP**
  (#499): kein Verschlüsseln an abgelaufene oder widerrufene Zertifikate; `pgp verify` prüft die Gültigkeit
  zum Signaturzeitpunkt, `--strict` zusätzlich die jetzige.
- **OpenPGP with post-quantum hybrid** (#479): `pqkeep pgp keygen|export|encrypt|decrypt|sign|verify`
  with RFC 9980 (ML-DSA-65+Ed25519, ML-KEM-768+X25519) via rPGP 0.23 on PQKeep's patched providers.
  Keys live only in the PQKeep container (`PGP-MLDSA65ED25519-MLKEM768X25519`); an own fuzzed pre-filter
  refuses everything but RFC 9980 v6 packets before rPGP parses them. See `docs/en/user/PGP.md`.
  DE: **OpenPGP mit Post-Quanten-Hybrid** (#479): RFC-9980-Schlüssel nur im PQKeep-Container,
  Vorprüfung lässt nur RFC-9980-v6-Pakete zu rPGP.
- License policy: `deny.toml` also allows Zlib (zlib-rs via rPGP's flate2).
- **age interoperability** (#478): `pqkeep age keygen|import|recipient|encrypt|decrypt` for the hybrid
  age recipient `mlkem768x25519` (ML-KEM-768 + X25519). Identities live only in the PQKeep key container
  (algorithm `AGE-MLKEM768X25519`), never as plaintext files; output only after the authenticated end.
  Provider: age 0.13.0 with documented patches (no i18n, scrypt/P-256 tag recipients off, no NIST
  curves); its full upstream test suite incl. the C2SP test kit runs in CI. See `docs/en/user/AGE.md`.
  DE: **age-Interoperabilität** (#478): hybride age-Dateien `mlkem768x25519`; Identitäten nur im
  PQKeep-Schlüsselcontainer, nie im Klartext.

### Fixed
- **Debian packages build again**: the license collection stopped at three dependencies of age and rPGP
  (`cookie-factory`, `io_tee`, `crc-catalog`) whose texts are missing from the crate or lie in `LICENSES/`.
  `LICENSES/` is read now, missing texts are supplied per exact version in `packaging/licenses/`, and the
  release workflow also runs on pull requests that change `Cargo.lock`. DE: **Debian-Pakete bauen wieder**:
  `LICENSES/` wird gelesen, fehlende Lizenztexte liegen je Version in `packaging/licenses/`; der
  Release-Lauf startet auch bei Änderungen an `Cargo.lock`.

## [0.2.0-beta.1] – 2026-12-18

First beta of the 0.2 line: **PQKeep is now a Linux tool** (server first, ADR
`docs/en/development/ADR_LINUX_SERVER_FIRST.md`). **Not audited, not FIPS 140 validated – do not use for
secrets you cannot afford to lose.**

### Removed (breaking)
- **Windows support** (#477, #475, #485): no Windows builds or release archives any more; every target other
  than Linux x86_64/aarch64 refuses to build (`compile_error!`, test `tests/test_unsupported_os.py`). The
  release consists of four artifacts (Linux archives x86_64/ARM64, Debian packages amd64/arm64).
- **Desktop front ends** (#476, #484): terminal menu, guided flows, dialog windows, file-manager context menu
  (`pqkeep integrate`, `pqkeep context`) and `pqkeepw`. Without arguments the CLI shows its help.
  Context-menu entries created by older versions remain user data; remove them with the older version
  or by hand.
- The Windows and desktop code is kept, frozen until after 1.0, in the branch `archive/windows-desktop`
  and the signed tag `archive-windows-desktop-2026-12`.
  DE: **Windows-Unterstützung und Desktop-Oberflächen entfernt** (#484, #485): Nur noch Linux
  x86_64/aarch64 baut; Menü, geführte Abläufe, Dialoge, Kontextmenü (`integrate`, `context`) und
  `pqkeepw` entfallen. Der Code liegt eingefroren im Zweig `archive/windows-desktop`.

### Security
- **Token file checks** (#129, #468): `serve --token-file` refuses a token file owned by another account
  or writable by other accounts (whoever can change it could plant their own token).
- **Only own leftovers are removed** (#465, #470): cleanup reopens each leftover, checks identity and owner
  (UID) on the bound handle and refuses foreign objects.
- **Consent before secret work on unprotected targets** (#460, #462): interactive `generate` and
  single-source `decrypt` probe the target directory before asking for a passphrase or factor file;
  targets without effective private permissions (e.g. FAT) need confirmation or
  `--allow-unprotected-target`, otherwise exit code 8.
  DE: **Sicherheit:** Token-Datei-Prüfung (#468), nur eigene Reste werden entfernt (#470), Rückfrage vor
  geheimer Arbeit auf ungeschützten Zielen (#462).

### Changed
- Exit code 6 (`no_windows`) is **reserved**: no longer issued and never reused (stable interface).
- Minimum Linux kernel 6.12 (Landlock ABI 6) and glibc 2.35 documented as requirements (#461).
- The platform crate refuses unsupported targets too (#404, #466).
- Dependencies: getrandom 0.4.4, dialoguer 0.12.1, trybuild 1.0.127 (tests), CodeQL actions (#486–#489).

### Known limitations
- No external audit; libraries implement FIPS 203/204 but are not FIPS 140 validated.
- Secret memory protection is best effort beyond page locking, dump exclusion and zeroing; encrypted
  memory (`memfd_secret`, key shielding, #480, #481) is planned.
- Hybrid KEM (classical + ML-KEM, #56) and age/OpenPGP interoperability (#478, #479) are planned for the
  0.2 line.

## [0.1.0-beta.9] – 2026-12-11

Seventh published beta. `v0.1.0-beta.8` was tagged but not released: the release smoke test failed
because the Linux sandbox is now strict (#411) and the build runners only have kernel 6.8. **Not audited, not FIPS 140 validated – do not use for secrets you cannot afford to lose.**

### Security
- **GHSA-6j9f-7455-2j72 – file races fixed** (#338, affected: up to beta.7): in a source or target
  directory that other accounts may write to, another local account could make PQKeep remove or
  replace a foreign object during cleanup, publish over a target created in between, read a swapped
  source directory, follow a link swapped in for a factor or passphrase file (Windows) or delete a
  swapped leftover. All four parts of #338 are fixed and backed by tests on Linux and Windows;
  details in `docs/en/security/FILE_IO_RACES.md`.
- **serde_json 1.0.157** (RUSTSEC-2026-0649, RUSTSEC-2026-0650, #435).
- **Fail closed for secret memory** (#411, #446): sensitive stacks and secret heap pages are used only
  after locking and dump exclusion succeeded (Linux: `mprotect`, `mlock`, `MADV_DONTDUMP`,
  `MADV_WIPEONFORK`; Windows: committed, locked fiber stack with guard page, wiped before release);
  a partial or missing Linux sandbox stops before private processing; failed releases are no longer
  treated as success. The vendored serde_json, argon2, hmac and region patches wipe rejected and
  final scratch data on every path.
  DE: **Fail-closed für geheimen Speicher** (#411, #446): Sensible Stacks und geheime Heap-Seiten
  werden nur genutzt, wenn Sperren und Dump-Ausschluss gelungen sind; eine teilweise oder fehlende
  Linux-Sandbox bricht vor privater Verarbeitung ab; gescheiterte Freigaben gelten nicht mehr als
  Erfolg. Die Vendor-Patches für serde_json, argon2, hmac und region löschen abgelehnte und finale
  Zwischendaten auf allen Wegen.

### Changed
- **Strict Linux sandbox** (#411): PQKeep now needs full Landlock (ABI 6, kernel 6.12 or newer) and full
  seccomp and stops before any private processing otherwise. On older kernels (e.g. Ubuntu 24.04 with
  6.8, Debian 12) it refuses with "sandbox could not be enabled"; `--no-sandbox` runs it without the
  sandbox (with a warning, in a terminal after confirmation). Release smoke tests check this refusal
  on older kernels (`scripts/release_sandbox.py`).
  DE: **Strenge Linux-Sandbox** (#411): PQKeep verlangt volles Landlock (ABI 6, Kernel ab 6.12) und
  volles seccomp und bricht sonst vor jeder privaten Verarbeitung ab. Auf älteren Kerneln (z. B.
  Ubuntu 24.04 mit 6.8, Debian 12) kommt „Sandbox konnte nicht aktiviert werden“; `--no-sandbox`
  startet ohne Sandbox (mit Warnung, im Terminal nach Bestätigung). Die Release-Rauchtests prüfen
  diese Ablehnung auf älteren Kerneln.

### Known limitations
- No external audit; cryptographic crates are 0.x versions.
- Linux kernels older than 6.12 need `--no-sandbox` (see "Changed").
- Format v4 files cannot be opened by beta.1 to beta.4; anonymous recipients are EXPERIMENTAL (#340).
- Windows: no sandbox; binary not yet Authenticode-signed; window and context menu flows not hand-tested (#259);
  secret outputs (decrypted data, key and factor files) inherit the target directory's access list, and FAT
  has no permissions there – decrypt only into your own folders until #412.
- Only Linux and Windows are supported; other operating systems refuse to build (#404).
- After a kill on Windows, for directory targets or on file systems without `O_TMPFILE` a temporary file with
  a hidden name may remain; full-disk encryption is recommended.
- ARM64 with 64 KiB pages is untested (#163).
- See `docs/en/security/SECURITY_REVIEW.md` and `docs/en/reference/THREAT_MODEL.md`.

- **File races, part 4** (#338): removing leftovers after the question only deletes the object that
  was inspected (a name swapped in between is left alone); the Thunar integration creates its backup
  exclusively and never follows a link; the desktop integration and the Windows manifest use their
  own random temporary name and no longer delete a concurrent run's file. New library type
  `files::Leftover`.
  DE: **Datei-Races, Teil 4** (#338): Das Entfernen von Resten nach der Rückfrage löscht nur das
  geprüfte Objekt (ein dazwischen getauschter Name bleibt unberührt); die Thunar-Integration legt
  ihre Sicherung exklusiv an und folgt nie einem Link; Desktop-Integration und Windows-Manifest
  nutzen einen eigenen zufälligen Temporärnamen und löschen nicht mehr die Datei eines gleichzeitigen
  Laufs. Neuer Bibliothekstyp `files::Leftover`.

- **File races, part 3** (#338): each source is recorded from one observation (kind, identity and
  length), and the identity of a selected directory is the one its listing is checked against – a
  directory swapped in between aborts with "source changed". Factor and passphrase files no longer
  follow a link swapped in on Windows; a link is refused as "not a regular file" on Linux and
  Windows. Builds for operating systems other than Linux and Windows now fail on purpose (#404).
  DE: **Datei-Races, Teil 3** (#338): jede Quelle wird aus einer Messung erfasst (Art, Identität,
  Länge), und die Identität eines ausgewählten Ordners ist die, gegen die seine Auflistung geprüft
  wird – ein dazwischen getauschter Ordner bricht mit „Quelle geändert“ ab. Faktor- und
  Passphrase-Dateien folgen unter Windows keinem dazwischen gesetzten Link mehr; ein Link wird unter
  Linux und Windows als „keine reguläre Datei“ abgelehnt. Builds für andere Betriebssysteme als
  Linux und Windows schlagen jetzt absichtlich fehl (#404).

- **File races, part 2** (#338): writing to FAT media works again – vfat reports `EPERM` for hard
  links, which is now treated as "no hard links"; before, every output on a FAT medium failed with
  "permission denied". Without `renameat2(RENAME_NOREPLACE)` (e.g. FAT) the "check, then rename"
  fallback is used only in directories where no other account can create entries (sticky directories
  included); a FAT medium mounted writable for all accounts is refused with a clear message. Secret
  outputs (decrypted data, key, rekey and factor files) are refused with a clear message where other
  accounts could read them, e.g. a FAT medium mounted with `fmask`/`dmask` 022; mount it for your
  account only (e.g. `umask=077`). Rekey stays strict.
  DE: **Datei-Races, Teil 2** (#338): Schreiben auf FAT-Datenträger funktioniert wieder – vfat meldet
  bei Hardlinks `EPERM`, das jetzt als „keine Hardlinks“ gilt; vorher scheiterte jede Ausgabe mit
  „Zugriff verweigert“. Ohne `RENAME_NOREPLACE` wird „prüfen, dann umbenennen“ nur in Ordnern
  genutzt, in denen kein fremdes Konto Einträge anlegen kann (auch Sticky-Ordner); geheime Ausgaben
  (Entschlüsseltes, Schlüssel-, Rekey-, Faktordateien) werden mit klarer Meldung abgelehnt, wo andere
  Konten sie lesen könnten (z. B. FAT mit `fmask`/`dmask` 022; Abhilfe `umask=077`); ein für alle beschreibbar eingehängter FAT-Datenträger wird mit
  klarer Meldung abgelehnt. Rekey bleibt streng.

- **File races, part 1** (#338): fixes the three races confirmed in the overall review. On
  Linux, key files, factor files and the named file fallback are no longer staged, and key files
  are no longer replaced, in directories where other accounts can rename or replace entries
  (owned by another account, or without the sticky bit writable by others, by a group other than
  the user's own private group, or via an access ACL); refused with a clear message before the
  affected file is staged or replaced (an in-place rekey may already have written its backup).
  Root's sticky directories such as `/tmp` and own directories whose group is the user's
  private group (umask 0002) without a write-mask ACL stay usable (limit: another account
  sharing the primary GID is not detected). On Linux, folder decryption
  never adopts a substituted directory that has content (checked via the opened descriptor) and
  empties its temporary directory via its own descriptor; without `/proc/self/fd` folder output is
  refused in foreign-writable directories; Windows cleans up via
  handles. The CLI sandbox now also allows `fgetxattr` (extended
  attributes of already opened files only) to detect ACLs.
  DE: **Datei-Races, Teil 1** (#338): behebt die drei in der Gesamtprüfung bestätigten Rennen.
  Unter Linux keine benannten Zwischendateien und kein Ersetzen von Schlüsseldateien mehr in
  Ordnern, in denen andere Konten Einträge umbenennen oder ersetzen können (fremder Eigentümer,
  oder ohne Sticky-Bit beschreibbar für andere, für eine andere als die eigene private Gruppe
  oder per Zugriffs-ACL); klare Meldung, bevor die betroffene Datei angelegt oder ersetzt wird
  (ein Rekey an Ort und Stelle kann seine Sicherung schon geschrieben haben). Sticky-Ordner von
  root wie `/tmp` und eigene Ordner mit privater Gruppe (umask 0002) ohne ACL mit Schreibmaske
  bleiben nutzbar (Grenze: ein anderes Konto mit derselben primären GID wird nicht erkannt). Unter
  Linux übernimmt die Ordner-Entschlüsselung nie einen untergeschobenen
  Ordner mit Inhalt (geprüft über den geöffneten Deskriptor) und leert ihren Temporärordner über
  den eigenen Deskriptor; ohne `/proc/self/fd` wird die Ordnerausgabe in fremd beschreibbaren
  Ordnern abgelehnt. Windows räumt über Handles auf. Die
  CLI-Sandbox erlaubt zusätzlich `fgetxattr` (erweiterte Attribute nur geöffneter Dateien) zur
  ACL-Erkennung.

- **Security: serde_json 1.0.157** (#435): RUSTSEC-2026-0649 and RUSTSEC-2026-0650. The patched
  `vendor/serde_json` (feature `raw_value`, enabled by `axum`) and the test-only registry copy move
  from 1.0.154 to 1.0.157; PQKeep's patches re-applied cleanly, upstream tests pass. PQKeep itself
  deserializes untrusted API requests into typed structures, not `Value`/`RawValue`; both advisories
  were reproduced at library level (tests/serde_json_rustsec.rs).
  DE: **Sicherheit: serde_json 1.0.157** (#435): RUSTSEC-2026-0649/-0650. Das gepatchte
  `vendor/serde_json` (Feature `raw_value` über `axum`) und die Registry-Kopie nur für Tests gehen
  von 1.0.154 auf 1.0.157; die PQKeep-Patches ließen sich sauber neu anwenden, die Upstream-Tests
  bestehen. PQKeep selbst deserialisiert fremde API-Anfragen in typisierte Strukturen, nicht in
  `Value`/`RawValue`; beide Meldungen sind auf Bibliotheksebene nachgestellt.

- **Native path owner prerequisite** (#147): add a fallible, prelocked ConfidentialPath
  owner with lossless native encoding and redacted Debug. Existing production path
  consumers remain unchanged; this does not close R7/R8.
  DE: **Vorbereitung nativer Pfadowner** (#147): falliblen, vorab gesperrten ConfidentialPath
  mit verlustfreier nativer Kodierung und redigiertem Debug ergänzen. Produktive
  Pfadverbraucher bleiben unverändert; R7/R8 bleiben offen.

- **Random-name protection** (#147): lock entropy, encoding state and name bytes before
  private filling; `random_name()` returns fallible ConfidentialText. Propagate target
  metadata errors instead of treating every error as a free name.
  DE: **Zufallsnamenschutz** (#147): Entropie, Kodierzustand und Namensbytes vor Befüllung
  sperren; fallibler ConfidentialText-Rückgabewert. Ziel-Metadatenfehler weitergeben.

- **Factor-file creation** (#147): preserve an existing temporary file when exclusive creation
  fails. Error cleanup now starts only after this operation successfully creates its own file.
  DE: **Faktordatei-Erzeugung** (#147): Eine vorhandene temporäre Datei bleibt erhalten, wenn
  exklusives Anlegen scheitert. Fehlerbereinigung beginnt erst nach erfolgreichem eigenem Anlegen.

- DE: **Reste abgebrochener Läufe** (#338): Nach einem erfolgreichen Ver- oder Entschlüsseln meldet
  PQKeep ältere temporäre Reste neben dem Ziel (z. B. nach Absturz oder Stromausfall) und entfernt sie
  nach Rückfrage (Vorauswahl Nein); mit `--batch` nur ein Hinweis, im Kontextmenü als Dialog.
  EN: **Leftovers of aborted runs** (#338): after a successful encryption or decryption PQKeep reports
  older temporary leftovers next to the target (e.g. after a crash or power loss) and removes them on
  request (default no); with `--batch` only a notice, in the context menu as a dialog.

- DE: **Quellen race-sicher lesen** (#338): Beim Verschlüsseln wird die Identität jeder Datei und jedes
  Ordners festgehalten; Ordner werden über ihr Handle aufgelistet, Dateien ohne Symlink-Folgen geöffnet
  und geprüft. Wird eine Quelle zwischendurch gegen einen Symlink getauscht oder ersetzt, bricht PQKeep ab
  („Quelle geändert“) und schreibt nichts.
  EN: **Race-safe reading of sources** (#338): encryption records the identity of every file and
  directory; directories are listed via their handle, files opened without following symlinks and
  checked. If a source is swapped for a symlink or replaced in between, PQKeep aborts ("source changed")
  and writes nothing.

- **Linux process protection** (#147): read back core limits and dumpability after hardening;
  the CLI refuses before argument/password processing if protection cannot be verified.
  DE: **Linux-Prozessschutz** (#147): Core-Limits und Dumpability nach Härtung zurücklesen;
  ohne nachgewiesenen Schutz bricht die CLI vor Argument-/Passwortverarbeitung ab.

## [0.1.0-beta.7] – 2026-11-29

Sixth published beta. **Not audited, not FIPS 140 validated – do not use for secrets you cannot afford to lose.**

### Security
- **GHSA-9vh5-2vch-2r68 – now also fixed on Windows** (Linux was fixed in beta.6): the temporary output of
  `decrypt` can no longer be swapped in a target directory other users may write to.

### Known limitations
- No external audit; cryptographic crates are 0.x versions.
- Format v4 files cannot be opened by beta.1 to beta.4; anonymous recipients are EXPERIMENTAL (#340).
- Windows: no sandbox; binary not yet Authenticode-signed; window and context menu flows not hand-tested (#259).
- After a kill on Windows, for directory targets or on file systems without `O_TMPFILE` a temporary file with
  a hidden name may remain; full-disk encryption is recommended.
- Sources are still checked by path before opening; a symlink swapped in by an attacker with write access to
  the source directory is a documented limit until #338 PR 4.
- ARM64 with 64 KiB pages is untested (#163).
- See `docs/en/security/SECURITY_REVIEW.md` and `docs/en/reference/THREAT_MODEL.md`.

- DE: **Sicherheit (GHSA-9vh5-2vch-2r68, Windows):** Auch unter Windows wird die Temporärausgabe jetzt
  über Handles geschützt: ohne „Löschen teilen“ geöffnet (andere können sie nicht umbenennen oder
  ersetzen), Temporärordner mit geschützter Zugriffsliste (nur Eigentümer, SYSTEM) und
  Eigentümerprüfung, Veröffentlichen und Überschreiben per Handle ohne Ersetzen, danach Prüfung.
  EN: **Security (GHSA-9vh5-2vch-2r68, Windows):** the temporary output is now protected via handles on
  Windows too: opened without delete sharing (others cannot rename or replace it), temporary
  directories with a protected access list (owner, SYSTEM) and an owner check, publication and
  overwrite via the handle without replacing, verified afterwards.

- DE: **Kein benannter Rest nach Kill** (#338, Linux): Datei- und Stromziele (`decrypt`, `encrypt`
  als `.pqkf`) entstehen als namenlose Datei (`O_TMPFILE`) und bekommen ihren Namen erst nach voller
  Prüfung; wird PQKeep vorher beendet, bleibt nichts im Zielordner. Rückfall auf den bisherigen Weg,
  wo das Dateisystem es nicht kann.
  EN: **No named leftover after a kill** (#338, Linux): file and stream targets (`decrypt`, `encrypt`
  to `.pqkf`) are created as an unnamed file (`O_TMPFILE`) and get their name only after full
  verification; if PQKeep is stopped before, nothing remains in the target directory. Falls back to
  the previous way where the file system cannot.

## [0.1.0-beta.6] – 2026-11-28

Fifth published beta (`v0.1.0-beta.5` was tagged but never released: the Debian packaging step
stopped because the same crate version came from two sources – fixed below). **Not audited, not FIPS 140 validated – do not use for secrets you cannot afford to lose.**

### Release tooling
- DE: Lizenzdatei des Debian-Pakets: dieselbe Crate-Version aus zwei Quellen (Vendor-Kopie und crates.io,
  hier `base64ct 1.8.3`) wird einmal aufgeführt, nur bei gleicher Lizenz und gleichen Lizenzdateien;
  sonst Abbruch wie bisher. EN: Debian license file: the same crate version from two sources (vendored
  copy and crates.io, here `base64ct 1.8.3`) is listed once, only with the same license and license
  files; otherwise it aborts as before.

### Security
- **GHSA-9vh5-2vch-2r68 (Linux/Unix fixed, Windows still affected):** in a target directory other users
  may write to (no sticky bit), the temporary output of `decrypt` could be swapped. Fixed on Linux by
  handle-based output (see the first entry below). On **Windows** decrypt only into directories that
  only you can write to until the Windows fix follows (#338).

### Known limitations
- No external audit; cryptographic crates are 0.x versions.
- **Format v4** (streams, padding, anonymous recipients, hidden sender, `--privacy high`) cannot be
  opened by beta.1 to beta.4 (they report "unsupported"). Without these options files are written as
  before (v1–v3).
- **Anonymous recipients are EXPERIMENTAL** (#340): anonymity of ML-KEM is proven for Kyber round 3 but
  not yet established for FIPS 203. `--privacy high` includes them (ML-KEM-1024 only) with a warning;
  deselect with `--no-anonymous-recipients` or via the question in menu and context menu.
- Windows: no sandbox, no own ACL; binary not yet Authenticode-signed (SmartScreen may warn); window
  and context menu flows not hand-tested on Windows (#259).
- Locked memory is mandatory (up to 1 GiB); see `docs/en/user/INSTALL.md` ("Locked memory").
- After a kill or power loss a temporary plaintext file with a hidden name may remain; full-disk
  encryption is recommended (`docs/en/security/CONTAINER_INTEGRITY_AUDIT.md`, #338).
- ARM64 with 64 KiB pages is untested (#163).
- See `docs/en/security/SECURITY_REVIEW.md` and `docs/en/reference/THREAT_MODEL.md`.

- DE: **Sicherheit (GHSA-9vh5-2vch-2r68, Linux):** In einem Zielordner, in den andere Nutzer schreiben
  dürfen (ohne Sticky-Bit), konnte die Temporärausgabe beim Entschlüsseln ausgetauscht werden –
  Klartext konnte in einem anderen Ordner landen oder fremder Inhalt als geprüftes Ergebnis
  erscheinen. Jetzt werden Ausgaben über Handles geschrieben, ohne Ersetzen veröffentlicht und
  danach geprüft (auch Schlüssel- und Faktordateien). Windows folgt; bis dahin dort nur in
  vertrauenswürdige Ordner entschlüsseln.
  EN: **Security (GHSA-9vh5-2vch-2r68, Linux):** in a target directory writable by other users (no
  sticky bit) the temporary output could be swapped while decrypting – plaintext could end up in
  another directory or foreign content could appear as a verified result. Outputs are now written
  via handles, published without replacing and verified afterwards (also key and factor files).
  Windows follows; until then decrypt into trusted directories only there.

- DE: **Integritäts-Audit der Container** (#335): alle Entschlüsselungspfade (v1–v4) geprüft, kein Befund;
  neue Regressionstests (jedes Header-Byte, Blocktausch/Abschneiden auf Dateiebene, Frische, Fehlerpläne
  v4, Kill während `decrypt`). Hinweis: Nach Kill/Stromausfall kann temporärer Klartext unter verstecktem
  Namen bleiben – Vollverschlüsselung empfohlen, namenlose Temporärdateien folgen in #338.
  EN: **Container integrity audit** (#335): all decrypt paths (v1–v4) reviewed, no finding; new
  regression tests (every header byte, file-level chunk swap/cut, freshness, v4 fault plans, kill during
  `decrypt`). Note: after kill/power loss temporary plaintext may remain under a hidden name – full-disk
  encryption recommended, unnamed temporary files follow in #338.

- DE: **Stufe „Privatsphäre hoch“ vollständig** (#316): `--privacy high` (Menü, Kontextmenü) setzt
  zufälligen Namen, Füllung, beim Signieren den verborgenen Absender und bei ML-KEM-1024-Empfängern die
  **experimentellen anonymen Empfänger** – mit Warnung; abwählbar mit `--no-anonymous-recipients` bzw. per
  Rückfrage (Vorauswahl: behalten). Andere Schlüsselarten: Hinweis, Empfänger-IDs bleiben sichtbar.
  EN: **Level "privacy high" complete** (#316): `--privacy high` (menu, context menu) sets random name,
  padding, the hidden sender when signing and, for ML-KEM-1024 recipients, the **experimental anonymous
  recipients** – with a warning; deselect with `--no-anonymous-recipients` or via the question (default:
  keep). Other key kinds: notice, recipient IDs stay visible.

- DE: **Verborgener Absender** (#316): `encrypt --sign-with KEY --hide-sender` legt Absenderschlüssel und
  Signatur in den verschlüsselten Teil – Außenstehende sehen nur „signiert, Absender verborgen“, Empfänger
  prüfen den Absender beim Entschlüsseln (auch mit `--signer`). Die Stufe „Privatsphäre hoch“ verbirgt den
  Absender, wenn signiert wird. Format v4, lesbar ab beta.6.
  EN: **Hidden sender** (#316): `encrypt --sign-with KEY --hide-sender` puts sender key and signature into
  the encrypted part – outsiders only see "signed, sender hidden", recipients verify the sender when
  decrypting (also with `--signer`). The level "privacy high" hides the sender when signing. Format v4,
  readable from beta.6.

- DE: **Anonyme Empfänger – EXPERIMENTELL** (#316, Recherche #340): `encrypt --anonymous-recipients --to …`
  schreibt Zugänge ohne Empfänger-ID (nur ML-KEM-1024, Format v4, lesbar ab beta.6); Öffnen probiert alle
  Zugänge. Die Anonymität ist für FIPS 203 noch nicht formal belegt – Warnung bei jeder Nutzung (Teil von
  „Privatsphäre hoch“ siehe oben).
  EN: **Anonymous recipients – EXPERIMENTAL** (#316, research #340): `encrypt --anonymous-recipients --to …`
  writes slots without recipient ID (ML-KEM-1024 only, format v4, readable from beta.6); opening tries all
  slots. Anonymity is not yet formally established for FIPS 203 – warning on every use (part of "privacy
  high", see above).

- DE: **Füllung** (#316): `encrypt --pad` verbirgt die genaue Größe (PADMÉ, höchstens ~12 %, meist < 3 %
  größer; Format v4, lesbar ab beta.6), auch mit `--stdin`; die Stufe „Privatsphäre hoch“ (`--privacy
  high`, Menü, Kontextmenü) setzt jetzt zufälligen Namen **und** Füllung. `inspect` zeigt „Größe
  verborgen“ (JSON: `padded`). Ohne Option bleiben v1–v3 unverändert.
  EN: **Padding** (#316): `encrypt --pad` hides the exact size (PADMÉ, at most ~12 %, usually < 3 % larger;
  format v4, readable from beta.6), also with `--stdin`; the level "privacy high" (`--privacy high`, menu,
  context menu) now sets a random name **and** padding. `inspect` shows "size hidden" (JSON: `padded`).
  Without the option v1–v3 stay unchanged.

- DE: **Verschlüsseln aus einer Pipe** (#83): `encrypt --stdin` mit `--out` oder `--stdout`, z. B.
  `pg_dump db | pqkeep --batch encrypt --stdin --to backup.pub.json --out db.pqkf` – kein Klartext auf
  der Platte. Passphrase nur über `--passphrase-file` (oder nur Empfänger), Signatur mit
  `--sign-passphrase-file`; `--json` möglich; Entschlüsseln nur in eine Datei. Format v4 „Strom“ –
  ältere Versionen können solche Dateien nicht öffnen.
  EN: **Encrypting from a pipe** (#83): `encrypt --stdin` with `--out` or `--stdout`, e.g. `pg_dump db |
  pqkeep --batch encrypt --stdin --to backup.pub.json --out db.pqkf` – no plaintext on disk. Passphrase
  only via `--passphrase-file` (or recipients only), signature with `--sign-passphrase-file`; `--json`
  available; decryption into a file only. Format v4 "stream" – older versions cannot open such files.

- DE: Kern von Format v4 (#316 Schritt 1, Grundlage für #83): Optionsbits, Schlüsselbindung in jeder
  v4-Datei, Inhaltstyp „Strom“ mit Abschluss-Block; `files::encrypt_stream`/`encrypt_stream_to`
  (vorläufig bis #98), Entschlüsseln/`check` erkennen v4. Ohne Strom bleiben v1–v3 Byte für Byte gleich;
  ältere Versionen melden v4 als „nicht unterstützt“. Noch keine Kommandozeile (folgt mit #83).
  EN: Core of format v4 (#316 step 1, basis for #83): option bits, key commitment in every v4 file,
  content type "stream" with a trailer; `files::encrypt_stream`/`encrypt_stream_to` (provisional until
  #98), decrypt/`check` understand v4. Without streams v1–v3 stay byte for byte; older versions report
  v4 as "unsupported". No command line yet (follows with #83).

- DE: R6-Provider-Lebensdauer (#147): vollständige vorab gesperrte ML-KEM-/DSA-
  Zustände, private Payloads und geliehene Operationsflächen; SHA3/SHAKE/HMAC/HKDF,
  AES/GCM sowie Argon2-Initial-/Finalhash und sämtliche parallelen Worker geschützt.
  Privater Base64-Token-Restblock ebenfalls SecretBytes; normale APIs/Formatbytes,
  Parameter und Workerzahlen erhalten, kein ungesperrter Fallback. Wipe vor Unlock/
  Free. Geschütztes portables AES kostet im dokumentierten x86-Rechenvergleich
  etwa3x; portable Hashes können ARM-Beschleunigung kosten. Vollständige Endabnahme:
  PROVIDER_LIFETIME_VALIDATION. R7/R8 bleiben separat offen.
  EN: Prelocked complete provider lifetime paths and nested private storage, borrowed
  intermediates/output and cleanup before unlock/free. Preserve existing crypto,
  versions and formats; explicit scalar/compiler/OS boundaries. Final source/native/
  security/fuzz/rollback acceptance is tied to the resulting signed head. No blanket
  unsafe-free dependency or external-audit claim, no release/deployment.

- DE: Kontextmenü fragt beim Verschlüsseln nach der Stufe „Privatsphäre hoch“ (#315; Terminal und
  Fenster, einzeln und mehrfach): zufälliger äußerer Name, Reste werden beim Abbrechen aufgeräumt.
  EN: The context menu asks for the level "privacy high" when encrypting (#315; terminal and windows,
  single and several files): random outer name, leftovers are cleaned up when cancelling.

- DE: ML-KEM-Kapselung (#147): OS-Entropie und vollständige G-Ausgabe K || r direkt
  in vorab gesperrten SecretBytes; nur öffentliches Chiffrat als Provider-Rückgabe.
  Keine Ableitungs-/Formatänderung. Weitere Provider-/Plattformkopien bleiben offen.
  EN: Prelock encapsulation entropy/derived output for all three parameter sets;
  same-version additive provider output path, no private SharedKey return tuple.
  Other provider/platform boundaries remain open; native acceptance required.

- DE: Windows-Terminaleingabe (#147): Record-Ausrichtung mit sicheren Bounds-Prüfungen;
  geliehene initialisierte Feldsichten statt zusätzlicher roher Dereferenzen.
  Vier vermeidbare produktive unsafe-Stellen entfernt; gesperrter Speicher und
  vollständiges volatiles Löschen bleiben erhalten. Kein Gesamtabschluss von #147.
  EN: Reduce four avoidable production unsafe sites in protected Windows console
  input; exclusive read borrows guard initialized field views without record copies.
  Native FFI and padding wipe remain justified boundaries; other findings stay open.

## [0.1.0-beta.4] – 2026-11-26

Fourth public beta. **Not audited, not FIPS 140 validated – do not use for secrets you cannot afford to lose.**

### Known limitations
- No external audit; cryptographic crates are 0.x versions.
- Signed files (`--sign-with`) use the new **format v3**; beta.1 to beta.3 cannot open them (they report
  "unsupported"). Files with a factor file or several recipients use format v2 (not readable by beta.1
  and beta.2). Everything else is still written as v1.
- Random outer names need no new format, but restoring the original name automatically needs beta.4;
  older betas decrypt such files with `-o/--out`.
- Windows: no sandbox, no own ACL; binary not yet Authenticode-signed (SmartScreen may warn).
  The window and context menu flows were **not hand-tested on Windows** (#259).
- Locked memory is mandatory (up to 1 GiB for the Argon2id workspace). The Debian package grants
  `/usr/bin/pqkeep` `CAP_IPC_LOCK` for this (#325); with the `.tar.gz` run `sudo setcap cap_ipc_lock+p`
  once or raise `ulimit -l` (`docs/en/user/INSTALL.md`, "Locked memory"). Without it PQKeep stops with a clear
  message instead of running unlocked.
- ARM64 with 64 KiB pages is untested (#163).
- See `docs/en/security/SECURITY_REVIEW.md` and `docs/en/reference/THREAT_MODEL.md`.

- DE: Gesperrter Speicher mit Standard-Linux (#325): Das Debian-Paket gibt nur `/usr/bin/pqkeep`
  `CAP_IPC_LOCK` (postinst, neue Abhängigkeit `libcap2-bin`), damit der Argon2id-Puffer trotz
  `ulimit -l` = 8 MiB gesperrt werden kann; ein zu kleines Budget meldet PQKeep jetzt mit Limit,
  Bedarf und Abhilfe. Anleitung für tar.gz/Dienste/Container in `docs/en/user/INSTALL.md`.
  EN: Locked memory on default Linux (#325): the Debian package grants only `/usr/bin/pqkeep`
  `CAP_IPC_LOCK` (postinst, new dependency `libcap2-bin`) so the Argon2id workspace can be locked
  despite `ulimit -l` = 8 MiB; a too small budget is now reported with limit, need and remedy.
  Instructions for tar.gz/services/containers in `docs/en/user/INSTALL.md`.

- DE: Formatentwurf v4 (`docs/en/reference/V4_DRAFT.md`, SPEC v2.21) für Padding, anonyme Empfänger, verborgenen
  Absender und Strom-Modus – nur Entwurf, Umsetzung folgt (#316, #83).
  EN: Format draft v4 (`docs/en/reference/V4_DRAFT.md`, SPEC v2.21) for padding, anonymous recipients, hidden
  sender and stream mode – draft only, implementation follows (#316, #83).

- DE: Zufällige äußere Dateinamen (#315): `encrypt --random-name` bzw. `--privacy high` (auch
  `--each` und Container), `decrypt` stellt den Originalnamen aus dem Archiv her (automatisch bei
  zufälligem Namen ohne `--out`, sonst `--original-name`); Menü-Stufe „Privatsphäre hoch“,
  Kontextmenü entschlüsselt solche Dateien. Kein Formatwechsel.
  EN: Random outer file names (#315): `encrypt --random-name` or `--privacy high` (also `--each` and
  containers); `decrypt` restores the original name from the archive (automatic for a random name
  without `--out`, else `--original-name`); menu level "privacy high", the context menu decrypts such
  files. No format change.

- DE: Vollständigen SliceRead-Parser einschließlich Scratch-Descriptor vor privater
  Quellenbindung sperren; Scratch an Ort und Stelle reservieren und schützen (#147 R8).
  EN: Prelock the concrete parser, bind once in place and discard private error
  positions before retention. Preserve ordinary serde behavior and strict failures;
  remaining provider, helper/process, other-owner and compiler boundaries stay open.

- DE: Parser-Scratch-Schutzrecord vor Befüllung stabil sperren (#147 R8).
  EN: Acquire scratch page ownership directly inside prelocked range metadata;
  retain strict failure and wiping order. Broader parser/compiler boundaries remain open.

- DE: Feste HKDF/HMAC- und Archiv-Arbeitsbereichsdescriptoren vor privater Befüllung
  im bestehenden SecretWorkspace sperren; Hash-/HKDF-Ausgaben direkt in SecretBytes
  finalisieren statt zusätzliche private typisierte Owner zu kopieren (#147 R6/R8).
  EN: Reuse nested locked workspace owners for HMAC/scratch and archive framing/records;
  borrow checked output views from prelocked SecretBytes. Preserve bytes, strict
  denial and wipe-before-unlock; provider/compiler/process boundaries remain open.

- DE: Linux-/Windows-Terminaleingabe ohne gewöhnliche private Providerpuffer;
  native Records und UTF8-/UTF16-Scratch vor erster Befüllung sperren (#147 R7).
  EN: Direct protected input, checked console restoration and full native record
  wipe-before-return; strict decoding, bounded repeats and whole-character backspace.
  DE: Modus über Bestätigung/Retry halten; Fehlerreste vor Echo-Restore verwerfen.
  EN: Keep safe mode through confirmation/retries; purge queued suffix on errors,
  preserve successful typeahead and check native input/cleanup capability.
  GUI/OS queues, other-platform providers and full process protection remain open.

- DE: Argon2-Arbeitsbereich einschließlich innerem Vec-Descriptor vor Allokation
  mit bestehendem SecretWorkspace sperren; Parameter/Parallelität unverändert (#147).
  EN: Lock the Argon2 workspace descriptor before allocation using the existing
  nested owner; preserve payload wiping and strict lock failure. Provider scratch
  copies and remaining R6/R7/R8 boundaries stay open.

- DE: Feste typisierte Caller-Seeds direkt vor privater Befüllung stabil sperren;
  zusätzliche innere Pufferdescriptoren entfernen (#147 R6/R8).
  EN: Borrow typed seed views from existing stable locked SecretBytes owners.
  Preserve strict failures and provider bytes; provider-owned copies remain open.

- DE: Sieben interne Pfadprüfungen ohne gewöhnliche Pfadteil-Referenzlisten ausführen;
  den gesamten Pfad vor Dateierzeugung prüfen (#147 R8).
  EN: Reuse fully validated borrowed components internally, preserving public APIs,
  Unicode folding and path limits. Source/output paths and tree metadata remain open.

- DE: Zusätzliche Seitenadresslisten pro Sperrbereich durch feste Präfixdatensätze
  ersetzen; Geometrie, Budget und Referenzzähler auf Überlauf prüfen (#147 R8).
  EN: Remove per-range address allocations, preserve shared/partial lock cleanup
  and wipe owned range records after release. Shared registry and stack copies remain open.

- DE: Geprüfte typisierte Zeichen-/Offset-/Masken-/Span-/Listen-/u16-Descriptoren
  vor privater Geometrie stabil sperren; gesamte Payloadkapazität vor Befüllung sperren (#147 R8).
  EN: Reuse stable owners for reviewed typed workspace descriptors with concrete drop
  markers. Preserve bounded growth, caller transfer contracts and strict lock failures.

- DE: SecretBytes-Bytepufferdescriptor vor privater Befüllung stabil sperren,
  einschließlich leerer Werte; Sperrfehler strikt propagieren (#147 R8).
  EN: Prelock managed byte-buffer descriptors with existing stable owners. Preserve
  public byte APIs, no-copy caller adoption and full wipe-before-unlock destruction.

- DE: Private Namensdescriptoren vor Befüllung sperren; Listeneinträge direkt in
  gesperrten Slots aufbauen, statt private temporäre Datensätze zu verschieben (#147 R8).
  EN: Prelock private name descriptors with existing owners and populate listing
  slots directly. Preserve text/ordering/budget contracts and roll back failed slots.

- DE: Fehlendes zeroize-Produktionsfeature des bereits gepinnten Blake2-Providers
  aktivieren; Argon2s Feature leitet es nicht weiter (#147 R6).
  EN: Activate pinned Blake2 core destruction wiping in production builds. This
  does not prelock private provider construction, compression or worker workspaces.

- DE: Archiv-Framing und interne Eintragsowner vor privater Befüllung sperren;
  entschlüsselte Framingarrays und gewöhnliche Eintragsdatensätze entfernen (#147 R8).
  EN: Prelock archive framing/counts and temporary entry records; preserve the wire
  format, authenticated listing and extraction behavior. Fail on unavailable locking.

- DE: Interne UTF-8-Positionen, Wörterbuchbereiche und Mustermasken der
  Passphrasenbewertung vor Befüllung sperren und vor Unlock löschen (#147 R6).
  EN: Prelock and wipe internal assessment offsets, word spans and pattern masks;
  retain dictionary selection, entropy calculation and public assessment results.

- DE: Eigenen Providerzustand gesperrt zerstören und anschließend die vollständige
  frühere Allokation einschließlich Padding vor dem Entsperren löschen (#147 R6).
  EN: Drop owned provider state in place and wipe its full former allocation before
  unlocking, including destructor unwinding; avoid replacement construction during drop.
  DE: Produktions-/Provider-/Cargo-Änderungen lösen alle acht bestehenden Fuzz-Ziele aus.
  EN: Production/provider/Cargo changes trigger all eight existing fuzz targets.

- DE: NFKC-Zeichen-/Sortierarbeitsbereiche vor Befüllung sperren; bisherige Passphrase-Bytes
  gegen alle Unicode-Skalare und den vollständigen Unicode18-Korpus prüfen (#147 R6).
  EN: Lock normalization workspaces before use, preserving the pinned Unicode tables
  and passphrase derivation bytes. Other provider lifetime gaps remain open.

- DE: Windows-WER-NOHEAP im eigenen Prozess setzen/nachprüfen, bestehende Flags erhalten;
  separater Berichtswert statt falscher vollständiger Dumpsperre.
  EN: Verify current-process WER NOHEAP while preserving flags; report the partial
  mitigation separately. Complete process/helper coverage remains open (#147 R7).

- DE: #147 Laufzeitnacharbeit: direkte Klartext-Datei-I/O, gesperrter Hash-Eingabepuffer,
  In-place-AEAD ohne allokierende Klartext-Zwischenkopie, gesperrtes Rekey-Framing und
  Token-Erzeugung; HTTP/1-/JSON-Speicheradapter und vertrauliche Archivnamen/Konfliktschlüssel.
  Listen-JSON unverändert, Rust-Pfad-/Tokenhash-Zugriffe explizit/fallibel. Provider-Konstruktoren
  und Prozess-/Helper-Unterstützung weiterhin offen, keine vollständige Schließungsbehauptung.
  EN: Locked runtime buffers, protected ingress owners/parser scratch and confidential
  metadata; strict failures and wire/JSON compatibility preserved. Provider construction
  and platform/helper verification remain open.
  DE: Listen-Datensätze einschließlich Typ/Größe vor Sammlung fest gesperrt; auch
  frühere Ownerbytes vor Unlock löschen. EN: ConfidentialEntries locks fixed record
  storage before collection and wipes former owner bytes before unlocking.
  Generated API tokens now require explicit borrowed exposure instead of a clonable String.


### Security
- Secret-lifetime audit (#147): inventory and synthetic std/provider copy probes, explicit
  remaining I/O/AEAD/rekey/hash/HTTP/token findings and scoped remediation/test proposals.
  Clarify memory-coverage claims and correct the Windows `DumpType=0` premise (custom dump,
  not disabled). No production/provider/format change; runtime findings remain open.
  **DE:** Secret-Kopien und Plattformgrenzen auditiert, gezielte Nacharbeit dokumentiert;
  Sicherheitsdoku präzisiert, keine Laufzeitbefunde als behoben ausgegeben.
- Verify the complete release bundle before creating a draft (#186), then reverify at the
  write boundary; bind signatures/attestations to repository, workflow, ref and source/signer
  commit. Trust signed tags only against protected main signers; release writes confined to draft.
  **DE:** Release-Verifikation technisch vor Entwurf erzwingen, Identität/Commit strikt prüfen,
  keine tag-eigenen Vertrauensanker. Bestehende Freigaben und manuelle Veröffentlichung erhalten.
- Mandatory locked secret memory (#148): fail closed on lock failure; typed locked Argon2
  workspace, locked HKDF/HMAC intermediates, AES state and explicit archive/STREAM buffers;
  bounded locked standard password input and generator. Additional copies remain in audit147.
  Existing v1/v2/v3 formats and derivation bytes unchanged.
  Linux needs sufficient existing memlock budget; Windows requests its own working-set capacity.
  Application unsafe prohibition retained; narrow provider patches documented in vendor/README.md.
  **DE:** Secret-Speicher zwingend sperren, keine ungesperrten Fallbacks; KDF-/HKDF-Zwischenwerte,
  explizite Archiv-/STREAM-Puffer und Standard-Passphrase-Eingabe abgesichert, bei
  Ressourcenfehler sicher abbrechen. Weitere Kopien siehe Audit147.

### Changed
- **Weekly preview build no longer runs on pull requests** (#269): only on its weekly schedule and
  by hand; changes to the shared `build.yml` are still built and tested by `release.yml` in pull
  requests. **DE:** Vorschau-Build läuft nicht mehr bei Pull Requests.

### Added
- **`--sign-passphrase-file` (#286):** `encrypt --sign-with` can now also sign passphrase-protected
  files without a terminal: the signing key's passphrase comes from its own file (same rules as
  `--passphrase-file`: regular file, one line, Linux `0600`). Without it the clear usage error stays.
  **DE:** Signieren passphrasegeschützter Dateien auch ohne Terminal.
- **Sender signature in the menu and the context menu (#287):** when encrypting, the menu and the
  context menu (windows and terminal, single and several files) optionally ask "Sign as sender?"
  and the own ML-DSA-87 key; after decrypting, the final message names the verified sender. With
  passphrase protection both password windows write into one pipe to the sandboxed child – the
  context menu process never sees a passphrase. **DE:** Absender-Signatur in Menü und Kontextmenü.
- **Sender signature inside `.pqkf` (#44, U1):** `pqkeep encrypt --sign-with <key.key.json>`
  (optionally `--sign-factor-file`) embeds an ML-DSA-87 signature over the whole header (all
  recipients) and the ciphertext; such files use the new **format v3** (`docs/en/reference/V3_SIGNED.md`, SPEC
  v2.18). `decrypt`, `check` and `list` always verify signed files before any output and name the
  verified sender (also in `--json` as `signer`); `--signer <pub.json>` requires a specific sender
  (else exit code 7, no output). `inspect` shows the sender as unverified. A key commitment prevents
  a malicious sender from showing recipients different plaintexts. Unsigned files stay v1/v2 byte for
  byte; older releases report v3 files as unsupported. Not offered via the REST API, the menu or the
  context menu yet. **DE:** Absender-Signatur in `.pqkf` (Format v3) mit `--sign-with`, Prüfung beim
  Entschlüsseln/Prüfen, `--signer` erzwingt einen bestimmten Absender.
- **Authenticated archive listing (#117):** explicit `pqkeep list` for current v1/v2 containers;
  bounded metadata after full verification, no extraction/spool, listing-only JSON schema.
  **DE:** Archivnamen/Größen ausdrücklich nach vollständiger Prüfung, ohne Extraktion/Spool;
  begrenzte Metadaten und eigenes JSON, bestehende Formate/Befehle unverändert. See `docs/en/user/LIST.md`.
- **Key file passphrase changes (#109):** `pqkeep rekey` preserves key material, identity and v1/v2;
  explicit new output, or confirmed replacement with an exact old encrypted backup. Same factor
  and default KDF; strict publication needs hard links. Old copies are not revoked. See `docs/en/user/REKEY.md`.
  **DE:** Passphrase-Schutz erneuern bei gleichem Schlüssel/ID/Format; neue Ausgabe oder bestätigter
  Austausch mit exakter alter Sicherung. Faktor/KDF erhalten, Hardlinks nötig, alte Kopien bleiben nutzbar.
- **Deterministic fault/crash tests (#152):** scoped test-only I/O faults and acknowledged child
  termination/restart tests for keys, factors, archives and authenticated output; v1/v2 unchanged.
  Process termination does not establish OS-crash or power-loss durability.
  **DE:** Testgebundene I/O-Fehler und bestätigte Child-Abbruch-/Neustarttests für Schlüssel,
  Faktoren, Archive und authentifizierte Ausgabe; v1/v2 unverändert. Keine OS-/Stromverlustgarantie.
- **Weekly preview builds** (#269): pre-release `preview-<date>.<commit>` of `main`, built with the same
  workflow as the releases (`build.yml`), never "Latest"; new previews are keyless Sigstore-signed
  with build/SBOM attestations verified before publication (#281). Previews are marked in the
  program (`--version` shows `+preview.<id>`, banner on a terminal, "PREVIEW" in window titles);
  betas and releases are unchanged. See `docs/en/development/RELEASE.md`.
  **DE:** Neue Vorschauen mit Sigstore, Build-/SBOM-Attestationen und Prüfung vor Veröffentlichung;
  nie „Latest“, kein SignPath oder Release-Environment. Bestehende Vorschauen unverändert.

### Changed
- Archive path validation rejects later file ancestors independently of entry order, using an
  ordered prefix lookup; valid archives remain compatible. / Archivkonflikte auch bei späteren
  Datei-Vorfahren abweisen, ohne linearen Gesamtscan je Eintrag; gültige Archive bleiben kompatibel.
- Release workflow: build, packages, installation tests and manifest moved into the reusable
  `build.yml`; signing and publishing stay in `release.yml`. The release artifacts are unchanged.
- The root warning is no longer printed in child processes of the window flows (it made a complete
  success look "incomplete" when run as root).

## [0.1.0-beta.3] – 2026-11-19

Third public beta. **Not audited, not FIPS 140 validated – do not use for secrets you cannot afford to lose.**

### Known limitations
- No external audit; cryptographic crates are 0.x versions.
- Files and key files written with a factor file or for several recipients use format v2;
  beta.1 and beta.2 cannot open them. Everything else is still written as v1.
- Windows: no sandbox, no own ACL; binary not yet Authenticode-signed (SmartScreen may warn).
  The new windows and context menu flows were **not hand-tested on Windows** (#259).
- ARM64 with 64 KiB pages is untested (#163).
- See `docs/en/security/SECURITY_REVIEW.md` and `docs/en/reference/THREAT_MODEL.md`.

### Security
- **REST API (`pqkeep serve`): a web page could lock the local user out** (#253). Requests without an
  `Authorization` header counted as failed token attempts, so any page in the browser could send a
  few cross-origin requests to `127.0.0.1:8787` and block the correct token for 15 minutes (no data
  access). Now requests without a token are not counted, browser requests (`Origin` or
  `Sec-Fetch-Site` header) are rejected with 403, and without `--allow-remote` only local `Host`
  values are accepted (DNS rebinding). Found with the test cases added to #151.

### Fixed
- **Free names keep the file extension** (#256): when the target is taken, `encrypt --rename` and
  the context menu now name the result `report (2).txt.pqkf` instead of `report.txt (2).pqkf`, so
  the decrypted file is `report (2).txt` and still opens with the right program. Existing files are
  unaffected. **DE:** Freie Namen behalten die Endung (`bericht (2).txt.pqkf` statt
  `bericht.txt (2).pqkf`).
- **Error message for an existing target** no longer suggests `--force`, which `encrypt`/`decrypt`
  do not have; it names `-o/--out` and `--rename` (#256).
- **Passphrase window says what it is for** (#256): on Linux with zenity the window showed only the
  generic "Password:"; it now shows "Passphrase of the encrypted file" or "Passphrase of your own
  key file" with hidden input, and Enter confirms. **DE:** Das Passphrase-Fenster nennt, wofür
  die Passphrase gebraucht wird.
- **Interrupted `pqkeep integrate install`** (#256): the list of own files is now saved after every
  written file, so an interruption (e.g. closed output) no longer leaves own context menu files
  that later count as foreign and that neither `install` nor `uninstall` would touch.
  **DE:** Abgebrochenes `integrate install` hinterlässt keine „fremden“ eigenen Dateien mehr.
- Small things (#256): the passphrase confirmation in the terminal prints a localised "Fehler:" /
  "Error:" instead of a fixed English "error:"; the Thunar backup name marks its UTC time with a
  `Z` (`uca.xml.pqkeep-bak_2026-11-19_1353Z`).

### Added
- **Security QA baseline (#151):** versioned bilingual attack catalogue with separate execution
  evidence, offline reference/contract validation and existing CI integration. Two replay tests
  characterize readable old valid v1/v2 containers; no freshness or anti-replay protection added.
  Native Linux/Windows CI also executes the no-default-feature suite on one runner per OS.
  **DE:** Versionierter DE/EN-Angriffskatalog mit getrennten Nachweisen, Offline-Verweisprüfung und
  bestehender CI. Zwei Tests belegen lesbare alte gültige v1/v2-Dateien; kein neuer Frische-/Replay-
  Schutz. Native Linux-/Windows-CI führt die No-default-Suite je einmal pro Betriebssystem aus.
- Core groundwork for the planned file format v2 (factor file, several recipients; `docs/en/reference/V2_DRAFT.md`):
  key derivation with domain separation (Argon2id with the factor file as secret, HKDF-SHA3-256),
  reading/creating factor files (exactly 32 bytes, regular files only, Linux: mode `0600`, too open
  permissions are rejected), the binary v2 header with several access slots (strict, bounded parser;
  byte-exact against the Python reference), and encrypting/decrypting with several slots in the library
  (one passphrase, optionally with factor file, plus up to 64 recipients; a single slot without factor
  file is still written as v1), and key files protected by passphrase and factor file (`*.key.json`
  with `format_version` 2; without a factor file key files stay version 1, byte for byte as before;
  older releases reject version 2 key files as invalid). Nothing changes for existing files.
- **Optional second factor on the command line:** `pqkeep factor --out <path>` creates a factor file
  (32 random bytes, never overwritten, Linux: mode `0600`); `--factor-file <path>` with `generate`,
  `encrypt` (passphrase mode), `decrypt` and `sign` uses it in addition to the passphrase. Only the
  path is passed; the content never appears in arguments, environment or output. Only with this
  option format v2 is written (older releases cannot open such files and keys); without it output
  stays v1. `inspect` shows v2 files and whether a factor file is required. A missing or
  superfluous `--factor-file` is reported before the passphrase prompt (exit code 2), a wrong one
  like a wrong passphrase (exit code 3). The sandbox additionally allows reading exactly this one
  file. **Back up the factor file – without it nothing protected with it can be opened.**
- **Several recipients on the command line:** `--to` may be repeated (up to 64 public ML-KEM keys of
  any level); every recipient opens the file with their own key. `--with-passphrase` adds an own
  passphrase (optionally with `--factor-file`, which with `--to` is only allowed together with
  `--with-passphrase`). Recipients are listed with name and fingerprint and checked before the
  passphrase prompt: duplicates, more than 64 and non-ML-KEM keys are rejected (exit code 2). A single
  recipient without extras still writes v1, byte for byte as before; everything else writes v2, which
  older releases cannot open. Decrypting with a key that is not among the recipients now says so
  clearly. The sandbox additionally allows reading exactly the given `--to` files.
- **Several recipients in the menu and the context menu:** the menu asks for further recipients
  ("empty = done") and then whether to add an own passphrase (optionally with a factor file); the
  context menu (terminal and windows, one or several files) asks "Add another recipient?" after each
  confirmed fingerprint. The choice is now called "For recipients (public keys, one or more)".
- **`pqkeep check <file.pqkf>…`:** checks encrypted files completely (all chunks, checksums and
  archive paths, as when decrypting) without writing anything – for backup checks and monitoring.
  Needs the passphrase or key (`--key`, `--factor-file`, `--passphrase-stdin`/`--passphrase-file`),
  checks every file even if one fails, prints one line per file and a summary. Exit code 0 = all
  fine, 3 = wrong key/passphrase or tampering, 1 = other error, 2 = usage; with several files the
  first error counts. The sandbox only allows reading. Library: `files::check`.
- **`--json` for `check`, `inspect` and `verify`:** exactly one JSON object on stdout with the
  stable, versioned schema `pqkeep-json/1` (`docs/en/user/JSON.md`): `schema`, `command`, `ok`, `exit_code`
  plus per-command data; even failures produce valid JSON with `error` (`code`, stable `kind`,
  localized `message`); only argument errors stay text (exit 2). No secrets, no archive-internal
  paths. Exit codes 0–7 are now documented as a stable interface and listed completely in `--help`
  (6 = no windows, 7 = invalid signature were missing). `encrypt` and `decrypt` also accept `--json`:
  `results` per target (source, target, counters, skipped count) and `summary`; with `--each` or
  several files to decrypt every entry is reported, the first error sets the exit code.
- **Factor file in the menu, the guided flows and the context menu:** new menu item "Create factor
  file"; encrypting with a passphrase asks for an optional factor file (context menu: third choice
  "With passphrase and factor file"); decrypting asks for it exactly when the file or your key file
  requires one; guided key generation can use an existing factor file or create a new one, guided
  signing asks for it if the key needs it. These parts only pass the path on – the child process
  with the full sandbox reads the file.

## [0.1.0-beta.2] – 2026-11-12

Second public beta. **Not audited, not FIPS 140 validated – do not use for secrets you cannot afford to lose.**

### Added
- **Linux ARM64** (64-bit, `aarch64`): natively built and tested release archive (glibc ≥ 2.35).
- **Debian packages** (`.deb`) for amd64 and arm64: program, German and English man pages, shell
  completions and licence texts; no maintainer scripts, services or changes to user files. Tested in
  native containers on Debian 12/13 and Ubuntu 22.04/24.04/26.04 (install, upgrade, downgrade,
  removal, purge, rejected packages) – see `docs/en/user/INSTALL.md` and `docs/en/development/PACKAGE_TESTS.md`.
- Release pipeline: all five artifacts (Linux AMD64/ARM64, Windows, Debian amd64/arm64) carry a
  checksum, build provenance and SBOM attestations and a Sigstore signature; a fixed artifact manifest
  rejects missing, additional, duplicate or wrongly assigned files – see `docs/en/development/RELEASE.md`.
- Context menu for **Thunar** (Xfce): `pqkeep integrate install` adds two custom actions to
  `~/.config/Thunar/uca.xml` (multi-selection, window or terminal mode) without touching foreign
  actions; strict layout check, backup before writing, checksums per entry (integration list version 2),
  fully reversible – see `docs/en/user/INTEGRATION.md`.
- Guided flows for beginners: creating a key (purpose, strength with NIST category, name and further
  details, protection profile, passphrase, file names), signing and verifying. They start from the menu
  or when `generate`, `sign` or `verify` are called in a terminal without the required input – never
  without a terminal or with `--batch`. Each flow ends by showing the equivalent commands; all commands
  keep working unchanged.
- `pqkeep passphrase --min-bits <128–256>`: the generated passphrase is guaranteed to pass the check
  with the same value (needs 36 characters for 192 bits, 48 for 256).
- Unattended operation: global `--passphrase-file <path>` (one line, Linux owner-only permissions,
  works with systemd `LoadCredential=`) and `--batch` (never prompts) – see `docs/en/user/SERVER.md`.
- Context menu with multi-selection: each separately or one container (suggested, freely editable name),
  passphrase once, progress with cancel (unfinished output removed); Windows via "Send to → PQKeep" –
  see `docs/en/user/INTEGRATION.md`.
- Several sources at once: `pqkeep encrypt a b folder -o selection.pqkf` (one container, no new format),
  `--each` (each separately, passphrase entered once), `decrypt` of several files, `--rename` for free
  target names – see `docs/en/reference/FILE_FORMAT.md`.
- File manager context menu on Linux (Nemo, Nautilus, Dolphin): `pqkeep integrate install|uninstall|status`
  (current user only, fully reversible) and the terminal helper `pqkeep context` – see `docs/en/user/INTEGRATION.md`.
- Context menu on Linux in window mode: small zenity/kdialog windows instead of a terminal
  (`pqkeep context --dialog`, `integrate install --terminal` to opt out); the passphrase goes through a
  pipe straight into the sandboxed child process – see `docs/en/user/INTEGRATION.md`.
- Windows context menu in window mode: launcher `pqkeepw.exe` (no console window, part of the Windows
  package) and PowerShell/Windows Forms windows; console fallback if PowerShell is restricted.
- Explorer context menu on Windows (`HKCU\Software\Classes`, no administrator rights, fully reversible,
  single selection; console window) – see `docs/en/user/INTEGRATION.md`.
- Detached file signatures in the library (`pqkeep::sign`): `.pqsig` format v1 with ML-DSA-87 over the
  streamed SHA3-512 of the file – see `docs/en/reference/SIGNATURE_FORMAT.md`.
- `pqkeep sign` / `pqkeep verify`: detached signatures from the command line; verification prints
  `[VERIFIED]` or `[INVALID]` with the signer's fingerprint, exit code 7 for an invalid signature.

### Changed
- `pqkeep passphrase` now shows the same conservative strength estimate as `pqkeep validate`
  (previously the higher formula value), so both commands agree.
- **New passphrases need at least 128 bits** (was 80) – fit for post-quantum use even without counting
  Argon2id; `--min-bits` (128–256) raises it further. Existing files stay readable. The generator
  now defaults to 32 characters (≈ 210 bits, minimum 24); short form `pqkeep passphrase 40`.

### Known limitations
- No external audit; cryptographic crates are 0.x versions.
- Windows: no sandbox, no own ACL; binary not yet Authenticode-signed (SmartScreen may warn).
- Debian packages: no APT repository (update by installing the newer package); not tested on other
  distributions, on distribution kernels or on kernels with 64 KiB pages.
- See `docs/en/security/SECURITY_REVIEW.md` and `docs/en/reference/THREAT_MODEL.md`.

## [0.1.0-beta.1] – 2026-11-07

First public beta. **Not audited, not FIPS 140 validated – do not use for secrets you cannot afford to lose.**

### Added
- Key generation and storage: ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), AES-256;
  private keys encrypted with AES-256-GCM under an Argon2id-derived key; integrity-protected metadata;
  public key export with fingerprint.
- File and directory encryption (`.pqkf`): passphrase mode or ML-KEM-768 recipient mode, streaming AEAD,
  safe extraction rules, no partial output.
- Passphrase strength check (NFKC, patterns, word lists, entropy estimate) and generator.
- CLI with interactive menu, bilingual help (English/German), man page and shell completions.
- Local REST API (`/v1/generate`, `/v1/validate`, `/v1/health`) with token stored as hash, rate limit,
  lockout, size and time limits, security headers.
- Hardening: no own `unsafe` code, memory locking, core dumps disabled, `panic = "abort"`, overflow checks;
  Linux sandbox (Landlock + seccomp) for every command, menu actions as separate sandboxed processes.
- Release pipeline: builds for Linux (x86_64, glibc ≥ 2.35) and Windows (x86_64), build provenance and SBOM
  attestations, Sigstore signatures, signed checksums, CycloneDX SBOM.
- Tests: known-answer tests (NIST ACVP, Wycheproof, RFC 9106), property tests, fuzzing (7 targets),
  CodeQL, gitleaks, cargo-deny.

### Known limitations
- No external audit; cryptographic crates are 0.x versions.
- Windows: no sandbox, no own ACL; binary not yet Authenticode-signed (SmartScreen may warn).
- See `docs/en/security/SECURITY_REVIEW.md` and `docs/en/reference/THREAT_MODEL.md`.

[0.1.0-beta.9]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.9
[0.1.0-beta.7]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.6
[0.1.0-beta.4]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/SpecterAoD/pqkeep/releases/tag/v0.1.0-beta.1
