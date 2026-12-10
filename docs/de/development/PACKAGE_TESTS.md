# Debian-Paket-Tests

[English](../../en/development/PACKAGE_TESTS.md) | **Deutsch**

Stand: 18.11.2026 (die genannten Belege beziehen sich auf einen Kandidaten von `0.1.0~beta.2`;
Erneuerung gegen die aktuelle Beta steht aus). Geprüft
werden die CI-Kandidaten `pqkeep_<Version>_amd64.deb` und `pqkeep_<Version>_arm64.deb`; die
Release-Pakete `pqkeep-<Version>-<Architektur>.deb` sind dieselben Dateien unter anderem Namen.

### Zielsysteme

| Distribution | amd64 | arm64 | Art des Nachweises |
|---|---|---|---|
| Debian 12 (bookworm) | geprüft | geprüft | nativer Container |
| Debian 13 (trixie) | geprüft | geprüft | nativer Container |
| Ubuntu 22.04 LTS | geprüft | geprüft | nativer Container |
| Ubuntu 24.04 LTS | geprüft | geprüft | nativer Container |
| Ubuntu 26.04 LTS | geprüft | geprüft | nativer Container |

„Nativer Container“ heißt: offizielles Image (per Digest festgelegt) auf einem GitHub-Runner
derselben Architektur (`ubuntu-22.04` bzw. `ubuntu-22.04-arm`), ohne Emulation und ohne
privilegierte Optionen. Benutzerraum, Paketverwaltung und Bibliotheken stammen aus der
Zieldistribution; der **Kernel ist der des Runners** (Ubuntu 22.04, 4-KiB-Seiten). Die
vollständigen Rust-Tests einschließlich Sandbox- und memlock-Tests laufen nativ auf beiden
Runner-Architekturen (reguläre CI), nicht in jedem Container. Vollsystememulation und rein
statische Prüfung werden nicht als Nachweis verwendet.

### Geprüfte Fälle je Zielsystem

Jeder Job führt `scripts/release_deb_smoke.py` und `scripts/release_deb_lifecycle.py` aus.
PQKeep läuft als unprivilegierter Benutzer; Paketverwaltung nur im Wegwerfcontainer. Nirgends
wird `--force-…` verwendet. Befehle, Versionen und Exit-Codes stehen im jeweiligen Jobprotokoll.

| Fall | Geforderte Aussage |
|---|---|
| Lintian | ohne Overrides, kein Fehler |
| Erstinstallation | Abhängigkeiten auflösbar; Dateien, Rechte (root:root, 0755/0644) und Inhalt wie im Paket; `dpkg --verify` ohne Befund; Hilfe DE/EN; Rauchtest mit aktiver Seccomp-Sandbox |
| Reinstall | gleiche Version erneut; Zustand und Dateien korrekt |
| Upgrade | Kandidat → Nachfolger-Testpaket (gleiches Binary, spätere Version) |
| Downgrade | Nachfolger → Kandidat, ausdrücklich mit `--allow-downgrades` |
| Unterbrochene Konfiguration | nur entpackt (`dpkg --unpack`), dann `dpkg --configure`; danach vollständig installiert |
| Entfernung / Purge | nur Paketdateien entfernt, kein Paketrest |
| Falsche Architektur | Paket der anderen Architektur wird abgewiesen, kein Paketzustand |
| Beschädigtes Paket | abgeschnittene und verfälschte Datei werden abgewiesen; kein Paketrest |
| Fehlende Abhängigkeit | apt lehnt ab und ändert nichts; dpkg lässt das Paket unkonfiguriert, Konfiguration scheitert, `dpkg --remove` stellt den Ausgangszustand her |
| Dateikonflikt | Datei eines fremden Pakets unter `/usr/bin/pqkeep` wird nicht überschrieben |
| Datenbestand | Schlüssel, öffentlicher Schlüssel, Klartext und zwei verschlüsselte Dateien (Passphrase, Empfänger) entstehen **vor** der ersten Installation; nach jedem Schritt sind Hash, Rechte und Eigentümer unverändert und beide Dateien werden korrekt entschlüsselt |

Upgrade und Downgrade verwenden zwei gekennzeichnete Testrevisionen desselben Builds. Das ist
**kein** Nachweis für ein Upgrade von einer veröffentlichten Vorgängerversion; den gibt es erst,
wenn ein veröffentlichtes `.deb` existiert.

### In echten VMs geprüft (18.11.2026, #163)

Kandidat `pqkeep_0.1.0~beta.2-1~ci.20261115150230.73b6556ba289_amd64.deb` in VMs mit dem
**Kernel der jeweiligen Distribution** (offizielle Cloud-Images, KVM, je 1,5 GB RAM; vor jedem
Fall frischer Snapshot). Nutzerdaten (Schlüssel, öffentlicher Schlüssel, Klartext, je eine mit
Passphrase und für einen Empfänger verschlüsselte Datei) entstanden **vor** der Installation;
nach jedem Schritt wurden Hashes geprüft und beide Dateien entschlüsselt. Werkzeug:
Testumgebung des Maintainers (`pkgtest.py`), Ergebnisse je Lauf protokolliert.

| Fall | Debian 12 (6.1) | Debian 13 (6.12) | Ubuntu 24.04 (6.8) |
|---|---|---|---|
| Installation, `dpkg --verify`, Ver-/Entschlüsseln, `check` | ✓ | ✓ | ✓ |
| Sandbox auf dem Distributionskernel | `landlock=partial seccomp=full` | `landlock=full seccomp=full` | `landlock=partial seccomp=full` |
| Platz voll (auch root-Vorrat) | dpkg bricht ab, Paket nicht installiert | dpkg bricht ab, Paket nicht installiert | dpkg bricht ab (auch Statusdatenbank nicht schreibbar), Paket nicht installiert |
| Echter Abbruch (VM hart aus nach 0,4 / 1,5 / 3 s) | 3× nicht installiert | 1× nicht installiert, 2× „half-installed“ | 3× nicht installiert |

- **Nutzerdaten:** in allen 17 Läufen unverändert (Hashes gleich, beide Dateien entschlüsselbar).
- **Wiederherstellung:** nach Platz schaffen bzw. Neustart immer mit
  `sudo dpkg --configure -a` und erneutem `sudo dpkg -i <paket>`; danach installiert,
  `dpkg --audit` und `dpkg --verify` ohne Befund.
- `landlock=partial` ist bei Kerneln vor 6.12 erwartet (Signal-/Socket-Bereiche erst ab 6.12,
  siehe [SANDBOX.md](../user/SANDBOX.md)).
- Die Abbruch-Zeitpunkte treffen den dpkg-Lauf nicht gezielt; ein Abbruch im Schreiben der
  Statusdatenbank selbst ist damit wahrscheinlich, aber nicht sicher abgedeckt.

### ARM64 auf echter Hardware (18.11.2026, #163)

Archiv `pqkeep-0.1.0-beta.2-dev.73b6556-aarch64-unknown-linux-gnu.tar.gz` (gleicher Build wie
oben, **ohne Paketinstallation**, nur in `/tmp` entpackt) auf einem Raspberry Pi 3 B mit Kali
Linux (rolling, Kernel 6.12, glibc 2.43, 4-KiB-Seiten):

- Die auf amd64 erzeugten Nutzerdaten (siehe oben) ließen sich entschlüsseln (Passphrase und
  Empfänger), `check` und ein neuer Ver-/Entschlüsselungs-Durchlauf liefen fehlerfrei.
- Historischer Befund des beta.2-Archivs: Der Raspberry-Pi-Kernel bot kein Landlock; diese
  Version warnte und lief mit Seccomp weiter. Der aktuelle Stand verlangt vollständiges
  Landlock (#411; [SANDBOX.md](../user/SANDBOX.md)); das alte Archiv belegt den aktuellen
  Build nicht.

### Nicht nachgewiesen

- **ARM64 mit 64-KiB-Seiten**: keine Hardware vorhanden. Ein voll emulierter Versuch (QEMU ohne
  Hardware-Beschleunigung, Ubuntu 24.04 mit 64-KiB-Kernel) startete auf der Test-Hardware
  nicht bis zur Anmeldung und ist kein Nachweis.
- **Debian-Paket auf ARM64-Hardware**: nur in nativen Containern (siehe oben) geprüft, auf dem
  Raspberry Pi nur das Archiv ohne Installation.
- **memlock** auf den Distributionskerneln: Die Sandbox ist geprüft, die Zahl gesperrter Seiten
  wurde in den VMs nicht gemessen (nur in der CI auf dem Runner-Kernel).
- Ubuntu 22.04 und 26.04 nur in Containern (Kernel des Runners), nicht in VMs.
- Andere Distributionen (Linux Mint, Raspberry Pi OS u. a.; Kali nur wie oben ohne Paket) und
  32-Bit-ARM (`armhf`).
