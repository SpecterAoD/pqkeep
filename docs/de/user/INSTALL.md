# Installation

[English](../../en/user/INSTALL.md) | **Deutsch**

### Debian-Paket

Seit v0.1.0-beta.2 enthalten Releases Debian-Pakete für AMD64 und ARM64:
`pqkeep-<Version>-amd64.deb` und `pqkeep-<Version>-arm64.deb` auf der
[Release-Seite](https://github.com/SpecterAoD/pqkeep/releases). Vor der Installation die
Datei prüfen – Prüfsumme, Attestation und Sigstore-Signatur wie im
[README](../../../README.de.md#release-prüfen) beschrieben. Eine Prüfsumme allein bestätigt keine
Herkunft. Es gibt kein APT-Repository: Aktualisiert wird durch Installieren des neueren Pakets.

Wöchentliche **Vorschauen** von `main` erscheinen als Pre-Release `preview-<Datum>.<Commit>` – Sigstore-signiert,
nicht unabhängig geprüft, nur zum Testen (Details: [RELEASE.md](../development/RELEASE.md#vorschau-builds-wöchentlich)).
Das Programm zeigt sie in `--version` mit `+preview.` an.

Zum Testen eines Entwicklungsstands erzeugt jeder Lauf des Release-Workflows zusätzlich die
Actions-Artefakte `candidate-debian-amd64` und `candidate-debian-arm64` (14 Tage verfügbar,
unsigniert, Dateiname `pqkeep_<Debian-Version>_<Architektur>.deb`). Dafür nur den eigenen
geprüften Workflowlauf verwenden.

Jedes Paket benötigt die passende Architektur (Linux AMD64 bzw. ARM64, 64 Bit) und die im
Paket ausgewiesenen Bibliotheken. Beide Builds laufen nativ auf Ubuntu 22.04;
`dpkg-shlibdeps` bestimmt die konkreten Abhängigkeiten. Geprüft werden Debian 12 und 13
sowie Ubuntu 22.04, 24.04 und 26.04 in nativen Testcontainern beider Architekturen:
Installation, Reinstall, Upgrade, Downgrade, Entfernung, Purge und abgewiesene Pakete.
Umfang, Grenzen und nicht nachgewiesene Fälle stehen in der
[Paket-Tests](../development/PACKAGE_TESTS.md). Andere Distributionen (z. B. Linux Mint,
Raspberry Pi OS, Kali) sind nicht geprüft. Die Pakete sind
eigenständig: Ein AMD64-Paket lässt sich nicht als ARM64-Paket verwenden und umgekehrt;
32-Bit-ARM (`armhf`) wird nicht unterstützt.

Installation (Dateiname und Architektur – `amd64` oder `arm64`, siehe erste Zeile –
entsprechend ersetzen):

```sh
dpkg --print-architecture
dpkg-deb --info "./pqkeep-<Version>-amd64.deb"
sudo apt install "./pqkeep-<Version>-amd64.deb"
pqkeep --version
pqkeep --lang de --help
man pqkeep
```

`apt` löst die deklarierten Paketabhängigkeiten auf. Das Programm liegt unter
`/usr/bin/pqkeep`. Deutsche und englische Manpages sowie Completions für Bash, Zsh und
Fish werden in den jeweiligen Standardpfaden unter `/usr/share` installiert.
Lizenztexte, Copyright, Lizenzinventar und Änderungsnotizen liegen unter
`/usr/share/doc/pqkeep`. Es werden keine Hintergrunddienste gestartet, Konten angelegt
oder Desktop-/Shell-Profile geändert. Vorhandene CLI-Befehle und das Standardfeature
`api` bleiben erhalten; ein Server startet nur durch einen ausdrücklichen CLI-Aufruf.

Entfernung:

```sh
sudo apt remove pqkeep
```

Auch `sudo apt purge pqkeep` entfernt keine selbst angelegten Schlüssel oder Dateien im
Benutzerverzeichnis. Das Paket enthält keine Conffiles; einziges Maintainerskript ist `postinst`
für die Speichersperre (siehe unten). Mit
`pqkeep integrate` (Versionen vor 0.2.0) erzeugte Kontextmenüs gehören dem Benutzer. Ab 0.2.0
enthält PQKeep diesen Befehl nicht mehr; solche Einträge vor dem Update mit der älteren Version
oder von Hand entfernen. Das Paket fasst sie nie an.

Die Paketversion eines Releases lautet beispielsweise `0.1.0~beta.2-1` (die Tilde sortiert
Vorabversionen vor `0.1.0-1`); der Dateiname folgt dem Schema der übrigen Release-Dateien.
CI-Versionen wie `0.1.0~beta.2-1~ci.<UTC-Zeit>.<Commit>` sortieren vor der entsprechenden
Release-Version. `pqkeep --version` zeigt die Upstream-Version aus Cargo an. Paket- und
Programmversion haben unterschiedliche Zwecke.

### Archive (Linux)

Neben den Paketen enthalten Releases Archive: `pqkeep-<Version>-x86_64-unknown-linux-gnu.tar.gz`
und `pqkeep-<Version>-aarch64-unknown-linux-gnu.tar.gz`.
Sie enthalten das Programm, `LICENSE`, `NOTICE`,
`LICENSES-wordlists.md` und die README. Vor dem Entpacken Prüfsumme, Attestation und Signatur wie im
[README](../../../README.de.md#release-prüfen) beschrieben prüfen.

```sh
tar xzf pqkeep-<Version>-x86_64-unknown-linux-gnu.tar.gz
./pqkeep-<Version>-x86_64-unknown-linux-gnu/pqkeep --version
```

Ein Archiv installiert nichts: Das Programm in einen Ordner im Suchpfad kopieren. Die Archive bringen weder
Manpages noch die Fähigkeit `CAP_IPC_LOCK` mit; siehe [Gesperrter Speicher](#gesperrter-speicher-memlock).

### Shell-Vervollständigung und Manpage für Archive

Stelle vor dem Ausführen sicher, dass `pqkeep` in der gewünschten Shell über
`PATH` erreichbar ist. Alle Schritte gelten nur für dein Benutzerkonto. Öffne
danach eine neue Shell, tippe `pqkeep en` und drücke Tab, um die
Vervollständigung auszuprobieren.

#### Bash

Führe dies aus, um die Vervollständigung zu erzeugen und eine `source`-Zeile in
`~/.bashrc` einzutragen (nur wenn sie noch fehlt; erneutes Ausführen ist also
unbedenklich). Starte eine interaktive Bash ohne Login
(mit `bash`), damit sie `~/.bashrc` liest.

```bash
mkdir -p "$HOME/.local/share/bash-completion/completions"
pqkeep completions bash > "$HOME/.local/share/bash-completion/completions/pqkeep" &&
  { grep -qxF 'source "$HOME/.local/share/bash-completion/completions/pqkeep"' "$HOME/.bashrc" 2>/dev/null ||
    printf '\n%s\n' 'source "$HOME/.local/share/bash-completion/completions/pqkeep"' >> "$HOME/.bashrc"; }
```

#### Zsh

```zsh
mkdir -p "$HOME/.zsh/completions"
pqkeep completions zsh > "$HOME/.zsh/completions/_pqkeep"
```

Füge diese Zeile in `~/.zshrc` ein (oder in `$ZDOTDIR/.zshrc`, wenn du
`ZDOTDIR` verwendest). Sie muss vor einem vorhandenen `compinit`-Aufruf stehen,
auch wenn ein Framework oder Plugin-Manager ihn ausführt.

```zsh
fpath=("$HOME/.zsh/completions" "${fpath[@]}")
```

Falls deine Konfiguration die Vervollständigung noch nicht initialisiert,
füge direkt nach der `fpath`-Zeile diese Zeilen hinzu:

```zsh
autoload -Uz compinit
compinit
```

#### Fish

Führe diese Befehle in Fish aus. Wenn `XDG_CONFIG_HOME` gesetzt und nicht leer
ist, sucht Fish dort unter `fish/completions` nach Vervollständigungsdateien
für den Benutzer, statt unter `~/.config`.

```fish
set -l pqkeep_fish_config ~/.config/fish
if set -q XDG_CONFIG_HOME; and test -n "$XDG_CONFIG_HOME"
    set pqkeep_fish_config "$XDG_CONFIG_HOME/fish"
end
mkdir -p "$pqkeep_fish_config/completions"
pqkeep completions fish > "$pqkeep_fish_config/completions/pqkeep.fish"
```

#### PowerShell

Führe dies in der PowerShell-Edition und im Host aus, die du verwendest. Der
Befehl zur Vervollständigung wird einmal in dein Benutzerprofil eingetragen
(es zählt nur eine aktive Zeile auf oberster Ebene, nicht in Kommentar oder
Funktion; ein Profil mit `dynamicparam`-, `begin`-, `process`- oder `end`-Blöcken
bleibt mit einer Warnung unverändert); der vorhandene Inhalt bleibt erhalten. Öffne eine neue Sitzung im
selben Host, die das Profil lädt.

Profile sind Skripte: Mit der Ausführungsrichtlinie `Restricted` – Standard von
Windows PowerShell 5.1 auf Windows-Clientsystemen – wird das Profil nicht geladen
und die Vervollständigung fehlt. Prüfen mit `Get-ExecutionPolicy`; lokale Skripte
nur für dein Konto (ohne Administratorrechte) erlaubst du mit
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. PowerShell 7 verwendet
unter Windows standardmäßig `RemoteSigned`. Siehe `Get-Help about_Execution_Policies`.

```powershell
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $PROFILE) | Out-Null
$line = 'pqkeep completions powershell | Out-String | Invoke-Expression'
$ast = $null
if (Test-Path -LiteralPath $PROFILE) {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($PROFILE, [ref]$null, [ref]$null)
}
if ($null -eq $ast) { Add-Content -LiteralPath $PROFILE -Value $line }
elseif ($ast.DynamicParamBlock -or $ast.BeginBlock -or $ast.ProcessBlock -or
        ($ast.EndBlock -and -not $ast.EndBlock.Unnamed)) {
    Write-Warning "Profile uses dynamicparam/begin/process/end blocks - add this line yourself: $line"
}
elseif (@($ast.EndBlock.Statements | ForEach-Object { $_.Extent.Text }) -notcontains $line) {
    Add-Content -LiteralPath $PROFILE -Value ([Environment]::NewLine + $line)
}
```

#### Manpage (Linux)

Führe diese Befehle in einer POSIX-Shell wie Bash oder Zsh aus.

```sh
mkdir -p "$HOME/.local/share/man/man1"
pqkeep --lang de man > "$HOME/.local/share/man/man1/pqkeep.1"
man pqkeep
```

`man` durchsucht `~/.local/share/man`, wenn `~/.local/bin` im `PATH` liegt (etwa
weil `pqkeep` dort liegt). Falls `man` die Seite nicht findet oder eine andere
Kopie anzeigt (etwa eine übersetzte aus einem installierten Paket), öffne die
erzeugte Datei direkt:

```sh
man "$HOME/.local/share/man/man1/pqkeep.1"
```

Wenn du mit `pqkeep --lang en man` die englische Seite am selben Pfad
`pqkeep.1` erzeugst, ersetzt sie die deutsche Seite.

### Gesperrter Speicher (memlock)

PQKeep hält Geheimnisse in zwei Arten geschütztem Speicher; beide zählen gegen das „memlock“-Limit
(`ulimit -l`, oft nur 8 MiB):

| Speicher | Wofür | Bedarf | Hebt `CAP_IPC_LOCK` das Limit auf? |
|---|---|---|---|
| gesperrte Seiten (`mlock`) | Geheimnis-Puffer und Argon2id-Arbeitsspeicher | 256 MiB (`standard`), 1 GiB (`hardened`) | ja |
| `memfd_secret` (#480) | Stack und Heap, solange ein Kryptoaufruf läuft | 128 KiB je laufendem Aufruf, etwa 4,5 MiB bei age- und OpenPGP-Dateien; **alle Prozesse des Benutzers zusammen** | **nein** |

`memfd_secret`-Speicher ist aus der eigenen Abbildung des Kernels entfernt; selbst root kann ihn nicht über
`/proc/<pid>/mem` lesen. **Bei zu kleinem Limit ist PQKeep nicht unsicher:** Es bricht ab („Geheimer
Speicher konnte nicht gesperrt werden …“, mit Limit und Abhilfe), statt mit weniger Schutz zu arbeiten.
PQKeep hebt das Limit nie selbst an.

**Beste Lösung: das Limit anheben.** Das deckt beide Arten und mehrere gleichzeitige Vorgänge ab
(mit 8 MiB scheitert schon ein zweiter gleichzeitiger age- oder OpenPGP-Vorgang desselben Benutzers). Vorlagen
liegen im Archiv und unter `/usr/share/doc/pqkeep/`; aktiviert wird nichts automatisch:

- **Benutzer:** [`memlock-limits.conf`](../../../packaging/linux/memlock-limits.conf) →
  `/etc/security/limits.d/90-pqkeep.conf` (1200 MiB für die Gruppe `pqkeep`, nach neuer Anmeldung).
- **systemd-Dienste:** [`memlock-systemd.conf`](../../../packaging/linux/memlock-systemd.conf) →
  `/etc/systemd/system/DIENST.service.d/pqkeep-memlock.conf` (`LimitMEMLOCK=1200M`), danach
  `systemctl daemon-reload`. `limits.d` gilt für Systemdienste nicht.
- **Container:** `docker run --ulimit memlock=1258291200 …` (Bytes; Compose: `ulimits: memlock: 1258291200`).

Nachteil: Wer das Limit hat, kann bis zu 1200 MiB RAM sperren, die nicht ausgelagert werden können.

**Ohne Anhebung – nur für den Argon2id-Arbeitsspeicher:**

- **Debian-Paket:** `postinst` gibt bei jeder Installation und Aktualisierung nur
  `/usr/bin/pqkeep` die Fähigkeit `CAP_IPC_LOCK` (`setcap cap_ipc_lock+p`, Paket `libcap2-bin`).
  Sie ist nur „erlaubt“ (permitted); pqkeep schaltet sie beim Start selbst ein. So startet das
  Programm auch dort, wo die Fähigkeit fehlt (z. B. Docker-Container); dort gilt dann das normale
  Limit. Dauerhaft, für alle Benutzer, ohne Gruppe und ohne Neuanmeldung; andere Programme und Limits
  bleiben unverändert. Prüfen: `getcap /usr/bin/pqkeep` → `cap_ipc_lock=p`. Mit dem Paket
  verschwindet auch die Fähigkeit.
- **tar.gz:** einmal `sudo setcap cap_ipc_lock+p /pfad/zu/pqkeep` (nach jedem Austausch des
  Programms erneut; nicht auf Dateisystemen mit `nosuid`).
- Die Fähigkeit erlaubt nur das Sperren von Speicher; Linux behandelt das Programm dann strenger
  (z. B. wird `LD_PRELOAD` ignoriert).

**Schwächer, nur nach ausdrücklicher Wahl:** Mit `--allow-without-secretmem` nutzt PQKeep nur gesperrten
Speicher (`mlock`), wo `memfd_secret` fehlt (Kernel ohne `CONFIG_SECRETMEM` oder eine Container-Richtlinie, die den Aufruf sperrt)
oder das Kontingent erschöpft ist, und warnt jedes Mal. Solcher Speicher wird nicht ausgelagert und steht
nicht in Speicherabzügen des Prozesses, ist aber für root und über Lesefehler im Kernel erreichbar. Lässt
auch er sich nicht sperren, bricht PQKeep weiterhin ab.

### Paket lokal bauen

Voraussetzungen: passendes natives GNU-Release-Binary mit glibc-Anforderungen bis 2.35,
Python ab 3.10, Rust/Cargo und die bereits geladenen Lockfile-Abhängigkeiten, `binutils`,
`dpkg-dev` und `dpkg`. Der Paketbau läuft ohne Root-Rechte und installiert nichts.

```sh
cargo build --release --locked --target x86_64-unknown-linux-gnu
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
python3 scripts/release_deb.py target/x86_64-unknown-linux-gnu/release/pqkeep \
  x86_64-unknown-linux-gnu deb-dist --ci-sha "$(git rev-parse HEAD)"
```

Das ergibt ein Paket im CI-Versionsschema; `--release` (Version ohne CI-Suffix) ist dem
Release-Workflow für signierte Tags vorbehalten.
Auf ARM64 entsprechend mit `aarch64-unknown-linux-gnu`. Der Paketbau ist nur nativ möglich:
Ein Paket für die jeweils andere Architektur (Cross-Paketierung) wird abgewiesen.

Auf einer neueren Builddistribution kann die ABI-Prüfung bewusst abbrechen, falls das
Binary neuere glibc-Symbole benötigt. Bestehende `.deb`-Dateien werden nicht überschrieben.
Der Installations-Testhelfer ist ausschließlich für die vorgesehenen kurzlebigen
GitHub-Actions-Container bestimmt, niemals für einen produktiven Rechner.
