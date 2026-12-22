# Installation

**English** | [Deutsch](../../de/user/INSTALL.md)

### Debian package

Since v0.1.0-beta.2, releases include Debian packages for AMD64 and ARM64:
`pqkeep-<version>-amd64.deb` and `pqkeep-<version>-arm64.deb` on the
[releases page](https://github.com/SpecterAoD/pqkeep/releases). Verify the file before
installing it – checksum, attestation and Sigstore signature as described in the
[README](../../../README.md#verifying-a-release). A checksum alone does not authenticate a package.
There is no APT repository: update by installing the newer package.

Weekly **previews** of `main` appear as pre-release `preview-<date>.<commit>` – Sigstore-signed, not independently audited,
for testing only (details: [RELEASE.md](../development/RELEASE.md#preview-builds-weekly)). The program shows them with
`+preview.` in `--version`.

To test a development state, every Release workflow run also produces the Actions artifacts
`candidate-debian-amd64` and `candidate-debian-arm64` (retained for 14 days, unsigned, file
name `pqkeep_<Debian-version>_<architecture>.deb`). Use your own reviewed workflow run only.

Each package requires the matching architecture (64-bit Linux AMD64 or ARM64) and the
libraries declared in its metadata. Both builds run natively on Ubuntu 22.04;
`dpkg-shlibdeps` calculates the actual dependencies. Checks cover Debian 12 and 13 and
Ubuntu 22.04, 24.04 and 26.04 in native test containers of both architectures: install,
reinstall, upgrade, downgrade, removal, purge and rejected packages. Scope, limits and
cases without evidence are listed in the [package tests](../development/PACKAGE_TESTS.md). Other
distributions (e.g. Linux Mint, Raspberry Pi OS, Kali) are not tested. The packages are
independent: an AMD64
package cannot be used as an ARM64 package or vice versa; 32-bit ARM (`armhf`) is not
supported.

To install, substitute the actual file name and architecture (`amd64` or `arm64`, see the
first line):

```sh
dpkg --print-architecture
dpkg-deb --info "./pqkeep-<version>-amd64.deb"
sudo apt install "./pqkeep-<version>-amd64.deb"
pqkeep --version
pqkeep --lang en --help
man pqkeep
```

APT resolves the declared dependencies. The executable is `/usr/bin/pqkeep`; German and
English manuals and Bash/Zsh/Fish completions use standard `/usr/share` locations.
Licenses, copyright, dependency license inventory and change logs are in
`/usr/share/doc/pqkeep`. No service starts, account is created or user profile is modified.
Existing commands and the default `api` feature remain available; the server requires
an explicit CLI invocation.

Remove the package with `sudo apt remove pqkeep`. Even `sudo apt purge pqkeep` leaves
user-created keys and files untouched: there are no conffiles, and the only maintainer script is
`postinst` for memory locking (see "Locked memory").
Context menus created with `pqkeep integrate` (versions before 0.2.0) remain user data. From 0.2.0
on, PQKeep no longer contains this command; remove such entries with the older version before
upgrading, or delete them manually. Packaging never touches them.

### Archives (Linux)

Besides the packages, releases include archives: `pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz`
and `pqkeep-<version>-aarch64-unknown-linux-gnu.tar.gz`.
They contain the program, `LICENSE`, `NOTICE`,
`LICENSES-wordlists.md` and the README. Before unpacking, verify checksum, attestation and signature as
described in the [README](../../../README.md#verifying-a-release).

```sh
tar xzf pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz
./pqkeep-<version>-x86_64-unknown-linux-gnu/pqkeep --version
```

An archive installs nothing: copy the program into a folder on your search path. The archives bring neither man pages nor
the `CAP_IPC_LOCK` capability; see [Locked memory](#locked-memory-memlock) for details.

### Shell completions and man page for archives

Before running these commands, make sure `pqkeep` is on your `PATH` in the shell
you want to set up. All steps below are for your user account. After setup,
open a new shell and press Tab after typing `pqkeep en` to try the completion.

#### Bash

Run this to generate the completion and add a `source` line to `~/.bashrc`
(only if it is not there yet, so running it again is safe).
Start an interactive, non-login Bash (run `bash`) so it reads `~/.bashrc`.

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

Add this line to `~/.zshrc` (or to `$ZDOTDIR/.zshrc` if you use `ZDOTDIR`).
Put it before any existing `compinit` call, including one run by a framework
or plugin manager.

```zsh
fpath=("$HOME/.zsh/completions" "${fpath[@]}")
```

If your configuration does not already initialize completion, add these
lines immediately after the `fpath` line:

```zsh
autoload -Uz compinit
compinit
```

#### Fish

Run these commands in Fish. If `XDG_CONFIG_HOME` is set and nonempty, Fish looks
for user completions there under `fish/completions` instead of under `~/.config`.

```fish
set -l pqkeep_fish_config ~/.config/fish
if set -q XDG_CONFIG_HOME; and test -n "$XDG_CONFIG_HOME"
    set pqkeep_fish_config "$XDG_CONFIG_HOME/fish"
end
mkdir -p "$pqkeep_fish_config/completions"
pqkeep completions fish > "$pqkeep_fish_config/completions/pqkeep.fish"
```

#### PowerShell

Run this in the PowerShell edition and host you use. It adds the completion
command to your current user profile once (only an active top-level line counts,
not one in a comment or function; a profile with `dynamicparam`, `begin`,
`process` or `end` blocks is left unchanged with a warning), leaving its existing contents intact.
Open a new session in the same host that loads profiles.

Profiles are scripts: with the execution policy `Restricted` – the default of
Windows PowerShell 5.1 on Windows client systems – the profile is not loaded and
completion stays unavailable. Check with `Get-ExecutionPolicy`; to allow local
scripts for your account only (no administrator rights), run
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. PowerShell 7 uses
`RemoteSigned` by default on Windows. See `Get-Help about_Execution_Policies`.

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

#### Man page (Linux)

Run these commands in a POSIX shell such as Bash or Zsh.

```sh
mkdir -p "$HOME/.local/share/man/man1"
pqkeep --lang en man > "$HOME/.local/share/man/man1/pqkeep.1"
man pqkeep
```

`man` searches `~/.local/share/man` when `~/.local/bin` is on your `PATH`
(for example because `pqkeep` lives there). If `man` does not find the page, or
shows a different copy (for example a localized one from an installed package),
open the generated file directly:

```sh
man "$HOME/.local/share/man/man1/pqkeep.1"
```

Generating the German page with `pqkeep --lang de man` at the same
`pqkeep.1` path replaces the English page.

### Locked memory (memlock)

PQKeep keeps secrets in two kinds of protected memory, and both count against the "memlock" limit
(`ulimit -l`, often only 8 MiB):

| Memory | Used for | Demand | Does `CAP_IPC_LOCK` lift the limit? |
|---|---|---|---|
| locked pages (`mlock`) | secret buffers and the Argon2id workspace | 256 MiB (`standard`), 1 GiB (`hardened`) | yes |
| `memfd_secret` (#480) | stack and heap while a cryptographic call runs | 128 KiB per running call, about 4.5 MiB for age and OpenPGP files; **all processes of the user together** | **no** |

`memfd_secret` memory is removed from the kernel's own mapping, so not even root can read it through
`/proc/<pid>/mem`. **If the limit is too small PQKeep is not insecure:** it stops ("secret memory could
not be locked …", naming limit and remedy) instead of running with less protection. PQKeep never raises
the limit itself.

**Best option: raise the limit.** It covers both kinds and several operations at once
(with 8 MiB a second age or OpenPGP operation of the same user already fails). Templates ship in the
archive and under `/usr/share/doc/pqkeep/`; nothing is activated automatically:

- **Users:** [`memlock-limits.conf`](../../../packaging/linux/memlock-limits.conf) →
  `/etc/security/limits.d/90-pqkeep.conf` (1200 MiB for the group `pqkeep`, after a new login).
- **systemd services:** [`memlock-systemd.conf`](../../../packaging/linux/memlock-systemd.conf) →
  `/etc/systemd/system/SERVICE.service.d/pqkeep-memlock.conf` (`LimitMEMLOCK=1200M`), then
  `systemctl daemon-reload`. `limits.d` does not apply to system services.
- **Containers:** `docker run --ulimit memlock=1258291200 …` (bytes; Compose: `ulimits: memlock: 1258291200`).

Trade-off: whoever has the limit can lock up to 1200 MiB of RAM that cannot be swapped out.

**Without raising it – only for the Argon2id workspace:**

- **Debian package:** `postinst` gives only `/usr/bin/pqkeep` `CAP_IPC_LOCK` on every install and
  upgrade (`setcap cap_ipc_lock+p`, package `libcap2-bin`). It is only "permitted"; pqkeep enables it
  itself at startup, so the program also starts where the capability is unavailable (e.g. Docker
  containers); the normal limit then applies. Permanent, for all users, no group and no re-login; other
  programs and limits stay unchanged. Check: `getcap /usr/bin/pqkeep` → `cap_ipc_lock=p`. Removing the
  package removes it as well.
- **tar.gz:** once `sudo setcap cap_ipc_lock+p /path/to/pqkeep` (again after replacing the binary;
  not on `nosuid` file systems).
- The capability only allows locking memory; Linux then treats the program more strictly (e.g.
  `LD_PRELOAD` is ignored).

**Weaker, only by explicit choice:** `--allow-without-secretmem` lets PQKeep use merely locked memory
(`mlock`) where `memfd_secret` is missing (kernel without `CONFIG_SECRETMEM`, or a container policy that blocks the call) or its
quota is exhausted, and prints a warning every time. Such memory is not swapped and not in dumps of the
process, but root and kernel read bugs can reach it. If it cannot be locked either, PQKeep still stops.

A release package version looks like `0.1.0~beta.2-1` (the tilde sorts pre-releases before
`0.1.0-1`); the file name follows the scheme of the other release files. CI versions such as
`0.1.0~beta.2-1~ci.<UTC-time>.<commit>` sort before the corresponding release version.
`pqkeep --version` reports Cargo's upstream version. To build locally, use the commands above
(they give the CI version scheme; `--release` is reserved for the Release workflow on signed
tags; on ARM64 with
`aarch64-unknown-linux-gnu`; packaging is native only, cross-packaging for the other
architecture is rejected) on a matching native GNU system with
glibc requirements at most 2.35, Python 3.10+, Rust/Cargo, cached locked dependencies,
`binutils`, `dpkg-dev` and `dpkg`. Packaging is unprivileged and installs nothing. Newer
build distributions can produce binaries that the ABI check correctly rejects.
Existing output packages are never overwritten. The installation test helper is for
the designated disposable GitHub containers only, never a production machine.
