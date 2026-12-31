# Installation

### Debian package

Releases include Debian packages for AMD64 and ARM64:
`pqkeep-<version>-amd64.deb` and `pqkeep-<version>-arm64.deb` on the
[releases page](https://github.com/SpecterAoD/pqkeep/releases). Verify the file before
installing it – checksum, attestation and Sigstore signature as described in the
[README](../README.md#verifying-a-release). A checksum alone does not authenticate a package.
There is no APT repository: update by installing the newer package.

To test a development state, every Release workflow run also produces the Actions artifacts
`candidate-debian-amd64` and `candidate-debian-arm64` (retained for 14 days, unsigned, file
name `pqkeep_<Debian-version>_<architecture>.deb`). Use your own reviewed workflow run only.

Each package requires the matching architecture (64-bit Linux AMD64 or ARM64) and the
libraries declared in its metadata. Both builds run natively on Ubuntu 22.04;
`dpkg-shlibdeps` calculates the actual dependencies. Checks cover Debian 12 and 13 and
Ubuntu 22.04, 24.04 and 26.04 in native test containers of both architectures: install,
reinstall, upgrade, downgrade, removal, purge and rejected packages. Scope, limits and
cases without evidence are listed in the [development guide](DEVELOPMENT.md#package-tests). Other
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
pqkeep --help
man pqkeep
```

APT resolves the declared dependencies. The executable is `/usr/bin/pqkeep`; the
manual page and Bash/Zsh/Fish completions use standard `/usr/share` locations.
Licenses, copyright, dependency license inventory and change logs are in
`/usr/share/doc/pqkeep`. No service starts, account is created or user profile is modified.

Remove the package with `sudo apt remove pqkeep`. Even `sudo apt purge pqkeep` leaves
user-created keys and files untouched: the package has no conffiles and no maintainer
scripts.

### Archives (Linux)

Besides the packages, releases include archives: `pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz`
and `pqkeep-<version>-aarch64-unknown-linux-gnu.tar.gz`.
They contain the program, `LICENSE`, `NOTICE`,
`LICENSES-wordlists.md` and the README. Before unpacking, verify checksum, attestation and signature as
described in the [README](../README.md#verifying-a-release).

```sh
tar xzf pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz
./pqkeep-<version>-x86_64-unknown-linux-gnu/pqkeep --version
```

An archive installs nothing: copy the program into a folder on your search path. The archives bring no man pages. Before
using passphrases, raise the memlock limit: [Locked memory](#locked-memory-memlock).

### Shell completions and man page for archives

Before running these commands, make sure `pqkeep` is on your `PATH` in the shell
you want to set up. All steps below are for your user account. After setup,
open a new shell and press Tab after typing `pqkeep ins` to try the completion.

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

#### Man page (Linux)

Run these commands in a POSIX shell such as Bash or Zsh.

```sh
mkdir -p "$HOME/.local/share/man/man1"
pqkeep man > "$HOME/.local/share/man/man1/pqkeep.1"
man pqkeep
```

`man` searches `~/.local/share/man` when `~/.local/bin` is on your `PATH`
(for example because `pqkeep` lives there). If `man` does not find the page, or
shows a different copy (for example one from an installed package),
open the generated file directly:

```sh
man "$HOME/.local/share/man/man1/pqkeep.1"
```

### Locked memory (memlock)

PQKeep keeps secrets in locked memory that counts against the "memlock" limit (`ulimit -l`, often only 8 MiB).
**That default is too small for every operation with a passphrase; raise the limit before the first use.**

| Memory | Used for | Demand |
|---|---|---|
| `memfd_secret` (#480) | everything a cryptographic call computes, and the buffers for keys and passphrases | Argon2id: 256 MiB (`standard`) or 1 GiB (`hardened`); age and OpenPGP files: about 4.5 MiB (decrypting OpenPGP: 5.5 MiB); buffers: at least one page each; **all processes of the user together** |

`memfd_secret` memory is removed from the kernel's own mapping, so not even root can read it through
`/proc/<pid>/mem`; root can still take control of the program and make it write the key out. **If the limit
is too small PQKeep is not insecure:** it stops ("secret memory could not be locked …", naming limit and
remedy) instead of running with less protection. PQKeep never raises the limit itself.

**Raise the limit.** 1200 MiB is enough for one operation with the profile `hardened` or four with `standard`
at the same time. Templates ship in the archive and under `/usr/share/doc/pqkeep/`; nothing is activated automatically:

- **Users:** [`memlock-limits.conf`](../packaging/linux/memlock-limits.conf) →
  `/etc/security/limits.d/90-pqkeep.conf` (1200 MiB for the group `pqkeep`, after a new login).
- **systemd services:** [`memlock-systemd.conf`](../packaging/linux/memlock-systemd.conf) →
  `/etc/systemd/system/SERVICE.service.d/pqkeep-memlock.conf` (`LimitMEMLOCK=1200M`), then
  `systemctl daemon-reload`. `limits.d` does not apply to system services.
- **Containers:** `docker run --ulimit memlock=1258291200 …` (bytes; Compose: `ulimits: memlock: 1258291200`); more under
  [Docker and Podman](#docker-and-podman).

Trade-off: whoever has the limit can lock up to 1200 MiB of RAM that cannot be swapped out.

**Weaker, only by explicit choice:** `--allow-without-secretmem` lets PQKeep use merely locked memory
(`mlock`) where `memfd_secret` is missing (kernel without `CONFIG_SECRETMEM`, switched off as in Debian 12's kernel 6.1, or a container policy that blocks the call) or its
quota is exhausted, and prints a warning every time. Such memory is not swapped and not in dumps of the
process, but root and kernel read bugs can reach it. If it cannot be locked either, PQKeep still stops.

`mlock` obeys the same limit, so raise it for this option too.

### Freed kernel memory (init_on_free)

After a forced end of PQKeep, parts of a key can stay in memory that the kernel has freed ([measurement](MEMORY_HARDENING.md#after-a-forced-end)).
With the kernel parameter `init_on_free=1` the kernel overwrites memory when it frees it. On Debian and Ubuntu add it to
`GRUB_CMDLINE_LINUX` in `/etc/default/grub`, run `sudo update-grub` and restart. Check: `sudo dmesg | grep 'mem auto-init'` shows
`heap free:on`. The kernel documentation gives a cost of 3–5 % in most cases, up to 8 %. It does not remove what is still
in use, and in 3 of 28 measured runs with OpenPGP a few bytes stayed all the same.

### Docker and Podman

There is no official image, but PQKeep runs in your own. Measured on x86_64 (#635):

| | Debian 13, kernel 6.12 | Ubuntu 24.04, kernel 6.8 |
|---|---|---|
| Docker | 26.1.5 (runc 1.1.15) | 29.1.3 (runc 1.3.4) |
| Podman, rootless and as root | 5.4.2 (crun 1.21) | 4.9.3 (crun 1.14.1) |

- **Secret memory:** the default seccomp profiles of all of them allow `memfd_secret`. Neither `--privileged` nor an added
  capability is needed, and PQKeep also runs with
  `--user 1000 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --network none`.
- **memlock:** only this limit has to be raised. Docker starts containers with 8 MiB, Podman passes on the limit of the
  host. The smallest value that worked for `standard` was 260 MiB (`--ulimit memlock=272629760`), 256 MiB was too small;
  1200 MiB is enough for `hardened`.
- **Rootless Podman** cannot go above the limit of the user who starts it: with a higher `--ulimit` the container does not start
  (`setrlimit RLIMIT_MEMLOCK: Operation not permitted`). Raise the limit of that user first, as above; no option is needed
  then.
- **Memory limit of the container:** locked memory counts. With Docker, `--memory 128m` made the kernel kill PQKeep
  (exit code 137); 384 MiB was enough for `standard`.
- **A stricter profile** that refuses `memfd_secret`: PQKeep stops and names the reason.

Not tested: aarch64, rootless Docker, SELinux systems, Kubernetes. The protection ends at the kernel of the host, which all
its containers share.

### Servers

PQKeep runs without a GUI, over SSH, in cron and in systemd. It contains no network code and no daemon.

**Core idea – the server only holds the recipient.** Create the key once on a trusted machine and keep
it there. The server only gets the age recipient (`age1pq1…`) or the OpenPGP certificate. There is then
**no secret** on the server: whoever breaks in can read future data but **cannot open existing backups**.

```sh
# on the trusted machine
pqkeep age keygen -n "Backup" -o backup.key.json
pqkeep age recipient backup.key.json          # copy the line age1pq1… to the server
```

#### Example: database backup

The source must be a regular file, so the dump briefly exists as plaintext. Put it on a tmpfs or into
a private directory.

```sh
#!/bin/sh
set -eu
umask 077
work=$(mktemp -d)                 # private directory; PrivateTmp= below keeps it out of the shared /tmp
trap 'rm -rf "$work"' EXIT
pg_dump -Fc mydb > "$work/mydb.dump"
pqkeep --batch age encrypt "$work/mydb.dump" --recipient "$(cat /etc/pqkeep/recipient)" \
  -o "/var/backups/mydb/mydb-$(date +%F).dump.age"
```

Upload the result with the tool of your choice, outside this service.

```ini
# /etc/systemd/system/mydb-backup.service
[Service]
Type=oneshot
User=backup
ExecStart=/usr/local/bin/mydb-backup
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/backups/mydb
CapabilityBoundingSet=
LimitMEMLOCK=1200M
PrivateDevices=yes
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service memfd_secret
```

```ini
# /etc/systemd/system/mydb-backup.timer
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

`LimitMEMLOCK` is needed for locked memory, see [Locked memory](#locked-memory-memlock).

PQKeep does not restrict itself, so these limits matter: the service can only write to `/var/backups/mydb`, has
no network (local sockets such as PostgreSQL's still work) and only common system calls. `memfd_secret` must be
listed explicitly: `@system-service` does not contain it, and without it PQKeep is killed ("Bad system call").
Upload the result in a separate service. Tested on Debian 13 (kernel 6.12) and Ubuntu 24.04 (kernel 6.8) with a
generated file in place of `pg_dump`.

If a service really must decrypt or sign, give it the passphrase as a systemd credential:
`LoadCredential=pqkeep-pass:/etc/pqkeep/pass` and
`--passphrase-file "$CREDENTIALS_DIRECTORY/pqkeep-pass"`. This is weaker than the recipient-only setup.

PQKeep never reads passphrases from environment variables: they would be visible in `/proc`, crash reports and
child processes. Options for unattended use and exit codes: [KEYS.md](KEYS.md#unattended-options).

Settings of the system that make attacks by root harder: [SYSTEM_HARDENING.md](SYSTEM_HARDENING.md).

#### If you do not trust the hoster

Whoever runs the host of a virtual machine can read its memory, including what PQKeep locks. PQKeep cannot prevent
this. Keep the key off that server (recipient only, see above). If it must be used there, run PQKeep in a
confidential VM (AMD SEV-SNP or Intel TDX), which encrypts the memory against the host, and check the VM's
attestation before you hand over the passphrase. PQKeep does not check it, and this setup is **not tested**.

#### Check your backups

Only a restore proves that a backup works. Decrypt one regularly on the trusted machine and load it:

```sh
pqkeep age decrypt mydb-2026-12-01.dump.age -k backup.key.json -o mydb.dump
```

Exit code 3 means a wrong key or passphrase, or a changed or truncated file. `pqkeep` does not check
whether backups are missing or too old; that belongs in your monitoring.

### Build a package locally

On a matching native GNU system (on ARM64 with `aarch64-unknown-linux-gnu`; no cross builds):

```sh
cargo build --release --locked --target x86_64-unknown-linux-gnu
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
python3 scripts/release_deb.py target/x86_64-unknown-linux-gnu/release/pqkeep \
  x86_64-unknown-linux-gnu deb-dist --ci-sha "$(git rev-parse HEAD)"
```

Needed: glibc requirements of at most 2.35 (newer build distributions can produce binaries that the ABI check
correctly rejects), Python 3.10+, Rust/Cargo with cached locked dependencies, `binutils`, `dpkg-dev` and `dpkg`.
Packaging is unprivileged, installs nothing and never overwrites existing packages. `--release` is reserved for
the Release workflow on signed tags. The installation test helper is for the designated disposable GitHub
containers only, never a production machine.

A release package version looks like `0.1.0~beta.2-1` (the tilde sorts pre-releases before `0.1.0-1`); CI versions
such as `0.1.0~beta.2-1~ci.<UTC-time>.<commit>` sort before the corresponding release version.
`pqkeep --version` reports Cargo's upstream version.
