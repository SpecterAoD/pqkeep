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
Context menus created manually with `pqkeep integrate` remain user data and can become
stale; remove them explicitly with the existing CLI beforehand if desired. Packaging
never invokes integration commands automatically.

### Archives (Linux and Windows)

Besides the packages, releases include archives: `pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz`,
`pqkeep-<version>-aarch64-unknown-linux-gnu.tar.gz` and `pqkeep-<version>-x86_64-pc-windows-msvc.zip`.
They contain the program (Windows: `pqkeep.exe` and `pqkeepw.exe`), `LICENSE`, `NOTICE`,
`LICENSES-wordlists.md` and the README. Before unpacking, verify checksum, attestation and signature as
described in the [README](../../../README.md#verifying-a-release).

```sh
tar xzf pqkeep-<version>-x86_64-unknown-linux-gnu.tar.gz
./pqkeep-<version>-x86_64-unknown-linux-gnu/pqkeep --version
```

Windows (PowerShell): `Expand-Archive pqkeep-<version>-x86_64-pc-windows-msvc.zip .`, then
`.\pqkeep-<version>-x86_64-pc-windows-msvc\pqkeep.exe --version`. An archive installs nothing: copy the
program into a folder on your search path (for the context menu put `pqkeepw.exe` next to it, see
[INTEGRATION.md](INTEGRATION.md)). The Windows program is not signed, so SmartScreen may warn on the
first start ([signing policy](../../../CODE_SIGNING_POLICY.md)). The Linux archives bring neither man pages nor
the `CAP_IPC_LOCK` capability; for locked memory see the next section.

### Locked memory (memlock)

PQKeep locks secrets and the Argon2id workspace in RAM so nothing is swapped out: 256 MiB for the
`standard` profile, 1 GiB for `hardened`. The usual user limit (`ulimit -l`, often only 8 MiB) is too
small. **Without raising it PQKeep is not insecure:** it stops ("secret memory could not be locked …",
naming limit and remedy) instead of running unlocked.

- **Debian package:** `postinst` gives only `/usr/bin/pqkeep` `CAP_IPC_LOCK` on every install and
  upgrade (`setcap cap_ipc_lock+p`, package `libcap2-bin`). It is only "permitted"; pqkeep enables it
  itself at startup, so the program also starts where the capability is unavailable (e.g. Docker
  containers), where the normal limit then applies (`--ulimit memlock=…`) – permanent, for all users, no group and no
  re-login; other programs and limits stay unchanged. Check: `getcap /usr/bin/pqkeep` →
  `cap_ipc_lock=p`. Removing the package removes it as well.
- **tar.gz:** once `sudo setcap cap_ipc_lock+p /path/to/pqkeep` (again after replacing the binary;
  not on `nosuid` file systems).
- **Alternatively** raise the limit, e.g. `/etc/security/limits.d/90-pqkeep.conf` with
  `@pqkeep - memlock 1200000` (KiB, for the group after a new login), `LimitMEMLOCK=1200M` in a systemd
  unit, `--ulimit memlock=1258291200` for containers.
- The capability only allows locking memory; Linux then treats the program more strictly (e.g.
  `LD_PRELOAD` is ignored). Windows needs none of this.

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
