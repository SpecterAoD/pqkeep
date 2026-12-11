# Debian package tests

**English** | [Deutsch](../../de/development/PACKAGE_TESTS.md)

Stand: 18.11.2026 (die genannten Belege beziehen sich auf einen Kandidaten von `0.1.0~beta.2`;
Erneuerung gegen die aktuelle Beta steht aus). Geprüft
werden die CI-Kandidaten `pqkeep_<Version>_amd64.deb` und `pqkeep_<Version>_arm64.deb`; die
Release-Pakete `pqkeep-<Version>-<Architektur>.deb` sind dieselben Dateien unter anderem Namen.

As of 2026-11-18 (the evidence cited refers to a `0.1.0~beta.2` candidate; renewal against the current beta is pending). Tested are the CI candidates `pqkeep_<version>_amd64.deb` and
`pqkeep_<version>_arm64.deb`; the release packages `pqkeep-<version>-<architecture>.deb` are the
same files under a different name.

### Target systems

Debian 12 and 13 and Ubuntu 22.04, 24.04 and 26.04 LTS are tested for amd64 and arm64 in
**native containers**: the official image (pinned by digest) on a GitHub runner of the same
architecture, without emulation or privileged options. Userspace, package management and
libraries come from the target distribution; the **kernel is the runner's** (Ubuntu 22.04,
4 KiB pages). The full Rust tests including sandbox and memlock tests run natively on both
runner architectures (regular CI), not inside every container. Full-system emulation and purely
static checks are not used as evidence.

### Cases per target system

Every job runs `scripts/release_deb_smoke.py` and `scripts/release_deb_lifecycle.py`. PQKeep
runs as an unprivileged user; package management happens only in the disposable container.
`--force-…` is never used. Commands, versions and exit codes are in the job logs.

| Case | Required statement |
|---|---|
| Lintian | no overrides, no error |
| First install | dependencies resolvable; files, permissions (root:root, 0755/0644) and content as packaged; clean `dpkg --verify`; help DE/EN; smoke test with active seccomp sandbox |
| Reinstall | same version again; state and files correct |
| Upgrade | candidate → successor test package (same binary, later version) |
| Downgrade | successor → candidate, explicitly with `--allow-downgrades` |
| Interrupted configuration | unpacked only (`dpkg --unpack`), then `dpkg --configure`; fully installed afterwards |
| Removal / purge | only package files removed, nothing left behind |
| Wrong architecture | the other architecture's package is rejected, no package state |
| Damaged package | truncated and corrupted files are rejected; nothing left behind |
| Missing dependency | apt refuses and changes nothing; dpkg leaves the package unconfigured, configuration fails, `dpkg --remove` restores the initial state |
| File conflict | a foreign package's file at `/usr/bin/pqkeep` is not overwritten |
| User data | key, public key, plaintext and two encrypted files (passphrase, recipient) are created **before** the first installation; after every step hash, permissions and owner are unchanged and both files decrypt correctly |

Upgrade and downgrade use two marked test revisions of the same build. This is **not** evidence
for upgrading from a published predecessor; that requires a published `.deb`.

### Checked in real VMs (2026-11-18, #163)

Candidate `pqkeep_0.1.0~beta.2-1~ci.20261115150230.73b6556ba289_amd64.deb` in VMs running **each
distribution's own kernel** (official cloud images, KVM, 1.5 GB RAM each; fresh snapshot before
every case). User data (key, public key, plaintext, one file encrypted with a passphrase and one
for a recipient) was created **before** installation; after every step hashes were checked and
both files decrypted. Tool: the maintainer's test environment (`pkgtest.py`), results logged per
run.

| Case | Debian 12 (6.1) | Debian 13 (6.12) | Ubuntu 24.04 (6.8) |
|---|---|---|---|
| Install, `dpkg --verify`, encrypt/decrypt, `check` | ✓ | ✓ | ✓ |
| Sandbox on the distribution kernel | `landlock=partial seccomp=full` | `landlock=full seccomp=full` | `landlock=partial seccomp=full` |
| Disk full (incl. root reserve) | dpkg aborts, package not installed | dpkg aborts, package not installed | dpkg aborts (status database not writable either), package not installed |
| Real abort (VM powered off after 0.4 / 1.5 / 3 s) | 3× not installed | 1× not installed, 2× "half-installed" | 3× not installed |

- **User data:** unchanged in all 17 runs (same hashes, both files decryptable).
- **Recovery:** after freeing space or rebooting, always with `sudo dpkg --configure -a` and
  `sudo dpkg -i <package>` again; afterwards installed, `dpkg --audit` and `dpkg --verify` clean.
- `landlock=partial` is expected on kernels before 6.12 (signal/socket scopes only from 6.12, see
  [SANDBOX.md](../user/SANDBOX.md)).
- The abort times do not target the dpkg run precisely; an abort while writing the status
  database itself is likely but not certainly covered.

### ARM64 on real hardware (2026-11-18, #163)

Archive `pqkeep-0.1.0-beta.2-dev.73b6556-aarch64-unknown-linux-gnu.tar.gz` (same build as above,
**no package installation**, only unpacked in `/tmp`) on a Raspberry Pi 3 B running Kali Linux
(rolling, kernel 6.12, glibc 2.43, 4 KiB pages):

- The user data created on amd64 (see above) decrypted (passphrase and recipient); `check` and a
  new encrypt/decrypt round trip ran without errors.
- Historical result for the beta.2 archive: the Raspberry Pi kernel offered no Landlock; that
  version warned and continued with seccomp. Current behavior requires full Landlock (#411;
  [SANDBOX.md](../user/SANDBOX.md)); this old archive is not evidence for the current build.

### Without evidence

- **ARM64 with 64 KiB pages**: no hardware available. A fully emulated attempt (QEMU without
  hardware acceleration, Ubuntu 24.04 with a 64 KiB kernel) did not boot to a login on the test
  hardware and is not evidence.
- **Debian package on ARM64 hardware**: checked only in native containers (see above); on the
  Raspberry Pi only the archive, without installation.
- **memlock** on the distribution kernels: the sandbox is checked, the number of locked pages was
  not measured in the VMs (only in CI on the runner kernel).
- Ubuntu 22.04 and 26.04 only in containers (runner kernel), not in VMs.
- Other distributions (Linux Mint, Raspberry Pi OS and others; Kali only as above, without the
  package) and 32-bit ARM (`armhf`).
