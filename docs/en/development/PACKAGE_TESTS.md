# Debian package tests

Tested are the CI candidates `pqkeep_<version>_amd64.deb` and `pqkeep_<version>_arm64.deb`; the release
packages `pqkeep-<version>-<architecture>.deb` are the same files under a different name.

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
| User data | key file, plaintext and an age file are created **before** the first installation; after every step hash, permissions and owner are unchanged and the age file decrypts correctly |

Upgrade and downgrade use two marked test revisions of the same build. This is **not** evidence
for upgrading from a published predecessor; that requires a published `.deb`.

### Without evidence

- **Real VMs with the distribution's own kernel** and **ARM64 hardware:** not tested with the current package.
- **ARM64 with 64 KiB pages:** no hardware available.
- **memlock** on the distribution kernels: tested in CI on the runner kernel only.
- Other distributions and 32-bit ARM (`armhf`).
