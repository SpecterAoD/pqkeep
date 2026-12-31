# Hardening a Linux system against root

PQKeep cannot protect a key from root on the same machine ([threat model](THREAT_MODEL.md#out-of-scope)). `memfd_secret` closes
one way, reading through `/proc/<pid>/mem`, but root can still take control of the program. The settings below close further ways.
PQKeep changes none of them and does not show their state.

**What no setting here changes:** root can replace the `pqkeep` program, record the keyboard or the terminal, and copy key files and
passphrase files. These settings only make it harder to read keys out of a *running* program.

## The stronger way: no key on the machine

- **Only encrypt on the server.** It needs the age recipient or the OpenPGP certificate, no secret
  ([servers](INSTALL.md#servers)). Root can then read new data, but not open old backups.
- **Keep the keys on a machine without a network** and decrypt or sign there.
- **Hardware modules:** PQKeep supports none. As of 2026-12-31 Yubico offers a
  [beta programme](https://www.yubico.com/pqc-beta-program/) with ML-KEM and ML-DSA "for testing and evaluation, not production
  use". Makers of large modules (HSMs) announce both algorithms too; that was not checked at the source.

## What each setting stops

Tried on 2026-12-31 as root in virtual machines with Ubuntu 24.04 (Linux 6.8) and Debian 13 (Linux 6.12), with the same result on
both. "Stops" means that the attempt was refused.

| Attempt by root | Default | `ptrace_scope=3` | Lockdown `integrity` | Lockdown `confidentiality` |
|---|---|---|---|---|
| Attach a debugger (`ptrace`), read `/proc/<pid>/mem` | works | **stops** | works | not tried alone |
| Read memory of a program with an uprobe | works | works | works | **stops** |
| Set a kprobe, read `/proc/kcore` | works | works | works | **stops** |
| Load an unsigned kernel module | works | works | **stops** | **stops** |
| Read `/dev/mem` | stops | stops | stops | stops |

So `ptrace_scope=3` alone is not enough, and Secure Boot alone is not either: it switches on only `integrity`. Use
**`ptrace_scope=3` together with lockdown `confidentiality`**. Secure Boot adds that only a signed kernel starts.

## The settings

### Lockdown

Add `lockdown=confidentiality` to `GRUB_CMDLINE_LINUX` in `/etc/default/grub`, run `sudo update-grub` and restart.

- **Check:** `cat /sys/kernel/security/lockdown` shows `[confidentiality]`.
- **Until the next start** it cannot be lowered, not even by root (tried).
- **Side effects:** no hibernation (tried); no unsigned modules, which includes drivers you built yourself, for example with DKMS,
  unless they are signed with an enrolled key; no kprobes, and tracing tools that need them fail.
- **Limit:** root can change the boot configuration and restart. Lockdown also does not stop an attack through a bug in the kernel.

### Secure Boot

Switched on in the firmware. The kernel then starts with lockdown `integrity` and accepts only signed modules (tried).

- **Check:** `mokutil --sb-state` shows `SecureBoot enabled`.
- **Limit:** the kernel command line and the initial RAM disk are not covered by the signature on a usual Debian or Ubuntu
  installation, so root can remove `lockdown=confidentiality` for the next start (read, not tried).

### No debugger

Put `kernel.yama.ptrace_scope = 3` into `/etc/sysctl.d/90-ptrace.conf` and run `sudo sysctl --system`.

- **Check:** `sysctl kernel.yama.ptrace_scope`.
- **Until the next start** it cannot be lowered (tried).
- **Side effects:** debuggers and `strace` stop working for everyone, also for programs they start themselves (tried).

### Kernel modules

`module.sig_enforce=1` on the kernel command line refuses unsigned modules without the rest of lockdown.
`sysctl -w kernel.modules_disabled=1` refuses every further module, signed ones too, until the next start (both tried).

- **Check:** `cat /sys/module/module/parameters/sig_enforce` and `sysctl kernel.modules_disabled`.
- **Side effects of `modules_disabled`:** new devices and file systems whose module is not loaded yet do not work. Set it only after
  everything has started.

### Swap, hibernation and core dumps

PQKeep's locked memory is not swapped, its core dumps are off, and hibernation is off while it holds `memfd_secret` memory
([memory hardening](MEMORY_HARDENING.md)). Other programs have no such protection: an editor or `pg_dump` can leave the plaintext in
swap or in a dump.

- **Swap:** encrypt it or use none. Check: `swapon --show`.
- **Core dumps of other programs:** a limit of 0 (`ulimit -c 0`, `LimitCORE=0`) is not enough. The kernel ignores it when
  `kernel.core_pattern` starts with `|` and hands the memory to a program; Apport on Ubuntu saved it in `/var/crash` despite the
  limit (tried). To save no dump at all, put `kernel.core_pattern = |/bin/false` into `/etc/sysctl.d/90-core.conf`, on Ubuntu also run
  `sudo systemctl disable --now apport.service`, because Apport sets its own pattern at the start, and restart (tried).
  Check: `sysctl kernel.core_pattern`. Side effect: no crash reports, also none for finding bugs.

### A separate account

Run a service that uses PQKeep under its own account, as in the [example](INSTALL.md#example-database-backup). A break-in into another
service then does not reach its key and passphrase files. It does not help against root.
