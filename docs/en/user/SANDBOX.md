# Sandbox (Linux)

**English** | [Deutsch](../../de/user/SANDBOX.md)

pqkeep restricts itself after start – **irreversibly** and without root privileges. Goal:
even if a vulnerability in pqkeep or a library (JSON, HTTP or archive parser) is exploited,
injected code cannot read or modify other files, start programs or send data over the network.
Implemented with two kernel mechanisms (SPEC step 5a): **Landlock** (from Linux 5.13; TCP
bind/connect from 6.7; signal/abstract-socket scope from 6.12) restricts paths, **seccomp-BPF**
allows only the system calls pqkeep actually needs. `pqkeep --verbose …` shows the state,
e.g. `Sandbox: landlock=full seccomp=full`.

**What is allowed:** `generate` – the target directory of `--out` (create, write, rename,
remove); `export` – read the key file plus target directory; `inspect` – read the shown file;
`encrypt`/`decrypt` – read the source (file or directory recursively) and `--key` or each `--to` file, plus
target directory; `check` – read the sources and `--key`, **no** write access; `factor` – the target directory of `--out`; `--factor-file` (with `generate`,
`encrypt`, `decrypt`, `check`, `sign`) – additionally read **this one file only**; `validate`, `passphrase`, `help`, `man`, `completions` – nothing;
`serve --init-token` – the token file's directory; `serve` (API) – **nothing** (token file and
socket are opened before), only `accept` on the existing socket. Always: `/dev/tty` (passphrase
prompt) and `/dev/urandom` (randomness fallback). The target directory is writable as a whole
because a temporary file is created there and published atomically – write into a dedicated
directory if other files there must stay out of reach.

**Always forbidden** (process killed with `SIGSYS`): `execve`/`execveat`, `fork`/`vfork`,
`ptrace`, `process_vm_readv/writev`, `socket`, `connect`, `bind`, `listen`; in the CLI also
`accept`/`accept4`/`socketpair`. **All other unlisted calls** return `EPERM` – deliberately not
a kill, so an unexpected call from another glibc version yields an error message instead of a
crash. `clone` only with `CLONE_THREAD`; `clone3` returns `ENOSYS` so glibc falls back to the
checkable `clone`; `ioctl` without `TIOCSTI`/`TIOCLINUX`; `prlimit64` read-only; `prctl` names only.

**Interactive menu:** Landlock cannot be relaxed, so the menu starts **every action as its own
process** with the full sandbox for exactly that action. The menu process itself is not
restricted (it must start programs) but handles neither passphrases nor keys (of a factor file
only the path; the child process reads it). The same holds for
the guided flows (`pqkeep generate`, `sign`, `verify` in a terminal without the required input).

**`--no-sandbox`:** disables both – **for troubleshooting only**. A warning lists the risks; in a
terminal a confirmation is required (default: no). Please report the problem.

**Limitations:** Linux only (no equivalent on Windows without major effort); without Landlock a
warning is shown and seccomp stays active, partial support shows as `landlock=partial`; seccomp
on `x86_64` and `aarch64` only; the target directory is writable as a whole; no protection
against an already compromised host. The lists in `src/hardening/sandbox/syscalls.rs` were
derived with `strace -f`; re-check them when adding features or dependencies.
