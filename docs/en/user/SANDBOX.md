# Sandbox (Linux)

**English** | [Deutsch](../../de/user/SANDBOX.md)

pqkeep restricts itself after start – **irreversibly** and without root privileges of its own. Goal:
even if a vulnerability in pqkeep or a library (JSON, HTTP or archive parser) is exploited, the injected
code cannot read or modify other files, start programs or send data over the network. Implemented with
two kernel mechanisms (SPEC step 5a):

- **Landlock** (from Linux 5.13): allows only certain paths; from 6.7 also no TCP bind/connect, from
  6.12 no signals and abstract Unix sockets outside the sandbox.
- **Seccomp-BPF**: allows only the system calls pqkeep actually needs.

`pqkeep --verbose …` shows the state, for example `Sandbox: landlock=full seccomp=full`.

## What is allowed

| Use | Files (Landlock) | System calls (seccomp) |
|---|---|---|
| `generate` | target directory of `--out` (create, write, rename, remove) | file calls (incl. reading a directory's access ACL via an opened handle, #338), threads; no network |
| `export` | read the key file, target directory | as above |
| `inspect` | read the file shown | as above |
| `encrypt` / `decrypt` | read the source (file or directory recursively), read `--key` or each `--to` file, target directory | as above |
| `check` | read the sources and `--key` – **no** write access | as above |
| `factor` | target directory of `--out` | as above |
| `--factor-file` (with `generate`, `encrypt`, `decrypt`, `check`, `sign`) | additionally read **only this one file** | as above |
| `validate`, `passphrase`, `help`, `man`, `completions` | nothing | as above |
| `serve --init-token` | directory of the token file | as above |
| `serve` (API) | **nothing** (token file and socket are opened beforehand) | only `accept` on the existing socket, no new sockets |
| always | `/dev/tty` (passphrase prompt), `/dev/urandom` (fallback for randomness) | – |

The "target directory" is the directory where the result is created (for `--out report.pqkf` that is
the current directory). pqkeep needs write permission there because a temporary file is created first
and then published atomically. Other files in that directory are therefore reachable as well – write
into a dedicated directory to avoid that.

**Always forbidden** (the process is terminated immediately, signal `SIGSYS`): `execve`/`execveat`
(start programs), `fork`/`vfork`, `ptrace`, `process_vm_readv/writev`, `socket`, `connect`, `bind`,
`listen`; in the CLI additionally `accept`/`accept4`/`socketpair`.

**All other unlisted calls** return the error `EPERM`. This is deliberately not a kill: if another glibc
version uses an unexpected call, there is an error message instead of a crash.

**Details:** `clone` only with `CLONE_THREAD` (threads yes, new processes no); `clone3` returns
`ENOSYS` so that glibc falls back to the checkable `clone`; `ioctl` without `TIOCSTI`/`TIOCLINUX` (no
injection of terminal input); `prlimit64` read-only; `prctl` only for names.

## Interactive menu

Landlock cannot be relaxed. The menu therefore starts **every action as its own process** with the
full sandbox for exactly that action. The menu process itself is not restricted (it must be able to
start programs) but processes neither passphrases nor keys – it only asks for paths and names (also
the path of a factor file; it is read only in the child process). The same applies to the guided flows
(`pqkeep generate`, `sign`, `verify` in a terminal without the required arguments): they only ask and
then start the same commands as separate processes with the full sandbox.

## `--no-sandbox`

Disables both – **for troubleshooting only**, if pqkeep does not start with the sandbox. A warning
with the risks appears; in a terminal an additional confirmation is required (default: no). Please
report the problem then (distribution, kernel, `pqkeep --verbose`).

## Limitations

- **Linux only.** Windows has no equivalent mechanism without major effort (AppContainer); there is
  no sandbox there.
- **Old kernel without full Landlock support:** the operation fails before processing secrets.
  Partial support (for example kernel 6.8: files and TCP but no signal scope) is insufficient.
- **Seccomp only on `x86_64` and `aarch64`** (a limit of seccompiler); otherwise the operation fails.
- **Extended attributes:** the CLI may read extended attributes only of opened files (`fgetxattr`,
  needed to detect ACLs, #338) – and Landlock only lets it open the listed paths. Path-based
  `getxattr` stays forbidden (test `extended_attributes_only_inside_permitted_paths`).
- The target directory is writable as a whole (see above).
- Behind a reverse proxy the API stays restricted to its socket; the proxy itself is not part of the
  sandbox.
- The sandbox does not protect against an already compromised machine (see
  [THREAT_MODEL.md](../reference/THREAT_MODEL.md)).

## Maintaining the lists

The lists in `src/hardening/sandbox/syscalls.rs` were determined with `strace -f` from the real flows
(all CLI commands including the terminal prompt, the API with all endpoints, `hardened`, Ctrl+C). Check
them again for new features or dependencies; the tests `sandbox_api`, `sandbox_cli` and `cli_sandbox`
run under Linux with the sandbox active.
