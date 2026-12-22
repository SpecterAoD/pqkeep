# PQKeep on servers

**English** | [Deutsch](../../de/user/SERVER.md)

PQKeep needs **no separate server variant**: the same program runs without a GUI, over SSH, in cron
and systemd (optionally built without REST API and network code: `--no-default-features --features secret-alloc`).

**Core idea – the server only holds the public key:** in **recipient mode** there is **no secret** on the
server; a compromised server can read future data but **cannot open existing backups**. Create the key
pair once on a trusted machine (ML-KEM-1024 = NIST category 5; default ML-KEM-768 = category 3), copy only
`backup.pub.json` to the server, keep the private key offline and check the fingerprint once.

**Database backup example and systemd timer:** see the script and units above (dump with `umask 077`,
ideally on tmpfs; encrypt with `--batch --to`; delete the plaintext dump; upload with rclone/rsync/S3 CLI;
`LimitMEMLOCK=1200M` for locked memory, see [INSTALL](INSTALL.md#locked-memory-memlock);
systemd hardening with `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths`; optional
`LoadCredential=` plus `--passphrase-file "$CREDENTIALS_DIRECTORY/…"`). restic/Borg encrypt themselves (not
post-quantum); put PQKeep in front for quantum-resistant backup files. **From a pipe without plaintext on
disk** (#83, format v4 "stream"): `pg_dump -Fc db | pqkeep --batch encrypt --stdin --to backup.pub.json --out
db.pqkf` or `--stdout | rclone rcat …`; with `--stdin` the passphrase only comes from `--passphrase-file` (or
recipients only), `--sign-with` needs `--sign-passphrase-file`; `--stdout` writes without a temporary file and
sends messages to stderr; a broken pipe ends with exit 1. Restore into a file only (`pqkeep decrypt db.pqkf -o
db.dump`), never from a pipe; versions up to beta.4 cannot open streams. Several admins with their own keys: repeated `--to` (up to 64 recipients, format v2).
A directory backup **aborts with exit 1** if two names in it differ only in case, because the archive could
not be restored otherwise (#397, [FILE_FORMAT.md](../reference/FILE_FORMAT.md)); check once with
`find DIRECTORY | sort -f | uniq -Di`. Older archives of this kind: `decrypt --case-sensitive`.

**Checking backups (`pqkeep check`):** checks encrypted files **completely** – all chunks, checksums and
archive paths as when decrypting – but writes **nothing** (no target or temporary files; the sandbox only
allows reading). It needs the private key or passphrase, so run it on the admin machine:
`pqkeep check --key backup.key.json /mnt/backups/*.pqkf`. One line per file (`OK: …` on stdout, `ERROR: …`
on stderr) plus a summary; every file is checked. Exit code 0 all fine, 3 wrong key/passphrase **or**
tampering (deliberately indistinguishable), 1 other error, 2 usage; with several files the first error
counts. `pqkeep inspect` without a secret only shows header data – **no** integrity check.

### JSON monitoring

Use the executable [Bash example](../../../scripts/check_backups.sh) with **jq ≥ 1.6**, or the
[PowerShell example](../../../scripts/check_backups.ps1) with **PowerShell ≥ 7.4** (`pwsh` on Linux). Both run `pqkeep --batch check --json --key … --passphrase-file …`.
Use scripts from a reviewed checkout and adapt all executable, key, passphrase and backup paths.
The selection must use the same key and its passphrase; these examples target recipient backups
without an additional factor file.

**Linux – save as a standalone Bash script:**

```bash
#!/usr/bin/env bash
shopt -s nullglob
files=(/mnt/backups/*.pqkf)
exec bash /opt/pqkeep/scripts/check_backups.sh \
  /usr/local/bin/pqkeep /secure/backup.key.json /secure/pass "${files[@]}"
```

`nullglob` makes an unmatched glob an empty list, which fails monitoring. To detect individual
missing backups too, use expected paths, e.g.
`files=("/mnt/backups/daily.pqkf" "/mnt/backups/weekly.pqkf")`. A glob only knows existing entries;
it cannot guarantee completeness. Select 1–1000 sources per invocation (the CLI limit).

**PowerShell – save as a standalone `.ps1` script and run with `pwsh -NoProfile -NonInteractive -File`:**

```powershell
$ErrorActionPreference = 'Stop'
$files = @(Get-ChildItem -LiteralPath '/srv/backups' -Filter '*.pqkf' -File |
    ForEach-Object { $_.FullName })
& '/opt/pqkeep/scripts/check_backups.ps1' `
    -Pqkeep '/usr/bin/pqkeep' `
    -KeyFile '/etc/pqkeep/backup.key.json' -PassphraseFile '/etc/pqkeep/pass' -Sources $files
exit $LASTEXITCODE
```

An expected list also works: `$files = @('/srv/backups/daily.pqkf', '/srv/backups/weekly.pqkf')`.
Literal paths and argument arrays preserve spaces, Unicode and special characters. Run the
scripts as separate processes; do not source/dot-source them into your session.

**Validation and exit codes:** Only documented [JSON.md](JSON.md) fields are used: `schema`,
`command`, `ok`, `exit_code`, `results`, `summary` and `error.code`/`error.kind`. Additional fields
are allowed. Result sources must match the selection, counts and codes must agree. Failed sources
are printed with escaped paths and stable kinds, e.g. `FEHLER / ERROR: "…/daily.pqkf" (decrypt_failed)`,
followed by counters. `decrypt_failed` deliberately cannot distinguish wrong credentials from tampering.

- **0** only for complete, consistent success. Non-zero PQKeep process codes are preserved;
  for multiple file failures the first code counts, not the highest one.
- Early errors (e.g. missing key or a single missing source) may have only `error`. Report the
  command failure and mark the selection **unverified**, without requiring `results`/`summary`.
- Empty selection/invalid script arguments → **2**; missing tools/start failure → **1**.
  Missing, invalid or inconsistent JSON fails: preserve a non-zero process code, otherwise **1**.
  PQKeep argument errors can return 2 **without JSON**.
- Bash guards the invocation with `if` so `set -e` does not skip parsing. PowerShell immediately
  saves `$LASTEXITCODE`, handles native exit codes locally and catches `ConvertFrom-Json` errors.
  stderr is kept out of the JSON stream.

**Secrets and limits:** The scripts never read the passphrase file themselves; only its path is
passed. No passphrase in code, arguments or environment variables. Provision the file securely
beforehand: UTF-8 without BOM, one line, at most 4 KiB, regular file; owner-only permissions
`0600`/`0400` (not checked by PQKeep). Keep the private key and passphrase
on the trusted checking/admin machine. No backup plaintext is written; sandboxing stays enabled.
Bash briefly stores only the JSON response in a private temporary file (`mktemp`, mode `0600`),
removed on exit, so invalid NUL bytes are detected too. PowerShell keeps the response in memory.

Status output contains selected file paths, so protect logs accordingly. Raw JSON, stderr and
parser details are not printed. These examples do not check backup age or expected inventory and
do not replace restore drills. For large selections use smaller invocations and consider a scheduler
timeout; a timeout must count as failure. Review cron/systemd/Task Scheduler integration separately;
these examples do not install a service.

**Unattended options:** `--batch` never prompts (missing input → exit code 2); a secret target
without effective private permissions is refused with exit code 8 unless the operator explicitly
passes `--allow-unprotected-target`. That permits every local account and anyone holding the medium
to read the output; use a private directory or `umask=077` instead where possible. For an
interactive single-target `generate` or `decrypt`, the CLI checks the target before asking for
the passphrase or factor file, so accepting the warning does not repeat those prompts. The actual
write checks protection again and aborts if it has changed. `--passphrase-file <path>`
reads one line from a regular, non-link file ≤ 4 KiB, on Linux readable by the owner only (`chmod 600`/`400`)
and owned by the calling user or root (systemd credentials); `--passphrase-stdin` reads one line (not
together with `--passphrase-file`); `encrypt --sign-with … --sign-passphrase-file <path>` reads the signing
key's passphrase with the same rules (needed when the file itself gets a passphrase, #286). **No environment variables** for passphrases (visible via `/proc`, crash
reports, child processes).
A passphrase on the server is weaker than recipient mode – prefer recipient mode for backups.

**Exit codes:** 0 success, 1 error, 2 usage (also `--batch` without input), 3 decryption failed, 4 weak
passphrase, 5 target exists, 6 reserved (formerly context menu), 7 invalid signature, 8 unprotected
secret target – a stable interface.
`--json` for `encrypt`, `decrypt`, `check`, `inspect`, `verify` ([JSON.md](JSON.md)).

**Limits:** no daemon and no own upload (the CLI sandbox forbids network access by design); release
binaries for Linux x86_64 and ARM64 (also as Debian packages); check
backups regularly with `pqkeep check` and do a real restore now and then.
