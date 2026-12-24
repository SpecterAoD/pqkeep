# PQKeep on servers

PQKeep is made for servers: it runs without a GUI, over SSH, in cron and in systemd. It contains no
network code and no daemon.

**Core idea – the server only holds the recipient.** Create the key once on a trusted machine and keep
it there. The server only gets the age recipient (`age1pq1…`) or the OpenPGP certificate. There is then
**no secret** on the server: whoever breaks in can read future data but **cannot open existing backups**.

```sh
# on the trusted machine
pqkeep age keygen -n "Backup" -o backup.key.json
pqkeep age recipient backup.key.json          # copy the line age1pq1… to the server
```

## Example: database backup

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

`LimitMEMLOCK` is needed for locked memory, see [INSTALL.md](INSTALL.md#locked-memory-memlock).

PQKeep does not restrict itself, so these limits matter: the service can only write to `/var/backups/mydb`, has
no network (local sockets such as PostgreSQL's still work) and only common system calls. `memfd_secret` must be
listed explicitly: `@system-service` does not contain it, and without it PQKeep is killed ("Bad system call").
Upload the result in a separate service. Tested on Debian 13 (kernel 6.12) and Ubuntu 24.04 (kernel 6.8) with a
generated file in place of `pg_dump`.

If a service really must decrypt or sign, give it the passphrase as a systemd credential:
`LoadCredential=pqkeep-pass:/etc/pqkeep/pass` and
`--passphrase-file "$CREDENTIALS_DIRECTORY/pqkeep-pass"`. This is weaker than the recipient-only setup.

## Unattended options

| Option | Effect |
|---|---|
| `--batch` | never asks; missing input ends with exit code 2 |
| `--passphrase-file PATH` | reads one line; regular file, not a link, at most 4 KiB, mode `600` or `400`, owned by the user or root |
| `--passphrase-stdin` | reads one line from standard input; not together with `--passphrase-file` |
| `--allow-unprotected-target` | permits secret output where others could read it; without it exit code 8 |
| `--allow-without-secretmem` | permits merely locked memory, with a warning ([INSTALL.md](INSTALL.md#locked-memory-memlock)) |

There are **no environment variables** for passphrases: they would be visible in `/proc`, crash reports
and child processes. `rekey` does not accept `--passphrase-file` ([REKEY.md](REKEY.md)).

All exit codes: [JSON.md](JSON.md#exit-codes).

## Check your backups

Only a restore proves that a backup works. Decrypt one regularly on the trusted machine and load it:

```sh
pqkeep age decrypt mydb-2026-12-01.dump.age -k backup.key.json -o mydb.dump
```

Exit code 3 means a wrong key or passphrase, or a changed or truncated file. `pqkeep` does not check
whether backups are missing or too old; that belongs in your monitoring.
