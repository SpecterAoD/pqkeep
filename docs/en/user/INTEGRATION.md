# File manager context menu

**English** | [Deutsch](../../de/user/INTEGRATION.md)

Right-click a file or folder → **"Encrypt with PQKeep"**, right-click a `.pqkf` file → **"Decrypt with
PQKeep"**. Supported on Linux: **Nemo** (Cinnamon/Linux Mint), **Nautilus** (GNOME), **Dolphin** (KDE)
and **Thunar** (Xfce, see [Thunar](#thunar-xfce)); on Windows the **Explorer** (see [Windows](#windows)).

## Set up and remove

```
pqkeep integrate install      # set up for the file managers found (--all: for all)
pqkeep integrate status       # what is set up?
pqkeep integrate uninstall    # remove everything again
```

- For the **current user** only, without administrator rights. Files are written only below
  `~/.local/share` (or `$XDG_DATA_HOME`): `nemo/actions/`, `nautilus/scripts/`, `kio/servicemenus/`
  and the list `pqkeep/integration.json`.
- **Fully reversible:** the list remembers every written file with a checksum; `uninstall` removes only
  **unchanged own** files. Foreign files or files you changed are never overwritten or deleted.
- The **absolute path** of this program is registered. Run `install` again after moving it (`status`
  reports a moved program). Temporary locations, paths writable by others and paths containing
  `" ' \` $ \ %` are rejected. Recommended: `~/.local/bin/pqkeep`.
- If the entry is missing afterwards, restart the file manager (for example `nemo -q` or `thunar -q`).
- `integrate` runs in the sandbox and may write only to the folders named above.

## Thunar (Xfce)

Thunar has no action files but **one** file for all "custom actions": `~/.config/Thunar/uca.xml` (or
`$XDG_CONFIG_HOME/Thunar/uca.xml`). It also holds your own actions, so `integrate` is especially
careful:

- Two actions with fixed ids `pqkeep-encrypt` (files and folders) and `pqkeep-decrypt` (`*.pqkf` only)
  are added, each for multiple selection (`%F`), in window or terminal mode (preferably
  `xfce4-terminal -x`). Name, command and description are XML-escaped.
- **Foreign actions are kept byte for byte.** Only the two own blocks change; the list
  `pqkeep/integration.json` (version 2) remembers a checksum per block. If you edited an own block in
  Thunar, or a foreign action carries the same id, it stays ("Not touched").
- **Strict checking instead of guessing:** only the layout Thunar itself writes is accepted (one
  `<actions>` frame, non-nested `<action>` blocks, no comments, DOCTYPE or CDATA, at most 1 MiB, UTF-8).
  Otherwise `integrate` changes nothing and says so. Remedy: change something once in Thunar under
  *Edit → Configure custom actions* and save – Thunar then writes the file in the expected layout.
- **Backup:** before every write to an existing file `uca.xml.pqkeep-bak_YYYY-MM-DD_HHMMZ` is created
  next to it (UTC, recognisable by the `Z`; `-2`, `-3` … within the same minute). The file's mode is
  kept.
- If the file is missing, the system default (`/etc/xdg/Thunar/uca.xml`, for example "Open terminal
  here") is the starting point, as in Thunar – otherwise those entries would be lost.
- `uninstall` removes only the two unchanged own blocks; the file itself stays.
- **Restart Thunar** (`thunar -q`) so the entries appear. Important: whoever edits actions in a running,
  old Thunar overwrites `uca.xml` with its state; the PQKeep entries are then missing (foreign ones are
  not lost) – simply run `install` again.

## Windows

```
pqkeep integrate install      # set up entries in Explorer
pqkeep integrate status
pqkeep integrate uninstall
```

- Only below `HKCU\Software\Classes` (current user, **without administrator rights**):
  `*\shell\PQKeep.Encrypt` (all files), `Directory\shell\PQKeep.Encrypt` (folders) and
  `SystemFileAssociations\.pqkf\shell\PQKeep.Decrypt`. The command is
  `"<path>\pqkeep.exe" context encrypt|decrypt -- "%1"` as `REG_SZ` (no variable expansion).
- Right-click entries for **one** file only (`MultiSelectModel=Single`): with multiple selection Explorer
  would start classic entries once per file. For **several files** `install` also sets up **"Send to →
  PQKeep"** (see [Several files](#several-files)).
- **Fully reversible:** the list `%APPDATA%\PQKeep\integration.json` remembers every entry with a
  checksum over all values and subkeys. `uninstall` removes only unchanged own entries and then parent
  keys that have become empty; foreign or changed ones stay.
- Program path: absolute with drive letter, no network drive, not in the temp folder, no `"` `%`
  characters. Recommended: `%LOCALAPPDATA%\Programs\PQKeep\pqkeep.exe`.
- **Windows 11** shows classic entries only under **"Show more options"** (Shift+F10). Only programs
  with a signed MSIX package get into the new, shortened menu – that is not planned.
- **Dialog windows instead of a console:** if `pqkeepw.exe` sits next to `pqkeep.exe` (included in the release
  package), the entry points to `"<path>\pqkeepw.exe" encrypt|decrypt -- "%1"`. This small launcher (no
  console, safe standard API only) starts `pqkeep.exe context --dialog …` without a console window; the
  windows come from PowerShell with Windows Forms (script built into the program, passed as
  `-EncodedCommand`, all texts as literals, PowerShell from `%SystemRoot%\System32`, not via `PATH`).
  `install --terminal` sets up the console way instead; `status` shows the mode.
- If PowerShell is restricted (Constrained Language Mode, AppLocker) or Windows Forms is missing,
  `context --dialog` reports exit code 6 and `pqkeepw.exe` opens a console window with the usual flow
  (below). All child processes run without a console window of their own (`CREATE_NO_WINDOW`). There is
  **no sandbox** on Windows ([SANDBOX.md](SANDBOX.md)).
- Tested in the Windows CI against the real registry (separate test branch); a check in the real
  Explorer by the maintainer is still pending.

## Dialog windows instead of a terminal (Linux)

If **zenity** (GNOME/Cinnamon) or **kdialog** (KDE) is installed, `integrate install` sets up the
entries in **window mode** (`pqkeep context --dialog …`, no terminal); `status` shows the mode.
`pqkeep integrate install --terminal` forces the terminal way.

- Small system windows: choose the mode, select a key file, confirm the fingerprint, enter the
  passphrase (a new passphrase twice), result or error; on errors (for example a too weak or
  mismatching passphrase) "Try again?". Cancelling starts nothing. If entries were skipped (for example
  symlinks), a **warning window** with the list appears instead of "Done".
- **The passphrase never passes through `pqkeep context`:** the password window writes through a pipe
  straight into the child's stdin (`--passphrase-stdin`, full sandbox), never as an argument or
  environment variable. The child compares a double entry itself (with zenity); kdialog compares in its
  own window.
- Limit: zenity (GTK) or kdialog (Qt) hold the passphrase briefly in their own memory, where PQKeep
  cannot zero it. Without a graphical session or without the tool `context --dialog` reports an error –
  use `integrate install --terminal` then.
- Known limit: file names with control characters (for example a line break) or `\ : < > " | ? *` are
  refused by encryption on principle (archive rules, `FILE_FORMAT.md`); the message appears in the
  window.
- Windows: see [Windows](#windows) (`pqkeepw.exe`, PowerShell); there PowerShell/.NET briefly keep the
  passphrase unzeroed in their own memory.

## What happens on right-click

A terminal or console window (window mode: see above) opens with `pqkeep context`:

- **Encrypt:** choose "With passphrase", "For recipients" or "With passphrase and factor file" (second
  factor, see [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)). For a recipient it asks for their public key file
  (type the path or drag it into the window) and shows the **fingerprint for confirmation**; then "Add
  another recipient?" (default no) – up to 64 recipients, each with its own fingerprint. Several
  recipients produce format v2. An own passphrase in addition to recipients exists only in the menu and
  on the command line (`--with-passphrase`). Then optionally **"Sign as sender?"** (#287): choose your own
  ML-DSA-87 key (and its factor file if any) and enter its passphrase – format v3, see
  [V3_SIGNED.md](../reference/V3_SIGNED.md).
- **Decrypt:** the mode is detected from the file; for recipient files it asks for your own key file, and
  for the factor file only if the file or the key file requires it. Only its path is passed on. Signed
  files are always verified; the final message names the **verified sender** (fingerprint). When
  encrypting, the context menu asks for the protection **"Privacy high?"** (#315/#316, default no): the
  `.pqkf` then gets a random name, the size is hidden, and when signing the sender too. With ML-KEM-1024
  recipients a question about the **experimental anonymous recipients** follows (preselected: keep;
  "No" deselects them). Files with a random name (#315) are decrypted under their original name from the
  archive next to the source (`--original-name --rename`); the final message then names the source.
- The result lands next to the source. If the name is taken, a free name is chosen (`report (2).txt`,
  encrypted `report (2).txt.pqkf` – the extension is kept on decryption); nothing is ever overwritten.
- The passphrase is entered hidden in the terminal – in a process of its own with the full sandbox, as
  in the menu. On Linux there are also small windows for it (see above).

## Several files

- **Linux:** Nemo (`Selection=notnone`), Nautilus, Dolphin and Thunar (`%F`) pass all selected entries –
  each path as its own argument after `--`.
- **Windows:** **"Send to → PQKeep"** (shortcut `%APPDATA%\Microsoft\Windows\SendTo\PQKeep.lnk`, created
  via PowerShell, with a checksum in the manifest, `uninstall` removes it only if unchanged). Action
  `auto`: if all files are `.pqkf` they are decrypted, otherwise encrypted.
- When encrypting, PQKeep asks: **each file separately** or **everything in one container**. The
  container name is suggested (`<folder name>.pqkf`, otherwise `Selection (N entries).pqkf`) and **freely
  editable**; it is saved next to the selection (free name, never overwritten).
- Passphrase or recipient only **once**; **one** child process with the full sandbox does the work
  (`encrypt --each --rename`, `encrypt --out`, `decrypt --rename`).
- **Progress per file** ("File 3 of 10" with a bar) when encrypting separately and when decrypting
  several files; for that the child reports only number/count and the name of finished targets through a
  hidden flag, never secrets. A container is one operation (pulsating bar). kdialog (KDE) has no
  progress window and thus no cancel either.
- **Result:** summary (`Done: 3 / 3`); for up to 20 files each one is listed ("OK: …"), failed files
  always with the reason.
- **Cancel** in the progress window (zenity, PowerShell; kdialog has none) ends the work: finished files
  stay, unfinished ones are removed. Only what this operation created is removed: the child gets a random
  tag (`--temp-tag`) that is part of every temporary name (`.<target>.tmp-<tag>…`) – parallel operations
  with the same target stay untouched.
- **Leftovers of earlier aborted runs (crash, power loss):** after a successful operation a window asks
  (default "No") whether leftovers found (`.<target>.tmp-…`, older than ten minutes, own files, for
  directories every entry inside as well) should be removed. Without consent everything stays.
- "Try again" only while nothing has been written yet (too weak or mismatching passphrase).
- At most 1000 entries per call; more gives a message in the window (no silent cut-off).
- **Windows "Send to":** the command line is limited to about 32,000 characters – depending on path
  length that is a few hundred files. Beyond that Explorer does not start PQKeep (PQKeep cannot show a
  message). Choose the parent folder instead.

## Security

- File names from the file manager are never assembled through a shell but passed after `--` as one
  argument each. Tested with names full of special characters (`'`, `"`, `;`, `$()`, backticks, line
  break, leading `--`).
- The helper process `pqkeep context` processes no secrets; encryption and decryption run as a child
  process with the full sandbox ([SANDBOX.md](SANDBOX.md)).
- Limits: Nautilus and Dolphin are covered by tests of the generated files, not in the running file
  manager; Thunar additionally by merging with foreign actions and a manual test; for Nemo a check in
  the real file manager by the maintainer is planned as well. Whoever can replace the program (write
  permission on the file or folder) can also take over the context menu – hence the check of the
  program path.
