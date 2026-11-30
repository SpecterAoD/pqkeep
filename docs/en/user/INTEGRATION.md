# File manager context menu

**English** | [Deutsch](../../de/user/INTEGRATION.md)

Right-click a file or folder → **"Encrypt with PQKeep"**, right-click a `.pqkf` file → **"Decrypt with
PQKeep"**. Supported on Linux: **Nemo** (Cinnamon/Linux Mint), **Nautilus** (GNOME), **Dolphin** (KDE),
**Thunar** (Xfce).
On Windows: **Explorer**.

**Set up / remove:** `pqkeep integrate install` (found file managers, `--all` for all),
`pqkeep integrate status`, `pqkeep integrate uninstall`. Current user only, no administrator rights;
writes only below `~/.local/share` (or `$XDG_DATA_HOME`). A list with checksums
(`pqkeep/integration.json`) makes it fully reversible – `uninstall` removes only unchanged own files,
foreign or user-modified files are never overwritten or deleted. The absolute path of this program is
registered; run `install` again after moving it. Temporary, world-writable or special-character paths
are rejected; recommended: `~/.local/bin/pqkeep`. Restart the file manager if the entry is missing
(e.g. `nemo -q` or `thunar -q`). `integrate` runs in the sandbox.

**Thunar (Xfce):** Thunar keeps all "custom actions" in **one** file, `~/.config/Thunar/uca.xml` (or
`$XDG_CONFIG_HOME/Thunar/uca.xml`), which also holds your own actions. `integrate` adds two actions with
fixed ids `pqkeep-encrypt` (files and folders) and `pqkeep-decrypt` (`*.pqkf` only), multi-selection
(`%F`), window or terminal mode (preferably `xfce4-terminal -x`); name, command and description are
XML-escaped. **Foreign actions are kept byte for byte**; only the two own blocks change, each with a
checksum in `pqkeep/integration.json` (version 2). A block you edited in Thunar, or a foreign action
with the same id, stays ("Not touched"). Only the layout Thunar itself writes is accepted (one
`<actions>` frame, non-nested `<action>` blocks, no comments, DOCTYPE or CDATA, at most 1 MiB, UTF-8);
otherwise nothing is changed – edit and save the custom actions in Thunar once, then try again.
Before writing to an existing file a backup `uca.xml.pqkeep-bak_YYYY-MM-DD_HHMMZ` (UTC, marked by the `Z`; `-2`, `-3` … within the same minute) is created next
to it; the file mode is kept. If the file is missing, the system default (`/etc/xdg/Thunar/uca.xml`)
is the starting point, as in Thunar. `uninstall` removes only the two unchanged own blocks; the file
stays. **Restart Thunar** (`thunar -q`); editing actions in an old running Thunar overwrites
`uca.xml` with its state (the PQKeep entries are then missing, foreign ones are kept – run `install`
again).

**Windows:** `pqkeep integrate install|status|uninstall` writes only below `HKCU\Software\Classes`
(no administrator rights): `*\shell\PQKeep.Encrypt`, `Directory\shell\PQKeep.Encrypt` and
`SystemFileAssociations\.pqkf\shell\PQKeep.Decrypt`, command `"<path>\pqkeep.exe" context
encrypt|decrypt -- "%1"` (`REG_SZ`), single selection only (`MultiSelectModel=Single`). The list
`%APPDATA%\PQKeep\integration.json` (checksum over all values and subkeys) makes it fully reversible;
only unchanged own entries and then-empty parent keys are removed. Program path: absolute with drive
letter, no network drive, not in the temp folder, no `"` `%`; recommended
`%LOCALAPPDATA%\Programs\PQKeep\pqkeep.exe`. **Windows 11** shows classic entries under **"Show more
options"** (Shift+F10); the new compact menu requires a signed MSIX package (not planned). With
`pqkeepw.exe` next to `pqkeep.exe` (included in the release package) the entry runs
`"<path>\pqkeepw.exe" encrypt|decrypt -- "%1"`: this small launcher (no console, safe standard API only)
starts `pqkeep.exe context --dialog …` without a console window, and the windows come from PowerShell
with Windows Forms (script built into the program, passed as `-EncodedCommand`, all texts as literals,
PowerShell from `%SystemRoot%\System32`). `install --terminal` sets up the console way instead. If
PowerShell is restricted (Constrained Language Mode, AppLocker) a console window with the usual flow
opens automatically. There is **no sandbox** on Windows. Tested in Windows CI
against the real registry (separate test branch); a check in the real Explorer is still pending.

**Windows instead of a terminal (Linux):** if **zenity** or **kdialog** is installed, `integrate
install` sets up the entries in **window mode** (`pqkeep context --dialog …`); `status` shows the mode,
`--terminal` forces the terminal. Small system windows ask for mode, key file, fingerprint
confirmation and passphrase (new passphrase twice) and show the result or error with "Try again?";
skipped entries (e.g. symlinks) are shown in a **warning window** instead of a plain "Done".
**The passphrase never passes through `pqkeep context`:** the password window writes through a pipe
straight into the child's stdin (`--passphrase-stdin`, full sandbox), never as an argument or
environment variable; the child compares the two entries (zenity), kdialog compares in its own
window. Limit: zenity/kdialog keep the passphrase briefly in their own memory, which PQKeep cannot
zero. File names with control characters or `\ : < > " | ? *` are rejected by the archive rules.
On Windows PowerShell/.NET keep the passphrase briefly unzeroed in their own memory.

**On right-click** a terminal (Windows: console) window opens with `pqkeep context`: choose passphrase, recipients (each
recipient's public key fingerprint is shown for confirmation, then "Add another recipient?", default no, up to 64; several
recipients write format v2; an own passphrase in addition to recipients only in the menu and on the command line,
`--with-passphrase`) or passphrase with factor file (second factor, see
[KEY_MANAGEMENT.md](KEY_MANAGEMENT.md)); decryption detects the mode, asks
for your key file in recipient mode and for the factor file only if the file or the key file requires it (only its path is
passed on). The result is placed next to the source under a free name
(`report (2).txt`, encrypted `report (2).txt.pqkf` – the extension survives decryption) – nothing is overwritten. The passphrase is entered hidden in a separate, fully
sandboxed process (on Linux also via small windows, see above). Optionally **"Sign as sender?"** (#287) when encrypting (own ML-DSA-87 key, its passphrase; format v3); after
decrypting a signed file the final message names the **verified sender**. After the mode, encrypting
asks **"Privacy high?"** (#315/#316, default no) for a random outer name, hidden size and – when signing – hidden sender; with ML-KEM-1024 recipients a question about the **experimental anonymous recipients** follows (default keep; "No" deselects). Randomly named files (#315) are decrypted under their original name from the archive next to the
source (`--original-name --rename`); the final message then names the source.

**Several files:** Linux: Nemo (`Selection=notnone`), Nautilus, Dolphin and Thunar (`%F`) pass all selected
entries, one argument each after `--`. Windows: classic entries would start one process per file,
so `install` also sets up **"Send to → PQKeep"** (`%APPDATA%\Microsoft\Windows\SendTo\PQKeep.lnk`,
created via PowerShell, checksum in the manifest); action `auto` decrypts if all are `.pqkf`, else
encrypts. When encrypting PQKeep asks: **each file separately** or **everything in one container**
(name suggested as `<folder name>.pqkf` or `Selection (N entries).pqkf` and **freely editable**). The
passphrase or recipient is asked once, one sandboxed child does the work. **Progress per file**
("File 3 of 10" with a bar) when encrypting separately and decrypting several files (the child reports
only number/count and names of finished targets via a hidden flag); a container is one operation;
kdialog has no progress window and thus no cancel. **Result:** summary, each file listed ("OK: …") for
up to 20 files, failures always with reason. More than 1000 entries give a message in a window.
**Windows "Send to"** is limited by the ~32,000-character command line (a few hundred files depending
on path length); beyond that Explorer does not start PQKeep – select the parent folder instead. **Cancel** in the progress window keeps finished files and removes unfinished ones – only those
of this operation: the child gets a random tag (`--temp-tag`) that is part of every temporary name, so
parallel operations with the same target stay untouched. **Leftovers of earlier aborted runs (crash, power loss):** after a successful operation a window asks (default "No") whether leftovers found (`.<target>.tmp-…`, older than ten minutes, own files, for directories every entry inside as well) should be removed; without consent everything stays. Retry only while nothing has been written yet. At most 1000 entries.

**Security:** file names are passed after `--` as one argument each, never through a shell (tested
with hostile names). The helper process handles no
secrets. Nautilus and Dolphin are covered by tests of the generated files, not in the running file
manager.
