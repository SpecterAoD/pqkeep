# Windows

**Windows is not supported yet.** PQKeep refuses to build there, and no release contains a Windows program. Support is planned
before 1.0 ([#579](https://github.com/SpecterAoD/pqkeep/issues/579), [roadmap](ROADMAP.md)). The goal is the protection PQKeep has
on Linux. Where Windows offers no equivalent, this page says so.

The table shows what a test program measured on Windows 11 Pro 26H2 on 2026-12-31. It is the basis for planning, not a promise:
none of this is in PQKeep.

| On Linux | On Windows | Expected |
|---|---|---|
| Secrets are never written to swap | `VirtualLock` held 1025 MiB for a standard user without a change to the system | possible |
| Another standard user cannot read the memory | access refused | possible |
| Other programs of the same user cannot read the memory | refused once the process restricts its own access list; readable without that | possible, not against an administrator |
| Not even root can read the memory through `/proc` (`memfd_secret`) | an administrator with the debug privilege read everything | **not possible** with ordinary processes |
| Hibernation is blocked while secrets exist | not measured; according to [Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate) a program cannot stop a user from putting the computer to sleep, and we know of no way to forbid hibernation | **not possible** as far as known |
| No crash dump | one test crash left a text report and no dump file; a full dump contains the secrets, a small one the stacks with what is on them | weaker |
| Restricting a service with systemd | an AppContainer without capabilities refused files, network and child processes, for a standard user too; files opened before still worked | possible |

Decided for the first supported version ([reasons](ADR_LINUX_SERVER_FIRST.md#amendment-2026-12-31)):

- Windows 11 from 24H2 on x86_64. Windows Server 2025 only when it can be tested.
- Because of the two rows marked "not possible", PQKeep will stop unless you explicitly accept the weaker protection.
- PQKeep will run in an AppContainer.

Not measured: Windows Server, ARM64, other Windows versions.

The hardening library is the first part that runs on Windows. What it protects there, and what not, is in
[its README](../crates/secretrun/README.md#windows). All other parts still refuse to build.

## If you still use an old Windows beta

The betas up to `v0.1.0-beta.9` had a Windows program. They are no longer supported and get no fixes.

**A pasted passphrase stays in the memory of the console.** After `v0.1.0-beta.9` had encrypted a file and ended, the console
process `conhost.exe` still held 39 or 40 of the 40 characters of a pasted passphrase, in each of twelve runs. Of a typed one it
held at most one character (four runs). Programs of the same user can read that memory without special rights. Encrypted files
are not affected.

- **Close the console window after every use.** In eight of eight runs the console process then ended, and a search of every
  process we could open no longer found the passphrase. Protected system processes could not be searched.
- The clipboard is separate: it keeps what you copied until you copy something else, and the clipboard history may keep it longer.

Measured with a pseudoconsole on Windows 11 Pro 26H2. Not measured: the other betas, and Windows Terminal, which may hold a copy
of its own. Close Windows Terminal completely, not only the tab.
