# ADR: Linux server first

Status: **accepted** (maintainer decision, 2026-12-17) · Issues: #474, #475, #476, #477 · Replaces the
Windows parity goal of #404 and SPEC §8a rule "Windows equal protection".

**Amended on 2026-12-30** (maintainer decision): Windows may return before 1.0, see [Amendment](#amendment-2026-12-30).
**Amended on 2026-12-31** (maintainer decision): terms for Windows, see [Amendment](#amendment-2026-12-31).
Decision 1 stays in force: Linux first, and only Linux is supported today.

## Context

Up to `v0.1.0-beta.9` PQKeep targeted Linux and Windows with equal protection, plus desktop use
(terminal menu, file-manager context menu, graphical dialogs, `pqkeepw`). Most of the work since late
November went into Windows parity (#338, #412, #129, #465, #149) and desktop features, while the
remaining Windows item (#130, a process sandbox comparable to Landlock/seccomp) needs a broker
architecture of its own. An analysis of the repository and of existing tools (age, GnuPG/OpenPGP,
OpenSSL, rustls, restic/Borg) showed:

- PQKeep's distinguishing strength is deep, tested memory and process hardening. It matters most on
  servers, and on Linux it is largely in place.
- For infrastructure use the main gap is not Windows but the missing hybrid scheme (classical +
  ML-KEM), which age, OpenSSL, rustls and OpenPGP (RFC 9980) now use and the BSI recommends.
- A real contribution is a library others can embed, not a desktop application.

## Decision

1. **Linux server first.** Supported platforms: Linux x86_64 and aarch64 only. Every other target,
   **including Windows**, refuses to build with a clear message (`compile_error!`, tested).
2. **Windows and desktop are frozen until after 1.0.0** (for Windows replaced by the amendment) and removed from `main`: Windows support,
   file-manager integration, graphical dialogs, `pqkeepw`, the setup wizard and the interactive
   terminal menu. Commands, `--batch`, passphrase files and JSON remain the interface.
3. **Nothing is lost.** The complete state before removal stays in branch `archive/windows-desktop`
   and signed tag `archive-windows-desktop-2026-12`. The issues are closed as "not planned" with label `status:frozen`
   in milestone "Frozen until after 1.0 – Windows & Desktop" (search `is:closed label:status:frozen`) and
   are reopened when the topic is revisited.
4. **Direction for the next milestones:** hybrid encryption is mandatory (#56); TLS 1.3 only with
   hybrid key exchange; maximum hardening including encrypted memory with proven mechanisms
   (`memfd_secret` #480, key shielding #481); interoperability with age (#478) and OpenPGP (#479);
   build on proven implementations (age, OpenSSL, OpenPGP, rustls) instead of inventing; PQKeep is a
   complement, not a competitor.
5. **CI:** no Windows jobs. Frozen code is neither built nor tested on `main`.

## Amendment (2026-12-30)

The reduction to five small crates is finished, so another platform no longer means a second desktop product.

- **Windows** support may return before 1.0, step by step and after the open Linux work: `secretrun` first, then the
  key container, age, OpenPGP and the program (#579). One audit can then cover both platforms.
- **Containers** (Docker, Podman): measured and documented (#635); no official image.
- **macOS** only later or with a contributor. **Android and iOS** are a distant future.
- **Desktop parts stay removed:** file-manager integration, dialogs, `pqkeepw`, setup wizard, terminal menu.
- The rules for every new platform are in the [roadmap](ROADMAP.md#platforms). Until a platform is supported, it
  refuses to build. SPEC section 8a rule 1 changes only together with the code and tests of that platform.

## Amendment (2026-12-31)

A test program measured on Windows 11 what the system can protect ([table](INSTALL_WINDOWS.md)). Two gaps have no known
solution there: an administrator can read the memory of the process, and a program cannot forbid hibernation. Decided:

- **Windows is supported in spite of these gaps, but only by explicit choice.** Without that choice PQKeep stops before it
  handles a secret. This follows the pattern of `--allow-without-secretmem` on Linux. Linux keeps its protection.
- **AppContainer sandbox:** on Windows PQKeep starts itself again in an AppContainer without capabilities and hands over
  only files that are already open. This is not the broker for a network service that #130 needed. On Linux nothing
  changes: the removed Landlock and seccomp code stays removed.
- **Versions:** Windows 11 from 24H2 on x86_64. Windows Server 2025 only when it can be tested.
- **VBS enclaves**, which could keep an administrator out, are postponed (#675).

## Amendment (2027-01-01)

`secretrun` is the first part that supports Windows, on x86_64 with MSVC (#579). It works there only if the calling program permits
the weaker memory ([comparison](../crates/secretrun/README.md#windows)). All other parts still refuse to build. CI therefore has
one Windows job again, for this crate (decision 5).

## What the archive contains

| Area | Content at the time of archiving |
|---|---|
| Windows platform crate | private files and directories with protected ACLs (#412), ACL checks when reading secret files (#129), owner check for leftovers (#465), process/thread access restriction (#149 part 1, #473), handle-based rename/delete (#338), locked secret stack (fiber) and heap, lock quota (#457), WER NOHEAP, console input |
| Windows CLI | PowerShell dialogs, Explorer context menu (HKCU), "Send to", completions for PowerShell |
| Desktop (Linux and Windows) | terminal menu, setup guide, context menu for Nautilus/Nemo/Dolphin/Thunar, zenity/kdialog dialogs, `pqkeepw` launcher |
| CI/release | Windows test matrix, `windows-repro.yml`, Windows release archives, code signing plan (#88) |
| Evidence | evidence matrix entries with Windows platforms (QA1-CLAIM-003/004 and others), Windows hand tests |
| Known open Windows items | #130 sandbox, #149 PR 1b/2/3 (later threads, WER exclusion, opt-in WER exclusion), #88, #259 |

## Restoring

`git checkout archive-windows-desktop-2026-12` gives the last complete state (it builds and tests as
of that day). The old code is reference material: every part that is taken over needs its own technical reason,
and it is not merged back as a whole.

## Consequences

- Smaller code base and attack surface; much shorter CI runs; no Windows test laptop runs per change.
- The first release after the removal is `0.2.0-beta.1`.
