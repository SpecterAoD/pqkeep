# Locked random-name generation (#147 R8)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

This small patch extracts only random-name generation from the approved R7/R8
plan. It uses existing SecretState, SecretBytes and ConfidentialText owners;
no new dependencies, unsafe code, host settings or CLI/file-format changes.

The complete entropy, Base32 accumulator, bit count and cursor record is locked
before the CSPRNG fills it. Encoding writes into locked SecretBytes, without an
ordinary entropy-array return, String or format staging. The existing destructors
wipe the working record and output before unlocking. Public zero initialization
only prepares empty storage; it never replaces locking.

Rust callers of `random_name()` now receive `Result<ConfidentialText>` and borrow
text explicitly with `.expose()?`. This intentional fallible API migration was
included in the approved R7/R8 contract. The 128 random bits, lowercase RFC4648
Base32 encoding, end bits and `.pqkf` suffix remain identical.

`random_target()` continues returning PathBuf in this bounded patch. Only an OS
NotFound result means a free candidate; all other metadata errors propagate.
The selection reserves nothing: atomic no-replace publication remains mandatory.
Existing symlinks count as occupied. OS path-error classification remains an OS
boundary, and no global no-race or path-confidentiality claim is made here.

Tests cover original encoding vectors, shape/uniqueness, locked records and payloads (including Linux OS mapping readback), bounded own-child unwind cleanup, Linux kernel lock denial with an
unchanged parent limit, and actual filesystem errors without output creation.
Native Windows/Linux acceptance is tracked in the PR rather than assumed here.

Still open: protected candidate/parent/search path owners, remaining CLI/context/
JSON/transport/cleanup buffers, verified native helpers, full Windows process/host
support and final integrated R7/R8 acceptance. #147 stays In progress.
