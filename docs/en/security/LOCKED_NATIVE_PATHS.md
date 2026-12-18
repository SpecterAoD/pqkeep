# Locked native path owners (#147 R8)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

This bounded prerequisite extracts the basic path owner from the approved shared
R7/R8 plan. It does not migrate production path consumers or close R7/R8.

`ConfidentialPath::from_path()` prepares only public empty state, locks the entire
stable owner with SecretState, allocates a zeroed native-encoding buffer, and locks
its full actual capacity before copying the borrowed source. The lock range is
acquired in place inside the locked owner. Allocation or incomplete locking returns
an error before private population; there is no unlocked fallback. The source
remains the caller's responsibility. The maximum encoded path is 1 MiB.

The type has no Clone, Display or serialization implementation. `try_duplicate()`
requires a separately locked destination; `expose()` borrows the native Path
explicitly. Debug is redacted. Wiping clears the full buffer, spare capacity and
encoding cursors before unlocking; SecretState retains the owner lock through
its destructor and full-record wipe. Explicit zeroize leaves a valid empty path.

The platform adapter accepts only complete local OsStr encodings or UTF-8, never
arbitrary encoded byte input. Unix borrowing uses safe OsStrExt::from_bytes.
Non-Unix borrowing needs one isolated unsafe from_encoded_bytes_unchecked call:
the private buffer preserves current-target/current-Rust encoding provenance,
complete source boundaries, and an ASCII boundary before separately encoded
OsStr appends. This prevents independently encoded Windows surrogate halves from
merging. Borrow lifetimes prevent mutation/free. Zeroize resets the visible length
before wiping. The root crate retains forbid(unsafe_code). This boundary is
security-sensitive: future raw-byte ingress or mutable exposure would require a
new safety review. The dependency reuses the already locked zeroize version;
no package version or vendored source changes.

Tests cover owner/allocation locks before fill, address stability, independent
copies, oversized input, empty/wiped paths, bounded own-child unwind cleanup,
non-Unicode Unix/Windows roundtrips, allocation/append failures, and all 65,536
individual Windows UTF-16 units. Linux additionally reads actual own mapping lock
flags; Windows owner checks currently use the existing lock registry, not a new
kernel readback probe. Platform encoding fixtures contain only public test data.
Native acceptance is recorded in the PR; cross-compilation is not native execution.

Still open: joins and temporary path construction, actual random/temporary path
consumers, native metadata/query buffers, source-side CLI paths, helper/process
support and final integrated R7/R8 acceptance. Kernel/compiler/register/stack copies
are not covered by this owner. #147 remains In progress.
