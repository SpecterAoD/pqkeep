# Test-only forensic instruments (#611, #612)

These instruments test bounded observations of synthetic data. They add no runtime protection, public API,
dependency, feature or CI job. They do not establish that arbitrary code leaves no copies, and they do not
change any coverage status in [the evidence matrix](EVIDENCE.md). The implementation decision follows the
[focused-core ADR](ADR_FOCUSED_CORE.md); general/extended register work remains in #599 and kernel
post-termination work remains in #600.

## Process-read attribution (#611)

`crates/secretrun/tests/common/process_read.rs` records the actual byte count and OS errno separately from the
owned locked read buffer. `/proc/<pid>/mem`, `process_vm_readv` and `ptrace` are tested against ordinary,
explicitly permitted `mlock`, and `memfd_secret` storage in isolated holder processes.

For readable controls, every expected byte must have been returned and match the inverted pattern. A sealed
read must return the expected syscall-specific error and no bytes. An empty read, short read, incorrect errno,
inconsistent buffer width/count or wrong control contents fails the measurement. Read refusal is evidence
about access at that address; it is not evidence that the underlying bytes are zero. No generic error is
converted into a successful protection result.

The ptrace word and content comparison run on a protected stack; buffers remain owned `SecretBytes`.
Attachment has checked detach on success and a cleanup guard on failure. Holder startup/shutdown is bounded;
failed holders are killed and reaped. The tests do not alter production process policy or introduce a weaker
memory mode beyond the already explicit `mlock` control.

## Narrow call-return capture (#611)

`crates/secretrun/tests/immediate_capture.rs` uses the independently authored assembly fixture in
`tests/common/capture_leaf.rs`. It observes **one 128-bit caller-saved vector register**: `xmm15` on x86_64,
`v31` on aarch64. The first instruction after the measured function returns stores that register into locked,
owned output. A deliberate clobber precedes a second snapshot, demonstrating why delayed observation can lose
the planted value. Omitted, full and partial synthetic wipes have distinct expected results.

The synthetic leaf return and the return from a Rust bridge containing `run` are separate measurements.
The bridge includes Rust error handling and an ABI epilogue: this is **not the exact internal instant when
`run` returns**, and is not pre-epilogue capture. A bridge-matched seeded control and a removed-clearing
mutation are necessary qualifications for interpreting the protected observation.

Inputs are generated at runtime and retained inverted in ordinary test state. Decoded values exist only in
the register under test and locked output; output comparison runs on a protected stack. Separate controls
use fresh patterns. Children have timeouts and expected-status checks; an unexpected crash or inability to
set up protection is a failure, not a clean observation.

This is not an arbitrary register scanner or retired-stack snapshot. It adds no coverage for general
registers, x87/MMX, AMX, wide vectors, SVE predicates/FFR, alternate signal stacks, or all ABI save/restore
paths. Existing stack, vector, signal and process tests remain separate evidence. Unsupported architecture
or hardware cases are **NOT TESTED**, never inferred from another register width or a cross-compile.

## Owned Arena lifecycle observation (#612)

The internal `secret_heap/lifecycle_probe_tests.rs` and `lifecycle_tests.rs` modules are included only under
`#[cfg(test)]`. Test-only observation calls occur after the normal class-block wipe but before free-list link
insertion, after insertion, and after the normal whole-region wipe before unmapping. Normal builds contain
neither the observer nor its hooks.

The observer obtains its raw base pointer from the live backing Arena. It checks offset arithmetic and bounds
before deriving an observation pointer from that owner. It never dereferences a retired application's pointer
or retains a slice/reference to a freed logical block. Same-thread callbacks run synchronously in the actual
allocator path. Cross-thread retirement is observed only at the permitted final boundary, after joining the
worker; it is not falsely required to follow the same immediate-reuse contract.

Only public metadata and counters are retained: mapping/free/link/release counts, byte totals, invalid-state
flags and nonzero-byte counts. Callbacks allocate no storage, log no bytes and preserve the wipe/link/reuse
sequence. Bounds and event budgets are explicit; invalid or missing observations fail the relevant test.
Positive controls use separate owned protected mappings with deliberate nonzero bytes.

The existing same-address reuse test already checks a useful contract. The added earlier observation matters
only if it detects an approved missing/partial-wipe mutation that later observations miss. In particular,
free-list metadata can overwrite a missed prefix, and taking a block clears that metadata again. Eventual
zero on reacquisition or after scope cleanup cannot alone establish zero before metadata insertion.

The observer inspects the full rounded class extent; layout cases exercise representative requested sizes,
alignments and size boundaries. They also cover normal drop, realloc growth/shrink/failure, returned error,
unwind and synchronized foreign free. This does not independently plant dirty padding for every request. Large or
overaligned blocks are intentionally not reclaimed individually; their required observation is the final
scope wipe. No global quarantine/replacement allocator is added and `memfd_secret` remains enabled.

Each child owns its fixtures and cleanup. An abort, `SIGKILL` or production `panic = "abort"` has no normal
post-return observation and is not covered by an unwind result. No kernel-memory cleanup claim is made.

## Running and recording evidence

Use the committed lockfile and record the PQKeep source SHA plus any local patch digest, rustc/LLVM/Cargo
versions, exact commands/features, effective optimization and panic settings, kernel/glibc/page size,
CPU/features, and memlock budget. Linux x86_64 and aarch64 are separate native execution cells. The source
release profile enables LTO and panic abort; Rust test binaries use unwinding, so an optimized test run is
not production-abort evidence.

```sh
cargo test -p secretrun --locked --test process_boundaries -- --test-threads=1
cargo test -p secretrun --locked --test immediate_capture -- --test-threads=1
cargo test -p secretrun --locked --lib secret_heap::lifecycle_tests -- --test-threads=1
```

Repeat the applicable commands with `--release` before `--locked` for the optimized/LTO test cell. Do not
raise privileges or disable protection to obtain a passing result. Serial test execution avoids conflating
simultaneous holder quotas with a reader result. Unavailable budgets/platforms remain explicitly recorded;
unexpected runtime measurement errors still fail.

For sensitivity trials, use an isolated throwaway source snapshot and synthetic data only. Retain the exact
mutation and source/patch digests, the failing named test and assertion, and the restored baseline result.
Compare existing tests with the new observer on the same mutation before claiming incremental sensitivity.
Hand mutations and synthetic fixture modes demonstrate specific can-fail behavior; they are **not a complete
`cargo-mutants` campaign** and do not satisfy all mutation requirements for a `covered` protection claim.

No timing/cryptographic weakness search or constant-time claim is part of these tests. The administrative
tool-provenance assessment and unperformed scope of #613 are recorded in its issue discussion.
