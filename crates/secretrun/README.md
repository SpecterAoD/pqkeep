# secretrun

Runs a function so that the copies of keys and plaintext it makes on stack and heap stay in locked memory. Afterwards
stack, heap and registers are overwritten. The code inside, for example a cipher from crates.io, needs no change.

Linux on `x86_64` and aarch64, and Windows on `x86_64` with [weaker protection](#windows); other targets refuse to build.
Early release. No external review yet; one is planned before 1.0. What is tested, and what is not, is listed [below](#evidence).

## What it does not protect

- **root with code execution**, a compromised kernel, or malicious code in the same process.
- **A process that may attach with `ptrace`.** It cannot read `memfd_secret` memory, but it can read the registers and take
  control of the program, which then writes the key out itself.
- **Side channels** such as timing, cache or speculative execution.
- **Other threads.** Only the calling thread is covered. A cipher that computes on a thread pool leaves copies there.
  `async` code cannot run inside.
- **Memory that does not come from the Rust allocator:** `malloc` in C code, `mmap`, and variables that are `static` or
  `thread_local`. What the code inside writes there stays there after the call.
- **Copies before and after the call.** A key that was in a `Vec` or `String` before stays there;
  `SecretBytes::from_slice` copies it and does not find the original. Read the key straight into `SecretBytes`.
- **Values wrongly marked as `Public`**, on the way in or out. They lie in ordinary memory and are not wiped. The compiler
  asks for the mark, but cannot see whether it is true. It also does not notice a secret that the function takes from a
  `static` or a file.
- **Kernel buffers** of files, pipes and terminals.
- **Forced end of the process.** `SIGKILL`, `abort` and a panic with `panic = "abort"` skip the wiping. The kernel
  overwrites `memfd_secret` pages when it frees them, but not copies of its own, such as saved registers
  ([#600](https://github.com/SpecterAoD/pqkeep/issues/600)). Core dumps leave out stack, heap region and buffers, but not
  registers and all other memory.
- **Registers of AMX, SME and APX** are not cleared; there was no hardware to test it. All others that a call may change are.
- **Signal handlers.** What a handler itself copies elsewhere is not wiped. It must return: leaving the call with `longjmp` is
  not supported, nothing would be wiped. During the call the thread has another alternate signal stack, see below; one
  that the function sets with `sigaltstack` is replaced by the previous one at the end.
- **Settings of the process.** `secretrun` changes none. The program should turn off core dumps (`RLIMIT_CORE`), deny
  other processes access (`PR_SET_DUMPABLE`; on Windows the access list of the process), and start child processes before it loads secrets.
- **Memory permitted with `allow_mlock`:** root can read it, hibernation writes it to disk, and the kernel does not overwrite
  it after a forced end.

## Windows

Windows 11 from 24H2 on `x86_64`, built with MSVC. Windows has no memory like `memfd_secret`. Everything there is `VirtualLock`ed memory, which is weaker, so it has to be permitted
explicitly: `SecretBytes::zeroed_allow_mlock(32, true)` and `Limits::kib(64, 64).allow_mlock(true)`. Without permission both
return an error. The same program runs on both systems, but this permission also allows the weaker memory on Linux where
`memfd_secret` is missing. Use `cfg!(windows)` instead of `true` to keep Linux strict.

| | Linux with `memfd_secret` | Windows |
|---|---|---|
| Copies on stack and heap of the call | overwritten | overwritten |
| Registers that a call may change | cleared | cleared |
| Memory locked, or an error | yes | yes |
| Another process that may open this one | cannot read stack, heap region and buffers | **reads everything.** These are all programs of the same user, unless the program restricts its own access list, and always an administrator with the debug privilege |
| Crash dump | leaves them out | **a small dump contains the stack of the call** like every other stack, but not heap region and buffers; a full dump contains everything |
| Hibernation | switched off while they exist | **not prevented;** it writes them to disk |
| Forced end of the process | the kernel overwrites them | not overwritten by `secretrun`; what Windows does is not tested |
| Limit | `RLIMIT_MEMLOCK` | the minimum working set of the process, which `secretrun` raises by what is locked and lowers again afterwards |
| Stack | kept per thread for reuse | a new fiber for each call |
| Signals, `fork` | see below | do not exist |
| Panic with `RUST_BACKTRACE` | the process ends | the panic is raised again; no copy found |

Tested on Windows 11 26H2 and, in CI, on Windows Server 2025, both `x86_64`. Not tested: 24H2 and 25H2, structured exceptions and
asynchronous procedure calls during a call, `panic = "abort"`, hardware shadow stacks.

## Use

```rust
use secretrun::{Limits, Public, SecretAlloc, SecretBytes, run};

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut key = SecretBytes::zeroed(32)?;
    key.expose_mut().fill(7); // read the key straight into the buffer instead
    let Public(length) = run(Limits::kib(64, 64), &key, |key| {
        let copy = key.expose().to_vec(); // in the locked region, wiped when freed
        Public(copy.len()) // leaves the call, so it must not be secret
    })?;
    assert_eq!(length, 32);
    Ok(())
}
```

[`examples/aes-gcm`](https://github.com/SpecterAoD/pqkeep/tree/main/examples/aes-gcm) protects the unmodified `aes-gcm`
from crates.io, and its test searches the process memory afterwards.

1. **Allocator.** The program, not a library, installs `SecretAlloc`. Another allocator is wrapped with
   `SecretAlloc::new(inner)`. Without it, `run` returns `Error::AllocatorMissing`.
2. **Values in.** The function captures nothing; everything it needs is the second argument. Allowed are references to
   `SecretBytes` and `SecretWorkspace`, `Public(value)` for everything that is not secret, and tuples of up to six of these,
   for example `(&key, &mut message, Public(nonce))`. A key in an array, a slice or a `Vec` does not compile.
3. **Values out.** **Never return a secret:** write it into a `SecretBytes` passed in with `&mut`. The compiler lets only
   `()` and `bool` pass. A number or an array that is not secret, such as a tag, leaves as `Public(value)`; `Vec`, `Box`
   and references never do.
4. **Nothing may stay alive.** An allocation of the call that outlives it ends the process, for example a lazily filled
   cache. Fill such caches with one harmless call before.
5. **Limits.** `measure` reports what a call needs; add a margin. Setup time grows with the heap size.

### Errors and process end

`run` returns an error, without having run the function, if the allocator is missing, the call is nested, a size is out of
range, 64 other calls are active, or the memory cannot be mapped or locked. It never continues with less protection.
Where `memfd_secret` is missing, `Limits::allow_mlock(true)` permits `mlock`ed memory for that call, and
`SecretBytes::zeroed_allow_mlock` for a buffer; root can read that.

The process ends if the stack is too small (the 1 MiB below it is inaccessible), if the heap region is full and the code
does not handle a failed allocation, or if an allocation outlives the call. A single frame of more than 1 MiB in code
without stack probes (C, assembly) can still skip the inaccessible part. A panic is raised again after wiping, with a fixed
message. With `RUST_BACKTRACE` set, the default panic hook keeps memory of the call, so the process ends instead.

### Locked memory

Stack, heap region and every `SecretBytes` or `SecretWorkspace` are `memfd_secret` memory. The kernel counts it per user
against `RLIMIT_MEMLOCK` (`ulimit -l`, often 8 MiB). Each thread keeps its last stack for reuse.
If the thread has an alternate signal stack (Rust sets one up for every thread), `run` replaces it for the duration of the
call by a locked one of the same size, which counts against the limit and is kept for reuse too.

A buffer takes at least one page and one mapping, so use few large ones instead of many small ones. A child process created
with `fork` has no buffers: reading one there ends the child. While a buffer or stack exists, the kernel switches hibernation
off.

## Evidence

"Not found" means: a search of the readable process memory for at least 16 consecutive bytes of the value, plain, did
not find it. It says nothing about registers, kernel memory, values during the call or other encodings, except in the row
about derived AES keys, which searches for 8 or 16 bytes of the representations it names. All rows run in CI
on `x86_64` (glibc 2.35 and a newer one) and aarch64 unless noted.

| Promise | Test | Result | Known gap |
|---|---|---|---|
| No copy of key or plaintext found after AES-256-GCM from crates.io | `examples/aes-gcm/tests/residue.rs` | not found; the same call without `run` leaves both | one cipher, one message size |
| No derived AES-256-GCM key found: round keys 2 to 14, also for decryption and bitsliced, the GHASH key and its powers | `tests/derived_keys.rs` | not found, with `memfd_secret` and with permitted `mlock` memory; the optimised version without `run` leaves round keys, and a cipher left behind on purpose is found | only the representations that the crates use on the CPU; the test names the others as `NOT TESTED` |
| No key copy found on the caller's stack | `tests/secret_stack.rs` | not found | |
| A secret result written into a `SecretBytes` leaves no copy on the caller's stack | `tests/secret_stack.rs` | not found; returned as a `Public` array it is | |
| No copy of one key half or of 8 key bytes found in released stack frames | `tests/partial_copies.rs` | not found, with `memfd_secret` and with permitted `mlock` memory; found without `run` | |
| Heap copies are only in the region and gone afterwards | `tests/secret_heap.rs` | not found | |
| Blocks that go back to the ordinary allocator hold no key or plaintext, also after a panic | `tests/inner_allocator.rs` | not found; without `run` both are | one cipher |
| No copy found after a panic inside the cipher | `tests/panic_residue.rs` | not found; without `run` both are | unwinding only |
| Vector registers are zero after the call | `src/clear_regs_tests.rs`, `src/secret_stack_tests.rs` | passed | AVX-512 and SVE (also predicates) only where the CPU has it, else `NOT TESTED` |
| No general or x87/MMX register that a call may change holds a value of the call afterwards, also after a panic | `tests/registers.rs` | not found; without `run` it is in all of them | |
| Clearing keeps the rounding modes and a pending x87 exception | `src/clear_regs_tests.rs` | passed | `x86_64` only |
| A signal while the stack is wiped saves none of the call's registers on the normal stack | `tests/signal_during_wipe.rs` | not found; the same signal outside `run` saves them | handler without `SA_ONSTACK` |
| A signal during the call saves none of its registers on the program's alternate signal stack | `tests/signal_stack.rs` | not found; the same signal outside `run` saves them | handler with `SA_ONSTACK`; `x86_64` without AVX state |
| A handler on the alternate signal stack that calls `run` keeps its local variables when more signals arrive | `tests/signal_stack.rs` | passed | |
| Stack and region cannot be read through `/proc/self/mem` | `src/secret_stack_linux_tests.rs`, `src/secret_heap_linux_tests.rs` | read fails with `EIO` | `memfd_secret` only |
| Another process with the right to attach cannot read stack, region and buffers (`/proc/<pid>/mem`, `process_vm_readv`, `ptrace`) | `tests/process_boundaries.rs` | read fails | `memfd_secret` only: permitted `mlock` memory is readable; registers are readable, and an attached process can make the program copy the values |
| No descriptor of the secret memory stays open | `tests/process_boundaries.rs` | passed | |
| A quota that is too small is an error, not a crash | `src/secretmem_linux_tests.rs` | passed | |
| Weaker memory only with permission, never unlocked | `src/secretmem_linux_tests.rs` | passed | |
| A buffer is overwritten before its memory is released | `src/secret_buffer_tests.rs` | passed | |
| Hibernation is off while a buffer exists | `tests/hibernation.rs` | reported by the kernel | no attempt to hibernate; without `/sys/power/disk` `NOT TESTED` |
| A forked child has neither stack, region nor buffers and does not reuse them | `tests/process_boundaries.rs`, `src/secret_stack_linux_tests.rs`, `src/secret_buffer_linux_tests.rs` | passed | |
| Values with pointers, and numbers and arrays not marked `Public`, cannot leave the call | `tests/compile_fail_tests.rs` | rejected by the compiler | Ubuntu `x86_64` only; a wrong `Public` passes, also an address cast to an integer |
| Captured variables, and slices and `Vec`s not marked `Public`, cannot enter the call | `tests/compile_fail_tests.rs` | rejected by the compiler | Ubuntu `x86_64` only; a wrong `Public` passes |
| A nested call, a size out of range and the 65th concurrent call are refused without running | `src/hardened_tests.rs`, `tests/too_many_calls.rs` | passed | |
| Without `SecretAlloc` the call is refused without running | `crates/pqkeep-cli/tests/secret_heap_missing.rs` in the repository | passed | |
| Leftover allocation, full region or stack overflow end the process, each in its documented way | `tests/secret_heap.rs`, `tests/secret_stack.rs`, `tests/random_ends.rs` (random sizes) | passed | |
| Under random allocator calls, blocks in the region are aligned, separate, zeroed when requested and keep their content | `src/secret_heap_random_tests.rs`; fuzz target `hardened_run` in the repository | passed; eight faulty allocators are detected | regions up to about 4 MiB; fuzzing on `x86_64` only |
| A core dump does not contain stack, region and buffers | `tests/core_dump.rs` | key and plaintext absent with `memfd_secret` and with permitted `mlock` memory; present without `run` | memory only, one cipher; without access to the dump `NOT TESTED` |

### On Windows

The same search, in all readable memory of the process. All rows run in CI on Windows Server 2025 and ran on Windows 11, `x86_64`.

| Promise | Test | Result | Known gap |
|---|---|---|---|
| No derived AES-256-GCM key found | `tests/derived_keys.rs` | not found; a cipher left behind on purpose is found | only the representations that the crates use on the CPU; the test names the others as `NOT TESTED` |
| No partial key copy found in released stack frames | `tests/partial_copies.rs` | not found; found without `run` | |
| Heap copies are only in the region and gone afterwards | `tests/secret_heap.rs` | not found | |
| Blocks that go back to the ordinary allocator hold no key or plaintext, also after a panic | `tests/inner_allocator.rs` | not found; without `run` both are | one cipher |
| No copy found after a panic inside the cipher, also with a backtrace | `tests/panic_residue.rs` | not found; without `run` both are | unwinding only |
| No register that a call may change holds a value of the call afterwards | `tests/registers.rs` | not found; without `run` it is in all of them | |
| Every page is locked, or the request is an error and leaves nothing behind | `src/secretmem_windows_tests.rs`, `src/working_set_windows_tests.rs` | passed | |
| Leftover allocation, full region or stack overflow end the process | `tests/secret_heap.rs`, `tests/random_ends.rs`, `src/secret_stack_windows_tests.rs` | passed | |
| Gap: another process and a full dump see everything, a small dump sees stacks | `tests/windows_boundaries.rs` | as described above | |

Every `unsafe` block is listed with its reason and test in [UNSAFE.md](https://github.com/SpecterAoD/pqkeep/blob/main/crates/secretrun/UNSAFE.md).

## Cost

Median of 501 calls. Intel Celeron N3350 (no AVX), Linux 7.0.0, rustc 1.100.1, 2026-12-27. Command, in `examples/aes-gcm`:
`cargo run --release --bin cost`.

| Call | Direct | In `run` |
|---|---|---|
| AES-256-GCM, 64 bytes | 1.4 µs | 178 µs |
| AES-256-GCM, 4 KiB | 37 µs | 217 µs |
| AES-256-GCM, 1 MiB | 9.7 ms | 10.4 ms |

This call needs 5.6 KiB of stack and no heap; the limits are 64 KiB each, plus at least one page for each
`SecretBytes`. Creating and dropping a buffer takes 44 µs (54 µs on a Raspberry Pi 3). An empty call takes 0.2 ms with
64 KiB of heap, 2.7 ms with 1 MiB and 35 to 42 ms with 16 MiB. Put many small operations into one call.

## Versions

Before 1.0, a minor version may change the interface; a patch version does not. A weaker protection, a higher minimum
Rust version (now 1.89) or a dropped platform also needs a minor version. All rules:
[VERSIONS.md](https://github.com/SpecterAoD/pqkeep/blob/main/docs/VERSIONS.md).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by
you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.

This crate was written with an AI coding assistant (Claude by Anthropic) under the maintainer's direction.
