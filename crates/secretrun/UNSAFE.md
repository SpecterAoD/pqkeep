# `unsafe` in secretrun

Every place with its reason and the test that runs through it. The exact precondition is in the `SAFETY` comment at the
place. `tests/unsafe_list.rs` fails if a file is missing here or its count changes. Files not listed contain none.

The tests show that the code behaves as described in the tested cases; they do not prove the absence of undefined
behaviour. Miri cannot run these calls (own stack, `memfd_secret`, inline assembly).

| File | Count | What and why | Test |
|---|---|---|---|
| `src/clear_regs.rs` | 10 | Inline assembly that zeroes the registers (AVX, AVX-512, SSE, x87/MMX, aarch64, SVE predicates, general registers). No memory access except the saved x87 environment; all registers are declared as clobbered; the SVE part is a naked function and changes only registers the procedure call standard leaves to the called function. | `clear_regs_tests.rs`, `tests/registers.rs` |
| `src/secret_buffer.rs` | 8 | The buffers: length and elements in an own mapping, `Send`/`Sync` as for `Vec`, wiping before the release. | `secret_buffer_tests.rs`, `secret_buffer_linux_tests.rs`, `tests/process_boundaries.rs` |
| `src/secretmem_linux.rs` | 12 | Creates, checks and releases the mappings: `memfd_secret`, `mmap`, `mlock`, `madvise`, `getrlimit`, `close`, `munmap`. A system call touches each page first, so that a missing quota is an error and not `SIGBUS`. `getpid` to detect a fork. One block only simulates a refusal in tests. | `secretmem_linux_tests.rs`, `secret_buffer_linux_tests.rs` |
| `src/secret_stack_linux.rs` | 11 | Guard zone and stack address, the switch to the own stack (`psm::on_stack`), wiping, the fill pattern that `measure` counts, `getpid` to detect a fork. | `secret_stack_linux_tests.rs`, `secret_stack_tests.rs`, `tests/secret_stack.rs` |
| `src/secret_stack_windows.rs` | 22 | The fiber whose stack is used: create, switch, delete; stack limits, `VirtualFree` of the part below, `VirtualLock`; the running fiber from the thread information block (inline assembly); calling the job through a pointer; the fill pattern that `measure` counts. | `secret_stack_windows_tests.rs`, `secret_stack_tests.rs` |
| `src/signal_stack_linux.rs` | 5 | Another alternate signal stack during a call: `sigaltstack` and `pthread_sigmask`. Signals are blocked while the thread changes its stacks. | `signal_stack_linux_tests.rs`, `tests/signal_stack.rs` |
| `src/wipe.rs` | 2 | `wipe`: volatile writes the compiler must not remove. | `used_depth_is_measured_and_the_whole_stack_is_wiped` |
| `src/secret_heap.rs` | 1 | Wiping the region when nothing in it is alive. | `secret_heap_tests.rs`, `tests/secret_heap.rs` |
| `src/secret_heap_linux.rs` | 3 | Page size, `write` to `stderr` before an abort. One block only exists in tests. | `secret_heap_linux_tests.rs`, `tests/secret_heap.rs` |
| `src/secretmem_windows.rs` | 4 | `VirtualAlloc`, `VirtualLock`, `VirtualUnlock` and `VirtualFree` of own memory; only built for tests so far (#579). | `secretmem_windows_tests.rs` |
| `src/working_set_windows.rs` | 2 | Reads and sets the working set limits of this process, without which Windows locks only about 200 KiB. | `working_set_windows_tests.rs` |
| `src/secret_heap_windows.rs` | 2 | Page size, `WriteFile` to `stderr` before an abort. | `secret_heap_windows_tests.rs` |
| `src/secret_heap/arena.rs` | 1 | Checks in tests that the region is zero after wiping. | `secret_heap_tests.rs` |
| `src/secret_heap/alloc.rs` | 17 | `GlobalAlloc`: hands out blocks of the region inside a call and passes everything else on to the inner allocator. | `secret_heap_tests.rs`, `tests/inner_allocator.rs`, `tests/secret_heap.rs` |
| `src/secret_heap/reuse.rs` | 3 | The list of freed blocks, stored in the wiped blocks themselves. | `a_reused_block_is_wiped_before_it_is_handed_out`, `a_block_at_a_later_offset_is_reused_at_its_address`, `a_block_of_another_region_is_never_reused_by_the_freeing_thread` |
| `src/secret_heap/plain.rs` | 7 | `Plain` promises that a type contains no pointer; implemented for numbers, and for arrays, tuples, `Option` and `Public` of them. Implementing it for a type with pointers is the caller's `unsafe` and breaks `run`. | `tests/compile_fail_tests.rs` |
