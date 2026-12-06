# Evidence matrix

Generated view of [attack-matrix.json](attack-matrix.json). Only `covered` is verified; `partial` remains unverified.

| ID | Kind | Claim / finding | Source | Test | Can-fail evidence | Status | Lifecycle | Replacement | Platforms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| QA1-CLAIM-001 | claim | `rustc` rejects `clear_regs.rs` for riscv64 with "unsupported target architecture"; the general crate build refusal is a separate claim under #404. | doc: docs/en/reference/MEMORY_HARDENING.md#vector-registers-384, issue: #404 | tests/test_unsupported_arch.py::UnsupportedArchTests::test_clear_regs_refuses_riscv64 (existing) | negative-control: tests/test_unsupported_arch.py::test_clear_regs_refuses_riscv64 (PR #428: the test fails on clear_regs.rs from 1910310^ (rustc exit 0) and passes on the change (rustc exit 1 with the expected message)), mutation: platform/pqkeep-platform/src/clear_regs.rs: compile_error! block (hand mutations; cargo-mutants generates no mutant for it) (PR #428 on bedfdd5: removing the compile_error! block, adding riscv64 to its cfg and changing its message each fail tests/test_unsupported_arch.py (3/3 caught)) | partial | active | — | linux-x86_64 |
