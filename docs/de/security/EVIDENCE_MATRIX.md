# Nachweis-Matrix

Erzeugte Sicht aus [attack-matrix.json](../../en/security/attack-matrix.json). Nur `covered` ist verifiziert; `partial` bleibt ungeprüft.

| ID | Art | Aussage | Herkunft | Test | Kann-scheitern-Beleg | Status | Lebenszyklus | Ersatz | Plattformen |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| QA1-CLAIM-001 | claim | `rustc` weist `clear_regs.rs` für riscv64 mit „unsupported target architecture“ ab; die allgemeine Bauverweigerung der Crate ist eine eigene Aussage unter #404. | doc: docs/en/reference/MEMORY_HARDENING.md#vector-registers-384, issue: #404 | tests/test_unsupported_arch.py::UnsupportedArchTests::test_clear_regs_refuses_riscv64 (existing) | negative-control: tests/test_unsupported_arch.py::test_clear_regs_refuses_riscv64 (PR #428: the test fails on clear_regs.rs from 1910310^ (rustc exit 0) and passes on the change (rustc exit 1 with the expected message)), mutation: platform/pqkeep-platform/src/clear_regs.rs: compile_error! block (hand mutations; cargo-mutants generates no mutant for it) (PR #428 on bedfdd5: removing the compile_error! block, adding riscv64 to its cfg and changing its message each fail tests/test_unsupported_arch.py (3/3 caught)) | covered | aktiv | — | linux-x86_64 |
