# Evidence matrix

Generated view of [attack-matrix.json](attack-matrix.json). Only `covered` is verified; `partial` remains unverified.

| ID | Kind | Claim / finding | Source | Test | Can-fail evidence | Status | Lifecycle | Replacement | Platforms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| QA1-CLAIM-001 | claim | The build fails with "unsupported target architecture"; no run without register clearing. | doc: docs/en/reference/MEMORY_HARDENING.md#vector-registers-384, issue: #404 | — | negative-control: .github/workflows/ci.yml: Nicht unterstützte Architektur / unsupported architecture refuses to build (PR #428: rustc on clear_regs.rs for riscv64 exited 0 before the change and 1 after; the CI step run locally failed on the previous code) | partial | active | — | linux-x86_64 |
