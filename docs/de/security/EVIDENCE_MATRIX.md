# Nachweis-Matrix

Erzeugte Sicht aus [attack-matrix.json](../../en/security/attack-matrix.json). Nur `covered` ist verifiziert; `partial` bleibt ungeprüft.

| ID | Art | Aussage | Herkunft | Test | Kann-scheitern-Beleg | Status | Lebenszyklus | Ersatz | Plattformen |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| QA1-CLAIM-001 | claim | Der Bau scheitert mit „unsupported target architecture“; kein Lauf ohne Registerlöschung. | doc: docs/en/reference/MEMORY_HARDENING.md#vector-registers-384, issue: #404 | — | negative-control: .github/workflows/ci.yml: Nicht unterstützte Architektur / unsupported architecture refuses to build (PR #428: rustc on clear_regs.rs for riscv64 exited 0 before the change and 1 after; the CI step run locally failed on the previous code) | partial | aktiv | — | linux-x86_64 |
