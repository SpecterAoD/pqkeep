# Attack test matrix

The catalogue lists attacks, protection claims and findings together with the tests that cover them and
the evidence that is still missing. It does not certify that every attack is prevented. See also the
[threat model](../reference/THREAT_MODEL.md) and the [CI policy](CI_SECURITY.md).

## Files and commands

- [attack-matrix.json](attack-matrix.json) is the only source. [EVIDENCE_MATRIX.md](EVIDENCE_MATRIX.md) is generated from it.
- `python3 scripts/check_attack_matrix.py --summary` validates and prints a table; without `--summary` it only validates.
- `python3 scripts/evidence_matrix.py` regenerates the evidence view, `--check` only compares it.
- `python3 scripts/run_expected_failures.py` runs every expected-failure test of this platform.
- `python3 -m unittest discover -s tests -p 'test_*matrix.py'` tests the tools themselves.

CI runs all of them in the job `test` of `ci.yml`.

## Status

| Coverage status | Meaning |
|---|---|
| `covered` | Automatic assertions and recorded can-fail evidence cover this narrowly described case |
| `partial` | Some variants, preconditions or evidence are missing |
| `missing` | No dedicated test found, including guarantees the product does not offer |
| `manual` | Needs a controlled manual check; describing it does not count as doing it |
| `not-applicable` | The mechanism does not apply to this platform or product; reason required |

Only `covered` means *verified* (SPEC, section 8a, rule 9). `implementation_state` and `automation` are
independent of it. None of these fields says that a test has passed; that is the job of CI.

## Data contract

`schema_version` is the integer 2. Unknown fields and duplicate JSON keys fail. The document contains
`matrix_version` (SemVer), `reviewed_source_commit` (full SHA) and `cases`.

| Case field | Contract |
|---|---|
| `id`, `category`, `component_paths` | Stable `QA1-<CRY/FMT/FS/MEM/ISO/REC/API/PLT>-NNN`, category, existing component files |
| `kind` | `attack`, `claim` or `finding`; claims and findings use `QA1-CLAIM-NNN` / `QA1-FIND-NNN` |
| `claim_sources` | Claims only: nonempty `{type: doc\|issue\|advisory, ref}` list; `docs/...#anchor` or `docs/...:line`, `#123`, `GHSA-...` |
| `can_fail_evidence` | `{type: mutation\|negative-control, ref, run}` list; `covered` requires at least one entry |
| `scenario`, `expected_behavior`, `boundary`, `preconditions` | Objects with nonempty `de` and `en` text |
| `implementation_state`, `coverage_status`, `automation` | Independent states, see above |
| `platforms`, `features` | `linux-x86_64`, `linux-arm64`; `default`, `no-default` |
| `test_refs` | Path, exact symbol, kind and stage (`existing`, `planned`, `expected-failure`); empty requires a gap |
| `ci_refs` | Workflow path, job key, runner filter, gate, stage |
| `priority`, `issues` | P1–P3, issue numbers |
| `gap`, `next_evidence` | Missing variant and next step; null only for covered cases |
| `retired`, `replacement` | Retired state; an optional replacement must exist and differ |

Test kinds: `rust-integration`, `rust-unit`, `doctest`, `python`, `fuzz`, `manual`. The validator checks
that files and symbols exist. It does not check language semantics, `cfg` conditions or the strength of an
assertion, never runs referenced code and never uses the network. Unsafe paths and symlinks that leave the
repository fail.

An active finding needs an issue and an integration test with stage `expected-failure` and
`expected_message`. The runner starts each one separately with `--ignored --exact`; success, no selected
test or a failure without the expected message fails CI. Tests that reproduce a vulnerability are published
only with the fix.

## Maintenance

- Never reuse an ID. New cases raise the MINOR version, corrections PATCH, a changed contract or removed cases MAJOR.
- A case leaves the catalogue only together with the code it describes.
- Record only real runs as can-fail evidence, with commit or pull request and platform.
- Do not commit generated keys, encrypted files, raw fuzz corpora or logs that contain secrets.

## Current limits

- Replaying a complete older file is accepted; there is no freshness register.
- Zeroization has compiler and operating system limits; an abort skips `Drop`. Power loss is not tested.
- ARM64 evidence uses 4-KiB pages; kernels with 64-KiB pages need a separate check.
- Fuzzing uses inputs of at most 64 KiB and a bounded time.
