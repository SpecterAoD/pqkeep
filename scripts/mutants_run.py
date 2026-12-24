#!/usr/bin/env python3
"""DE: Feste Bereiche für Mutationstests (#413, SPEC 8a Regel 7). Jeder Bereich legt Paket, Dateien,
Plattform und die gebauten Testziele fest; freie Argumente gibt es nicht. Aufruf:
`python3 scripts/mutants_run.py BEREICH TEIL/ANZAHL AUSGABEORDNER` (Teil ab 0). Ergebnis: der
Ausgabeordner von cargo-mutants plus `run.json` für die Auswertung (`mutants_report.py`).
EN: Fixed mutation-testing areas (#413, SPEC 8a rule 7). Each area fixes package, files, platform
and the built test targets; there are no free arguments. Usage:
`python3 scripts/mutants_run.py AREA SHARD/COUNT OUTDIR` (shard from 0). Output: the cargo-mutants
output directory plus `run.json` for the report (`mutants_report.py`).
"""
import json
import pathlib
import platform
import re
import subprocess
import sys

import ci_locked_exec

P = 'crates/secretrun/src/'
C = 'crates/pqkeep-container/src/'
G = 'crates/pqkeep-age/src/'
O = 'crates/pqkeep-openpgp/src/'
PLATFORM_SHARED = (P + 'secret_stack.rs', P + 'secret_heap.rs', P + 'secret_heap/*.rs',
                   P + 'hardened.rs', P + 'clear_regs.rs')
# DE/EN: Bereich: (Plattform, Paket, Feature-Argumente, Dateien, zusätzliche Cargo-Argumente).
AREAS = {
    'platform-linux': ('linux', 'secretrun', ('--all-features',),
                       PLATFORM_SHARED + (P + 'secret_stack_linux.rs', P + 'secret_heap_linux.rs',
                                          P + 'secretmem_linux.rs', P + 'memlock.rs', P + 'secret.rs',
                                          P + 'secret_buffer.rs', P + 'secret_state.rs',
                                          P + 'secret_workspace.rs'), ()),
    'main-crypto': ('linux', 'pqkeep-container', (),
                    (C + 'crypto/aead.rs',),
                    ('--lib', '--test=crypto_aead', '--test=crypto_zeroize', '--test=crypto_tamper',
                     '--test=crypto_protect', '--test=secret_lifetime_audit')),
    'main-hardening': ('linux', 'pqkeep', (),
                       ('crates/pqkeep-cli/src/hardening/*.rs',),
                       ('--lib', '--test=hardening_memlock', '--test=hardening_memlock_limit',
                        '--test=hardening_process', '--test=hardening_cli_gate',
                        '--test=process_capability')),
    'main-files': ('linux', 'pqkeep', ('--package=pqkeep-container', '--package=pqkeep-age',
                                       '--package=pqkeep-openpgp'),
                   (C + 'fs_identity.rs', C + 'fsutil.rs', C + 'own_group.rs', C + 'io/output_guard.rs',
                    C + 'io/output.rs', C + 'io/source_open.rs', C + 'envelope/io.rs',
                    C + 'io/leftover.rs', G + 'age_io.rs',
                    G + 'age_key.rs', O + 'pgp_key.rs', O + 'pgp_io.rs',
                    O + 'pgp_cert.rs', O + 'pgp_filter.rs',
                    O + 'pgp_verify.rs', O + 'pgp_validity.rs'),
                   ('--lib', '--test=age_output', '--test=source_fifo', '--test=integrity_kill',
                    '--test=integrity_headers',
                    '--test=envelope_io', '--test=rekey_io',
                    '--test=cli_leftovers',
                    '--test=age_interop', '--test=pgp_interop', '--test=pgp_subkeys',
                    '--test=pgp_validity')),
}
# DE: Plattform-Code wird vor allem von Tests des Haupt-Crates geprüft (Rückstandstests mit
#     Positivkontrolle, Härtung). Diese Bereiche mutieren `secretrun` und führen dazu genau
#     diese Tests von `pqkeep` aus (#425). cargo-mutants baut den Basislauf nur mit dem mutierten
#     Paket; er wird daher übersprungen und durch `baseline_for` ersetzt.
# EN: Platform code is exercised mainly by root-crate tests (residue tests with positive controls,
#     hardening). These areas mutate `secretrun` and run exactly those `pqkeep` tests (#425).
#     cargo-mutants builds its baseline with the mutated package only; it is skipped and replaced by
#     `baseline_for`.
ROOT_SHARED = ('secret_heap', 'secret_heap_missing', 'secret_stack', 'memory_residue',
               'memory_residue_aead_stack')
ROOT_TESTS = {
    'platform-linux-root': ('linux', 'platform-linux', ROOT_SHARED + (
        'hardening_process', 'hardening_memlock', 'hardening_memlock_limit', 'process_capability',
        'crypto_zeroize', 'crypto_protect', 'secret_lifetime_audit')),
}
for _name, (_os, _base, _tests) in ROOT_TESTS.items():
    _files = AREAS[_base][3]
    AREAS[_name] = (_os, 'secretrun', (), _files, tuple(f'--test={x}' for x in _tests))
# Files of the library crates are also exercised by root-crate tests: all packages are tested. The
# baseline is replaced as above; the tests are not scanners and keep running in parallel.
CONTAINER_AREAS = ('main-crypto', 'main-files')
CONTAINER_PACKAGES = ('pqkeep', 'pqkeep-container', 'pqkeep-age', 'pqkeep-openpgp')
ROOT_TIMEOUT = '600'
SHARD = re.compile(r'^(0|[1-9][0-9]?)/([1-9][0-9]?)$')
# DE: cargo-mutants: 0 alles erkannt, 2 überlebte Mutanten, 3 Zeitüberschreitungen – der Lauf ist
#     vollständig und wird ausgewertet. Alles andere (z. B. 4 = Grundlauf rot) ist ein Fehler.
# EN: cargo-mutants: 0 all caught, 2 missed mutants, 3 timeouts – the run is complete and gets
#     reported. Anything else (e.g. 4 = baseline failed) is an error.
COMPLETE = {0, 2, 3}


def command_for(area, shard, outdir):
    """DE: Fester Befehl für Bereich und Teil. EN: Fixed command for area and shard."""
    if area not in AREAS:
        raise SystemExit('Unknown mutation area')
    match = SHARD.match(shard)
    if not match or int(match.group(1)) >= int(match.group(2)):
        raise SystemExit('Invalid shard, expected K/N with 0 <= K < N')
    _, package, features, files, cargo_args = AREAS[area]
    if area in ROOT_TESTS:
        timing = ['--baseline=skip', '--test-package=pqkeep', '--timeout', ROOT_TIMEOUT]
    elif area in CONTAINER_AREAS:
        timing = ['--baseline=skip', *(f'--test-package={x}' for x in CONTAINER_PACKAGES),
                  '--timeout', ROOT_TIMEOUT]
    else:
        timing = ['--timeout-multiplier', '3']
    command = ['cargo', 'mutants', '--in-place', '--no-shuffle', '--colors=never',
               '-p', package, *features, '--shard', shard, *timing, '-o', str(outdir)]
    for pattern in files:
        command += ['-f', pattern]
    for arg in cargo_args:
        command += ['-C', arg]
    if area in ROOT_TESTS:
        # DE: Prozessweite Scanner einzeln. EN: Process-wide scanners one at a time.
        command += ['--', '--', '--test-threads=1']
    return command


def baseline_for(area):
    """DE: Ersatz für den übersprungenen Basislauf: dieselben Tests ohne Mutation, sonst `None`.
    EN: Replacement for the skipped baseline: the same tests without a mutant, else `None`."""
    if area in CONTAINER_AREAS:
        packages = [arg for x in CONTAINER_PACKAGES for arg in ('-p', x)]
        return ['cargo', 'test', '--locked', *packages, *AREAS[area][4]]
    if area not in ROOT_TESTS:
        return None
    tests = [f'--test={x}' for x in ROOT_TESTS[area][2]]
    return ['cargo', 'test', '--locked', '-p', 'pqkeep', *tests, '--', '--test-threads=1']


def platform_label():
    """Operating system and architecture, e.g. `linux-x86_64`, `linux-aarch64`."""
    return f'{sys.platform}-{platform.machine().lower()}'


def main():
    """DE/EN: Läuft nur auf der Plattform des Bereichs / runs only on the area's platform."""
    if len(sys.argv) != 4:
        raise SystemExit('Usage: mutants_run.py AREA SHARD/COUNT OUTDIR')
    area, shard, outdir = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    command = command_for(area, shard, outdir)
    if sys.platform != AREAS[area][0]:
        raise SystemExit(f'Area {area} runs on {AREAS[area][0]}, not {sys.platform}')
    ci_locked_exec.apply_linux_ci_budget()
    outdir.mkdir(parents=True, exist_ok=True)
    record = outdir / 'run.json'
    run = {'area': area, 'shard': shard, 'platform': platform_label(), 'exit_code': None,
           'complete': False}
    # DE/EN: Erst unvollständig festhalten; nur ein zu Ende gelaufener Lauf überschreibt das /
    # record as incomplete first; only a finished run overwrites it.
    record.write_text(json.dumps(run, indent=2) + '\n', encoding='utf-8')
    baseline = baseline_for(area)
    if baseline is not None and subprocess.run(baseline, check=False).returncode != 0:
        # DE: Rote Basis würde jede Mutante „erkennen“. EN: A red baseline would "catch" every mutant.
        raise SystemExit('Baseline tests failed without a mutant')
    code = subprocess.run(command, check=False).returncode
    run.update(exit_code=code, complete=code in COMPLETE)
    record.write_text(json.dumps(run, indent=2) + '\n', encoding='utf-8')
    if code not in COMPLETE:
        raise SystemExit(code or 1)


if __name__ == '__main__':
    main()
