#!/usr/bin/env python3
"""DE: Freigegebene CI-Testprofile. EN: Approved fixed CI test profiles and lock budget."""
import os
import re
import subprocess
import sys

BUDGET = 2 * 1024**3
NIGHTLY = 'nightly-2026-11-01'
# DE: Belegfälle (Testdatei, Testname): laufen nur in eigenen Profilen; dort muss genau dieser Test bestehen.
# EN: Evidence cases (test file, test name): run only in their own profiles, where exactly this test must pass.
EVIDENCE = (
    ('secret_stack', 'no_key_copy_stays_on_the_callers_stack'),
    ('secret_heap', 'copies_stay_in_the_locked_region_and_are_gone_afterwards'),
    ('memory_residue', 'no_secret_outside_locked_memory'),
    ('memory_residue_aead_stack', 'aead_leaves_no_key_or_plaintext_outside_locked_memory'),
)
# DE/EN: Prozessweite Scanner einzeln ausführen; andere Tests können während einer Messung mmap/munmap auslösen.
RESIDUE_SKIP = ('--',) + tuple(arg for _, name in EVIDENCE for arg in ('--skip', name))
PROFILES = (
    ('test-secret-stack', ('cargo', 'test', '--locked', '--test', 'secret_stack',
                           'no_key_copy_stays_on_the_callers_stack', '--', '--exact', '--test-threads=1')),
    ('test-secret-heap', ('cargo', 'test', '--locked', '--test', 'secret_heap',
                          'copies_stay_in_the_locked_region_and_are_gone_afterwards', '--', '--exact', '--test-threads=1')),
    ('test-memory-residue', ('cargo', 'test', '--locked', '--test', 'memory_residue',
                             '--', '--test-threads=1')),
    ('test-memory-residue-aead-stack',
     ('cargo', 'test', '--locked', '--test', 'memory_residue_aead_stack',
      '--', '--test-threads=1')),
    ('test', ('cargo', 'test', '--locked') + RESIDUE_SKIP),
    ('test-old-kernel-lib', ('cargo', 'test', '--locked', '--lib')),
    ('test-old-kernel-refusal', ('cargo', 'test', '--locked', '--test',
                                 'landlock_fail_closed',
                                 'incomplete_landlock_abi_refuses_key_generation', '--',
                                 '--exact', '--ignored', '--test-threads=1')),
    ('test-no-api', ('cargo', 'test', '--locked', '--no-default-features',
                     '--features', 'secret-alloc') + RESIDUE_SKIP),
    ('test-no-api-secret-stack', ('cargo', 'test', '--locked', '--no-default-features',
                                  '--features', 'secret-alloc', '--test', 'secret_stack',
                                  'no_key_copy_stays_on_the_callers_stack', '--', '--exact', '--test-threads=1')),
    ('test-no-api-secret-heap', ('cargo', 'test', '--locked', '--no-default-features',
                                 '--features', 'secret-alloc', '--test', 'secret_heap',
                                 'copies_stay_in_the_locked_region_and_are_gone_afterwards',
                                 '--', '--exact', '--test-threads=1')),
    ('test-no-api-memory-residue', ('cargo', 'test', '--locked', '--no-default-features',
                                    '--features', 'secret-alloc', '--test', 'memory_residue',
                                    '--', '--test-threads=1')),
    ('test-no-api-memory-residue-aead-stack',
     ('cargo', 'test', '--locked', '--no-default-features', '--features', 'secret-alloc',
      '--test', 'memory_residue_aead_stack', '--', '--test-threads=1')),
    ('test-no-alloc', ('cargo', 'test', '--locked', '--no-default-features', '--lib',
                       'allocator_tests')),
    ('monitoring', (sys.executable, '-m', 'unittest', 'discover', '-s', 'tests',
                    '-p', 'test_backup_monitoring.py', '-v')),
    ('monitoring-fake', (sys.executable, 'tests/test_backup_monitoring.py',
                         'MonitoringTests', '-v')),
    ('age-interop', (sys.executable, 'scripts/age_interop_go.py', 'target/debug/pqkeep')),
    ('pgp-interop', (sys.executable, 'scripts/pgp_interop_sq.py', 'target/debug/pqkeep', 'sq')),
    ('terminal', (sys.executable, '-m', 'unittest', 'discover', '-s', 'tests',
                  '-p', 'test_terminal_secret.py', '-v')),
    ('smoke-x86_64-unknown-linux-gnu', (sys.executable, 'scripts/release_smoke.py',
                                      'target/x86_64-unknown-linux-gnu/release/pqkeep')),
    ('smoke-aarch64-unknown-linux-gnu', (sys.executable, 'scripts/release_smoke.py',
                                       'target/aarch64-unknown-linux-gnu/release/pqkeep')),
)
FUZZ_PROFILES = (
    ('fuzz-keyfile_parse', 'keyfile_parse'), ('fuzz-public_key_parse', 'public_key_parse'),
    ('fuzz-pqkf_header', 'pqkf_header'), ('fuzz-pqkf_header_v2', 'pqkf_header_v2'),
    ('fuzz-archive_paths', 'archive_paths'), ('fuzz-stream_tamper', 'stream_tamper'),
    ('fuzz-passphrase', 'passphrase'), ('fuzz-api_requests', 'api_requests'),
    ('fuzz-pgp_filter', 'pgp_filter'),
)


def command_for(profile):
    """DE: Nur konstante Befehle/Argumente. EN: Select constant commands/arguments only."""
    for expected, command in PROFILES:
        if profile == expected:
            return list(command)
    for expected, target in FUZZ_PROFILES:
        if profile == expected:
            if os.environ.get('NIGHTLY') != NIGHTLY:
                raise SystemExit('Unexpected pinned fuzz toolchain')
            budget = '60' if os.environ.get('GITHUB_EVENT_NAME') == 'pull_request' else '600'
            length = '270000' if target == 'stream_tamper' else '65536'
            return ['cargo', '+' + NIGHTLY, 'fuzz', 'run', target, '--',
                    '-max_total_time=' + budget, '-rss_limit_mb=4096', '-max_len=' + length]
    raise SystemExit('Unknown CI test profile')


def evidence_for(profile):
    """DE: Name des Belegtests eines Profils oder None. EN: Evidence test name of a profile or None."""
    if profile == 'test-old-kernel-refusal':
        return 'incomplete_landlock_abi_refuses_key_generation'
    for case, name in EVIDENCE:
        suffix = case.replace('_', '-')
        if profile in ('test-' + suffix, 'test-no-api-' + suffix):
            return name
    return None


def run_with_evidence(command, name):
    """DE: Führt aus, spiegelt die Ausgabe und scheitert, wenn `name` nicht bestanden hat.
    EN: Runs, mirrors the output and fails unless `name` passed."""
    passed = re.compile(r'^test (?:\S+::)?' + re.escape(name) + r' \.\.\. ok$')
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors='replace')
    seen = False
    for line in process.stdout:
        sys.stdout.write(line)
        seen = seen or bool(passed.match(line.strip()))
    code = process.wait()
    if code:
        raise SystemExit(code)
    if not seen:
        raise SystemExit('Evidence test did not run or pass: ' + name)


def apply_linux_ci_budget():
    """DE: Nur in der Linux-CI: Sperrbudget des eigenen Prozesses anheben, nie als root.
    EN: Linux CI only: raise the own process's lock budget, never as root."""
    if sys.platform != 'linux' or os.environ.get('GITHUB_ACTIONS') != 'true':
        return
    import resource

    original_uid = os.geteuid()
    if original_uid == 0:
        raise SystemExit('CI tests must run unprivileged')
    subprocess.run([
        'sudo', '-n', 'prlimit', '--pid', str(os.getpid()),
        f'--memlock={BUDGET}:{BUDGET}',
    ], check=True)
    if os.geteuid() != original_uid:
        raise SystemExit('CI test user changed')
    if resource.getrlimit(resource.RLIMIT_MEMLOCK) != (BUDGET, BUDGET):
        raise SystemExit('CI memlock budget was not applied')


def main():
    """DE/EN: Nur eigenes Linux-CI-Prozesslimit / only own Linux CI process limit."""
    if len(sys.argv) != 2:
        raise SystemExit('Usage: ci_locked_exec.py PROFILE')
    command = command_for(sys.argv[1])
    apply_linux_ci_budget()
    # DE: Keine Shell, keine Tests mit sudo. EN: No shell, no tests under sudo.
    name = evidence_for(sys.argv[1])
    if name is not None:
        run_with_evidence(command, name)
        return
    if sys.platform == 'win32':
        raise SystemExit(subprocess.run(command, check=False).returncode)
    os.execvp(command[0], command)


if __name__ == '__main__':
    main()
