#!/usr/bin/env python3
"""Approved fixed CI test profiles and lock budget."""
import os
import re
import subprocess
import sys

BUDGET = 2 * 1024**3
NIGHTLY = 'nightly-2026-11-01'
# Evidence cases (test file, test name): run only in their own profiles, where exactly this test must pass.
EVIDENCE = (
    ('secret_stack', 'no_key_copy_stays_on_the_callers_stack'),
    ('secret_heap', 'copies_stay_in_the_locked_region_and_are_gone_afterwards'),
    ('memory_residue', 'no_secret_outside_locked_memory'),
    ('memory_residue_aead_stack', 'aead_leaves_no_key_or_plaintext_outside_locked_memory'),
)
# Optimised as shipped, everything one at a time; these tests must pass there (#611).
# The last three read the memory after the wipe; the others search what lies outside it.
RELEASE_EVIDENCE = (
    ('test-secretrun-release', (EVIDENCE[0][1], EVIDENCE[1][1],
                                'a_core_dump_contains_neither_stack_region_nor_buffer',
                                'derived_aes_keys_are_not_found_after_run',
                                'a_panic_inside_the_cipher_leaves_no_copy_that_the_search_finds',
                                'used_depth_is_measured_and_the_whole_stack_is_wiped',
                                'a_partial_key_copy_is_found_without_run_and_not_after_it',
                                'requests_above_one_mib_are_not_rounded_up_and_wiped_at_the_end',
                                'a_reused_block_is_wiped_before_it_is_handed_out',
                                'a_block_left_behind_by_growing_is_wiped_and_reused',
                                'blocks_returned_to_the_inner_allocator_hold_no_key_or_plaintext')),
    ('test-example-aes-gcm-release', ('the_search_finds_key_and_plaintext_only_without_run',)),
)
# Run process-wide scanners one at a time; other tests may cause mmap/munmap during a measurement.
RESIDUE_SKIP = ('--',) + tuple(arg for _, name in EVIDENCE for arg in ('--skip', name))
PROFILES = (
    ('test-secret-stack', ('cargo', 'test', '--locked', '--all-features', '-p', 'secretrun', '--test', 'secret_stack',
                           'no_key_copy_stays_on_the_callers_stack', '--', '--exact', '--test-threads=1')),
    ('test-secret-heap', ('cargo', 'test', '--locked', '--all-features', '-p', 'secretrun', '--test', 'secret_heap',
                          'copies_stay_in_the_locked_region_and_are_gone_afterwards', '--', '--exact', '--test-threads=1')),
    ('test-memory-residue', ('cargo', 'test', '--locked', '--test', 'memory_residue',
                             '--', '--test-threads=1')),
    ('test-memory-residue-aead-stack',
     ('cargo', 'test', '--locked', '-p', 'pqkeep-container', '--test', 'memory_residue_aead_stack',
      '--', '--test-threads=1')),
    ('test-secretrun', ('cargo', 'test', '--locked', '--all-features', '-p', 'secretrun') + RESIDUE_SKIP),
    ('test-secretrun-standalone', (sys.executable, 'scripts/secretrun_standalone.py')),
    ('test-container', ('cargo', 'test', '--locked', '-p', 'pqkeep-container') + RESIDUE_SKIP),
    ('test-age', ('cargo', 'test', '--locked', '-p', 'pqkeep-age')),
    ('test-openpgp', ('cargo', 'test', '--locked', '-p', 'pqkeep-openpgp')),
    ('test', ('cargo', 'test', '--locked') + RESIDUE_SKIP),
    ('test-example-aes-gcm', ('cargo', 'test', '--locked', '--manifest-path', 'examples/aes-gcm/Cargo.toml')),
    ('test-secretrun-release', ('cargo', 'test', '--release', '--locked', '--all-features', '-p', 'secretrun',
                                '--', '--test-threads=1')),
    ('test-example-aes-gcm-release', ('cargo', 'test', '--release', '--locked', '--manifest-path',
                                      'examples/aes-gcm/Cargo.toml', '--', '--test-threads=1')),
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
    ('fuzz-keyfile_parse', 'keyfile_parse'), ('fuzz-passphrase', 'passphrase'),
    ('fuzz-pgp_filter', 'pgp_filter'), ('fuzz-hardened_run', 'hardened_run'),
)


def command_for(profile):
    """Select constant commands/arguments only."""
    for expected, command in PROFILES:
        if profile == expected:
            return list(command)
    for expected, target in FUZZ_PROFILES:
        if profile == expected:
            if os.environ.get('NIGHTLY') != NIGHTLY:
                raise SystemExit('Unexpected pinned fuzz toolchain')
            budget = '60' if os.environ.get('GITHUB_EVENT_NAME') == 'pull_request' else '600'
            return ['cargo', '+' + NIGHTLY, 'fuzz', 'run', '--sanitizer', 'address', target, '--',
                    '-max_total_time=' + budget, '-rss_limit_mb=4096', '-max_len=65536']
    raise SystemExit('Unknown CI test profile')


def evidence_for(profile):
    """Names of the evidence tests of a profile, may be empty."""
    for case, name in EVIDENCE:
        suffix = case.replace('_', '-')
        if profile == 'test-' + suffix:
            return (name,)
    return dict(RELEASE_EVIDENCE).get(profile, ())


def run_with_evidence(command, names):
    """Runs, mirrors the output and fails unless all `names` passed."""
    passed = re.compile(r'^test (?:\S+::)?(\w+) \.\.\. ok$')
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors='replace')
    missing = set(names)
    for line in process.stdout:
        sys.stdout.write(line)
        if match := passed.match(line.strip()):
            missing.discard(match[1])
    code = process.wait()
    if code:
        raise SystemExit(code)
    if missing:
        raise SystemExit('Evidence test did not run or pass: ' + ', '.join(sorted(missing)))


def apply_linux_ci_budget():
    """Linux CI only: raise the own process's lock budget, never as root."""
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
    """Only own Linux CI process limit."""
    if len(sys.argv) != 2:
        raise SystemExit('Usage: ci_locked_exec.py PROFILE')
    command = command_for(sys.argv[1])
    apply_linux_ci_budget()
    # No shell, no tests under sudo.
    names = evidence_for(sys.argv[1])
    if names:
        run_with_evidence(command, names)
        return
    os.execvp(command[0], command)


if __name__ == '__main__':
    main()
