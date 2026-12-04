#!/usr/bin/env python3
"""DE/EN: Run every platform-relevant expected-failure test from the matrix."""

import argparse
import platform
import re
import subprocess
import sys

from check_attack_matrix import ROOT, load, validate

FEATURE_FLAGS = {
    'default': [],
    'no-default': ['--no-default-features', '--features', 'secret-alloc'],
    'api': ['--no-default-features', '--features', 'api,secret-alloc'],
}


def current_platform():
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {'x86_64': 'x86_64', 'amd64': 'x86_64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(machine)
    if system not in {'linux', 'windows'} or arch is None:
        raise ValueError(f'Nicht unterstützte Plattform / unsupported platform: {system}-{machine}')
    return f'{system}-{arch}'


def run_case(case, ref, root, profile='default'):
    target = ref['path'].split('/')[-1][:-3]
    command = ['cargo', 'test', '--locked', *FEATURE_FLAGS[profile], '--test', target,
               ref['symbol'], '--', '--ignored', '--exact']
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    output = result.stdout + '\n' + result.stderr
    name = re.escape(ref['symbol'])
    failure = re.search(r'^---- ' + name + r' stdout ----\n(.*?)^failures:\n[ \t]+' + name
                        + r'\n\n(?=^test result: FAILED\.)',
                        result.stdout, re.M | re.S)
    diagnostic = None
    if failure is not None:
        panics = list(re.finditer(r"^thread '" + name + r"'(?: \(\d+\))? panicked at ", failure[1], re.M))
        errors = list(re.finditer(r'^Error: .+$', failure[1], re.M))
        candidates = [(match.start(), failure[1][match.start():]) for match in panics]
        candidates.extend((match.start(), match[0]) for match in errors)
        if candidates:
            diagnostic = max(candidates)[1]
    if (result.returncode == 0 or not re.search(r'\brunning 1 test\b', output)
            or not re.search(r'\btest ' + name + r' \.\.\. FAILED\b', output)
            or diagnostic is None or ref['expected_message'] not in diagnostic):
        raise ValueError(f"Expected-failure invalid: {case['id']}::{ref['symbol']} [{profile}] "
                         f'(exit={result.returncode}); output tail: {output[-1200:]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--platform', choices=['linux-x86_64', 'linux-arm64', 'windows-x86_64', 'windows-arm64'],
                        default=None)
    args = parser.parse_args()
    selected_platform = args.platform or current_platform()
    matrix = load(ROOT / 'docs/en/security/attack-matrix.json')
    baseline = load(ROOT / 'docs/en/security/attack-baseline.json')
    validate(ROOT, matrix, baseline)
    count = 0
    for case in matrix['cases']:
        if case['kind'] != 'finding' or case['retired'] or selected_platform not in case['platforms']:
            continue
        for ref in case['test_refs']:
            if ref['stage'] == 'expected-failure':
                for profile in case['features']:
                    run_case(case, ref, ROOT, profile)
                    count += 1
    print(f'OK: expected failures {selected_platform}: {count}')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError) as error:
        print(f'FEHLER / ERROR: {error}', file=sys.stderr)
        sys.exit(1)
