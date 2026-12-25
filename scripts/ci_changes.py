#!/usr/bin/env python3
"""Decide whether a CI run needs the Rust jobs; prints `rust=true` or `rust=false`.

Usage: python3 scripts/ci_changes.py EVENT

Only a pull request whose changed files all match `SKIP` skips them. Everything else, including an
unknown event, an empty change list and a file nobody thought of, runs them.
Expects the merge commit of the pull request with its first parent (fetch-depth 2).
"""
import re
import subprocess
import sys

SKIP = tuple(re.compile(pattern) for pattern in (
    r'[^/]+\.md',
    r'docs/.+\.md',
    r'\.github/(?!workflows/ci\.yml$).+',
    r'packaging/.+',
    r'scripts/release_\w+\.py',
    r'tests/test_release_\w+\.py',
))


def needs_rust(event, paths):
    """True unless every path of a pull request is known not to affect the Rust jobs."""
    if event != 'pull_request' or not paths:
        return True
    return not all(any(pattern.fullmatch(path) for pattern in SKIP) for path in paths)


def changed_paths():
    """Both sides of a rename count, hence `--no-renames`; `-z` keeps unusual names intact."""
    output = subprocess.run(['git', 'diff', '--name-only', '--no-renames', '-z', 'HEAD^1', 'HEAD'],
                            capture_output=True, text=True, check=True).stdout
    return [path for path in output.split('\0') if path]


def main():
    if len(sys.argv) != 2:
        raise SystemExit('Usage: ci_changes.py EVENT')
    event = sys.argv[1]
    paths = changed_paths() if event == 'pull_request' else []
    print('rust=' + ('true' if needs_rust(event, paths) else 'false'))


if __name__ == '__main__':
    main()
