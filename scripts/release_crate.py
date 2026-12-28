#!/usr/bin/env python3
"""Decide which library a tag may publish on crates.io; writes `crate=<name>` to `$GITHUB_OUTPUT`.
A pull request gets the lowest crate, for the check without publishing."""
import os
from pathlib import Path
import re
import subprocess
import tomllib

from release_ref import git, verify_signature

# The only crates this repository may publish, dependencies first. Never `pqkeep-age` and `pqkeep-cli`: they need the
# patched `age`, which crates.io would replace with the original.
CRATES = ('secretrun', 'pqkeep-container', 'pqkeep-openpgp', 'pqkeep')
MAIN = 'refs/remotes/origin/main'


def tag_of(crate):
    """The only tag that publishes the checked-out version of `crate`."""
    path = Path('crates', crate, 'Cargo.toml')
    if not path.is_file():
        return None
    package = tomllib.loads(path.read_text(encoding='utf-8'))['package']
    if package['name'] != crate or package.get('publish', True) is not True:
        raise ValueError(f'{path} is not publishable as {crate}')
    return f'{crate}-v{package["version"]}'


def select(event, ref, commit):
    """Name from `CRATES`, never text from the tag."""
    if not re.fullmatch(r'[0-9a-f]{40}', commit) or git('rev-parse', 'HEAD') != commit:
        raise ValueError('Unexpected checked-out commit')
    if event == 'pull_request' and re.fullmatch(r'refs/pull/[0-9]+/merge', ref):
        return CRATES[0]
    found = [crate for crate in CRATES if ref == f'refs/tags/{tag_of(crate)}']
    if event != 'push' or len(found) != 1:
        raise ValueError('Not a push of the tag <crate>-v<version in Cargo.toml> of a listed crate')
    tag = ref.removeprefix('refs/tags/')
    if git('rev-parse', ref + '^{commit}') != commit:
        raise ValueError('Tag no longer points to expected source commit')
    # The signature covers the name inside the tag object, not the name of the ref.
    if git('for-each-ref', '--format=%(objecttype) %(tag)', ref) != f'tag {tag}':
        raise ValueError('Not an annotated tag of this name')
    verify_signature(tag)
    if subprocess.run(['git', 'merge-base', '--is-ancestor', commit, MAIN], timeout=30).returncode != 0:
        raise ValueError('Commit is not on main')
    return found[0]


if __name__ == '__main__':
    name = select(os.environ['GITHUB_EVENT_NAME'], os.environ['GITHUB_REF'], os.environ['GITHUB_SHA'])
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        output.write(f'crate={name}\n')
