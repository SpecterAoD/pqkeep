"""Jobs and permissions of the workflow that publishes on crates.io."""
import script_path  # noqa: F401  (makes scripts/ importable)
from pathlib import Path
import re
import unittest

from release_crate import CRATES

WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/publish-crate.yml'


def contract(text):
    """Deliberate structural invariants."""
    head, jobs = text.split('\njobs:\n', 1)
    assert re.findall(r'(?m)^  (\w+):$', jobs) == ['check', 'publish']
    check, publish = jobs.split('\n  publish:\n')
    assert re.findall(r'(?m)^      - "(\S+)-v\*"$', head) == list(CRATES)
    assert head.count('-v*"') == len(CRATES)
    assert 'run: python3 scripts/release_crate.py\n' in check
    assert 'cargo publish --locked --dry-run -p "$CRATE"\n' in check
    for word in ('id-token', 'TOKEN', 'environment:', 'crates-io-auth-action'):
        assert word not in head + check, word
    assert "    needs: check\n    if: github.event_name != 'pull_request'\n" in publish
    assert '    environment: crates-io\n' in publish
    assert '    permissions:\n      contents: read\n      id-token: write\n    steps:' in publish
    assert text.count('cargo publish') == 2
    assert 'cargo publish --locked --no-verify -p "$CRATE"\n' in publish
    code = '\n'.join(line for line in text.split('\n') if not line.lstrip().startswith('#'))
    for word in ('cache', 'secrets.', 'continue-on-error', 'always()'):
        assert word not in code, word
    # Expressions reach a shell only through `env`.
    assert not re.search(r'run:.*\$\{\{', code) and 'run: |' not in code


class WorkflowTests(unittest.TestCase):
    def test_repository_contract_and_mutations(self):
        text = WORKFLOW.read_text(encoding='utf-8')
        contract(text)
        for old, bad in (('      - "pqkeep-v*"', '      - "pqkeep-v*"\n      - "pqkeep-age-v*"'),
                         ('"pqkeep-v*"', '"v*"'),
                         ('permissions:\n  contents: read\n', 'permissions:\n  contents: read\n  id-token: write\n'),
                         ('    needs: check\n', ''),
                         ("    if: github.event_name != 'pull_request'\n", ''),
                         ('    environment: crates-io\n', ''),
                         ('      contents: read\n      id-token', '      contents: write\n      id-token'),
                         (' --dry-run', ''),
                         ('--no-verify ', ''),
                         ('python3 scripts/release_crate.py', 'true'),
                         ('-p "$CRATE"', '-p "${{ github.ref_name }}"'),
                         ('steps.auth.outputs.token', 'secrets.CRATES_IO')):
            with self.subTest(old=old):
                self.assertIn(old, text)
                with self.assertRaises(AssertionError):
                    contract(text.replace(old, bad))


if __name__ == '__main__':
    unittest.main()
