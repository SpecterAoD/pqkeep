"""Which tags may publish a library: real temporary signed tags, and the real crates."""
import script_path  # noqa: F401  (makes scripts/ importable)
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest

from release_crate import CRATES, select

ROOT = Path(__file__).resolve().parents[1]


class SelectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='pqkeep-crate-')
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        self.git('init', '-q')
        for key, value in {'user.name': 'Test', 'user.email': 'test@example.invalid', 'gpg.format': 'ssh',
                           'commit.gpgsign': 'false', 'tag.gpgsign': 'false',
                           'user.signingkey': str(Path('key').resolve())}.items():
            self.git('config', key, value)
        for key in ('key', 'foreign'):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key], check=True)
        Path('.github').mkdir()
        Path('.github/allowed_signers').write_text('test@example.invalid ' + Path('key.pub').read_text())
        for crate in (*CRATES, 'pqkeep-age', 'pqkeep-cli'):
            self.manifest(crate)
        self.commit = self.save()
        self.git('update-ref', 'refs/remotes/origin/main', self.commit)

    def git(self, *args):
        return subprocess.check_output(['git', *args], text=True, stderr=subprocess.PIPE).strip()

    def manifest(self, crate, extra=''):
        Path('crates', crate).mkdir(parents=True, exist_ok=True)
        Path('crates', crate, 'Cargo.toml').write_text(f'[package]\nname = "{crate}"\nversion = "1.2.3"\n{extra}')

    def save(self):
        self.git('add', '.github', 'crates')
        self.git('commit', '-q', '--allow-empty', '-m', 'Test')
        return self.git('rev-parse', 'HEAD')

    def push(self, tag, commit=None):
        return select('push', 'refs/tags/' + tag, commit or self.commit)

    def refused(self, message, tag, commit=None):
        with self.assertRaisesRegex(ValueError, message):
            self.push(tag, commit)

    def test_signed_tag_of_every_listed_crate_is_accepted(self):
        for crate in CRATES:
            self.git('tag', '-s', f'{crate}-v1.2.3', '-m', 'Test')
            self.assertEqual(crate, self.push(f'{crate}-v1.2.3'))

    def test_signed_tags_of_other_crates_versions_and_the_program_are_refused(self):
        for tag in ('pqkeep-age-v1.2.3', 'pqkeep-cli-v1.2.3', 'v1.2.3', 'secretrun-v1.2.4', 'secretrun-v1.2.3-x',
                    'secretrun-v', 'secretrun-v$(id)'):
            self.git('tag', '-s', tag, '-m', 'Test')
            with self.subTest(tag=tag):
                self.refused('Not a push of the tag', tag)

    def test_unsigned_and_foreign_signatures_are_refused(self):
        self.git('tag', 'secretrun-v1.2.3')
        self.refused('Not an annotated tag', 'secretrun-v1.2.3')
        self.git('tag', '-a', 'pqkeep-v1.2.3', '-m', 'Test')
        self.git('config', 'user.signingkey', str(Path('foreign').resolve()))
        self.git('tag', '-s', 'pqkeep-openpgp-v1.2.3', '-m', 'Test')
        for tag in ('pqkeep-v1.2.3', 'pqkeep-openpgp-v1.2.3'):
            with self.subTest(tag=tag), self.assertRaises(subprocess.CalledProcessError):
                self.push(tag)

    def test_signed_tag_under_another_name_is_refused(self):
        self.git('tag', '-s', 'v9.9.9', '-m', 'Test')
        self.git('update-ref', 'refs/tags/secretrun-v1.2.3', self.git('rev-parse', 'refs/tags/v9.9.9'))
        self.refused('Not an annotated tag of this name', 'secretrun-v1.2.3')

    def test_commit_outside_main_and_moved_tag_are_refused(self):
        commit = self.save()
        self.git('tag', '-s', 'secretrun-v1.2.3', '-m', 'Test')
        self.refused('not on main', 'secretrun-v1.2.3', commit)
        self.refused('Unexpected checked-out commit', 'secretrun-v1.2.3')
        self.git('update-ref', 'refs/remotes/origin/main', commit)
        self.assertEqual('secretrun', self.push('secretrun-v1.2.3', commit))
        self.refused('Tag no longer points', 'secretrun-v1.2.3', self.save())

    def test_crate_with_publish_false_is_refused(self):
        self.manifest('secretrun', 'publish = false\n')
        self.refused('not publishable', 'secretrun-v1.2.3')

    def test_other_events_are_refused_and_a_pull_request_only_checks(self):
        self.git('tag', '-s', 'secretrun-v1.2.3', '-m', 'Test')
        for event, ref in (('workflow_dispatch', 'refs/heads/main'), ('push', 'refs/heads/main'),
                           ('workflow_dispatch', 'refs/tags/secretrun-v1.2.3')):
            with self.subTest(event=event, ref=ref), self.assertRaises(ValueError):
                select(event, ref, self.commit)
        self.assertEqual('secretrun', select('pull_request', 'refs/pull/1/merge', self.commit))


class RepositoryTests(unittest.TestCase):
    def test_list_matches_the_publishable_crates(self):
        for path in (ROOT / 'crates').glob('*/Cargo.toml'):
            package = tomllib.loads(path.read_text(encoding='utf-8'))['package']
            with self.subTest(crate=package['name']):
                self.assertEqual(package['name'] in CRATES, package.get('publish', True) is True)


if __name__ == '__main__':
    unittest.main()
