"""DE: Matrix, Bereiche und Erwartungen des Mutations-Workflows passen zueinander (#413).
EN: Matrix, areas and expectations of the mutation workflow agree (#413)."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import collections
import pathlib
import re
import unittest

import mutants_run as runner

WORKFLOW = pathlib.Path(__file__).resolve().parent.parent / '.github' / 'workflows' / 'mutants.yml'
LABELS = {'ubuntu-latest': 'linux-x86_64', 'ubuntu-22.04-arm': 'linux-aarch64',
          'windows-latest': 'win32-amd64'}
ENTRY = re.compile(r'\{ area: ([a-z-]+), os: ([a-z0-9.-]+), k: (\d+), n: (\d+) \}')
EXPECT = re.compile(r'--expect ([a-z-]+):([a-z0-9_-]+):(\d+)')


def parse(text):
    """DE/EN: Matrixeinträge und Erwartungen ohne Kommentarzeilen / entries and expectations without comments."""
    text = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
    entries = [(a, o, int(k), int(n)) for a, o, k, n in ENTRY.findall(text)]
    expects = {(a, p): int(n) for a, p, n in EXPECT.findall(text)}
    return entries, expects


class MutantsWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.entries, self.expects = parse(WORKFLOW.read_text(encoding='utf-8'))

    def test_every_area_has_jobs_and_every_job_a_known_area_and_runner(self):
        self.assertEqual({a for a, _, _, _ in self.entries}, set(runner.AREAS))
        for area, os_name, _, _ in self.entries:
            with self.subTest(area=area, os=os_name):
                self.assertIn(os_name, LABELS)
                self.assertTrue(LABELS[os_name].startswith(runner.AREAS[area][0]))

    def test_jobs_cover_each_shard_exactly_once_and_match_the_expectations(self):
        groups = collections.defaultdict(list)
        for area, os_name, k, n in self.entries:
            groups[(area, LABELS[os_name])].append((k, n))
        self.assertEqual(set(groups), set(self.expects))
        for key, shards in groups.items():
            with self.subTest(key=key):
                count = self.expects[key]
                self.assertEqual(sorted(shards), [(k, count) for k in range(count)])

    def test_complete_codes_match_the_runner(self):
        import mutants_report
        self.assertEqual(mutants_report.COMPLETE_CODES, runner.COMPLETE)

    def test_commented_out_lines_are_ignored(self):
        text = WORKFLOW.read_text(encoding='utf-8')
        line = '          - { area: platform-linux, os: ubuntu-22.04-arm, k: 0, n: 1 }'
        self.assertIn(line, text)
        commented = text.replace(line, '          # - { area: platform-linux, os: ubuntu-22.04-arm, k: 0, n: 1 }')
        entries, _ = parse(commented)
        self.assertNotIn(('platform-linux', 'ubuntu-22.04-arm', 0, 1), entries)


if __name__ == '__main__':
    unittest.main()
