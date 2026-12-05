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


class MutantsWorkflowTests(unittest.TestCase):
    def setUp(self):
        text = WORKFLOW.read_text(encoding='utf-8')
        self.entries = [(a, o, int(k), int(n)) for a, o, k, n in ENTRY.findall(text)]
        self.expects = {(a, p): int(n) for a, p, n in EXPECT.findall(text)}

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


if __name__ == '__main__':
    unittest.main()
