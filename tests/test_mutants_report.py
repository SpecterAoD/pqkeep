"""DE: Auswertung der Mutationsläufe (#413). EN: Report of the mutation runs (#413)."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import mutants_report as report

LINUX_ONLY = 'src/a.rs:1:1: replace f with ()'
ARM_BRANCH = 'src/b.rs:2:1: replace g -> bool with true'
GAP = 'src/c.rs:3:1: replace h -> bool with false'


def write_run(root, name, area, platform, shard, lists, complete=True):
    run = pathlib.Path(root) / name
    (run / 'mutants.out').mkdir(parents=True)
    if not complete:
        code = 4
    elif lists.get('timeout'):
        code = 3
    else:
        code = 2 if lists.get('missed') else 0
    meta = {'area': area, 'platform': platform, 'shard': shard,
            'exit_code': code, 'complete': complete}
    (run / 'run.json').write_text(json.dumps(meta))
    for outcome in report.OUTCOMES:
        (run / 'mutants.out' / f'{outcome}.txt').write_text('\n'.join(lists.get(outcome, [])))
    return run


class MutantsReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = pathlib.Path(self.tmp.name) / 'report.md'

    def tearDown(self):
        self.tmp.cleanup()

    def run_report(self, runs, expect):
        args = [a for e in expect for a in ('--expect', e)] + ['--out', str(self.out)]
        return report.main(args + [str(r) for r in runs])

    def test_mutant_caught_on_another_platform_is_not_missed(self):
        runs = [write_run(self.tmp.name, 'x86', 'platform-linux', 'linux', '0/1',
                          {'missed': [ARM_BRANCH], 'caught': [LINUX_ONLY]}),
                write_run(self.tmp.name, 'win', 'platform-windows', 'win32', '0/1',
                          {'caught': [ARM_BRANCH]})]
        code = self.run_report(runs, ['platform-linux:linux:1', 'platform-windows:win32:1'])
        self.assertEqual(code, 0)
        self.assertNotIn(ARM_BRANCH, self.out.read_text())

    def test_mutant_missed_everywhere_is_a_finding(self):
        runs = [write_run(self.tmp.name, 'a', 'platform-linux', 'linux', '0/1', {'missed': [GAP]}),
                write_run(self.tmp.name, 'b', 'platform-windows', 'win32', '0/1', {'missed': [GAP]})]
        code = self.run_report(runs, ['platform-linux:linux:1', 'platform-windows:win32:1'])
        self.assertEqual(code, 2)
        self.assertIn(f'`{GAP}` (linux, win32)', self.out.read_text())

    def test_timeout_counts_as_detected(self):
        runs = [write_run(self.tmp.name, 'a', 'platform-linux', 'linux', '0/1', {'timeout': [GAP]}),
                write_run(self.tmp.name, 'b', 'platform-windows', 'win32', '0/1', {'missed': [GAP]})]
        code = self.run_report(runs, ['platform-linux:linux:1', 'platform-windows:win32:1'])
        self.assertEqual(code, 0)
        self.assertIn('Erkannt / detected: 1 ·', self.out.read_text())

    def test_missed_where_not_compiled_but_unviable_elsewhere_is_not_a_finding(self):
        # DE: Linux-Code: unter Linux nicht übersetzbar, unter Windows gar nicht übersetzt (#425).
        # EN: Linux code: unviable on Linux, not compiled at all on Windows (#425).
        runs = [write_run(self.tmp.name, 'a', 'main-hardening', 'linux', '0/1', {'unviable': [GAP]}),
                write_run(self.tmp.name, 'b', 'main-hardening-windows', 'win32', '0/1', {'missed': [GAP]})]
        code = self.run_report(runs, ['main-hardening:linux:1', 'main-hardening-windows:win32:1'])
        self.assertEqual(code, 0)
        self.assertIn('Überlebt / missed: 0', self.out.read_text())

    def test_missing_shard_fails_even_without_missed_mutants(self):
        runs = [write_run(self.tmp.name, 'a', 'main-files', 'linux', '0/2', {'caught': [GAP]})]
        self.assertEqual(self.run_report(runs, ['main-files:linux:2']), 1)
        self.assertIn('missing shard main-files linux 1/2', self.out.read_text())

    def test_incomplete_run_fails(self):
        runs = [write_run(self.tmp.name, 'a', 'main-files', 'linux', '0/1', {}, complete=False)]
        self.assertEqual(self.run_report(runs, ['main-files:linux:1']), 1)
        self.assertIn('incomplete run', self.out.read_text())

    def test_exit_code_two_without_missed_mutants_fails(self):
        run = write_run(self.tmp.name, 'a', 'main-files', 'linux', '0/1', {'caught': [GAP]})
        record = run / 'run.json'
        meta = json.loads(record.read_text())
        meta['exit_code'] = 2
        record.write_text(json.dumps(meta))

        self.assertEqual(self.run_report([run], ['main-files:linux:1']), 1)
        self.assertIn('unreadable run a: ValueError', self.out.read_text())
        self.assertIn('Erkannt / detected: 0', self.out.read_text())

    def test_exit_code_three_without_timeouts_fails(self):
        run = write_run(self.tmp.name, 'a', 'main-files', 'linux', '0/1', {'caught': [GAP]})
        record = run / 'run.json'
        meta = json.loads(record.read_text())
        meta['exit_code'] = 3
        record.write_text(json.dumps(meta))

        self.assertEqual(self.run_report([run], ['main-files:linux:1']), 1)
        self.assertIn('unreadable run a: ValueError', self.out.read_text())

    def test_empty_shard_with_exit_code_zero_is_valid(self):
        run = write_run(self.tmp.name, 'a', 'main-files', 'linux', '0/1', {})
        self.assertEqual(self.run_report([run], ['main-files:linux:1']), 0)

    def test_missing_result_lists_fail(self):
        run = write_run(self.tmp.name, 'a', 'main-files', 'linux', '0/1', {'caught': [GAP]})
        (run / 'mutants.out' / 'missed.txt').unlink()
        self.assertEqual(self.run_report([run], ['main-files:linux:1']), 1)

    def test_run_without_record_is_reported_not_crashing(self):
        broken = pathlib.Path(self.tmp.name) / 'broken'
        broken.mkdir()
        self.assertEqual(self.run_report([broken], ['main-files:linux:1']), 1)
        text = self.out.read_text()
        self.assertIn('unreadable run broken', text)
        self.assertIn('missing shard main-files linux 0/1', text)

    def test_every_outcome_list_is_required(self):
        for outcome in report.OUTCOMES:
            with self.subTest(outcome=outcome):
                run = write_run(self.tmp.name, f'r-{outcome}', 'main-files', 'linux', '0/1',
                                {'caught': [GAP]})
                (run / 'mutants.out' / f'{outcome}.txt').unlink()
                self.assertEqual(self.run_report([run], ['main-files:linux:1']), 1)

    def test_malformed_expect_is_a_usage_error(self):
        for value in ['main-files:linux', 'main-files:linux:x', 'a:b:c:1', 'main-files:linux:0']:
            with self.subTest(value=value), self.assertRaises(SystemExit) as raised, \
                    patch('sys.stderr'):
                report.main(['--expect', value, '--out', str(self.out)])
            self.assertEqual(raised.exception.code, 2)

    def test_run_record_without_required_keys_is_unreadable_but_reported(self):
        for index, content in enumerate(['{}', '[]', '{"area": "main-files", "platform": "linux"}']):
            with self.subTest(content=content):
                run = pathlib.Path(self.tmp.name) / f'r{index}'
                (run / 'mutants.out').mkdir(parents=True)
                (run / 'run.json').write_text(content)
                self.assertEqual(self.run_report([run], ['main-files:linux:1']), 1)
                self.assertIn('unreadable run', self.out.read_text())

    def test_run_record_values_are_type_checked_and_consistent(self):
        bad = [
            {'complete': 'false', 'exit_code': 4},
            {'complete': True, 'exit_code': 4},
            {'complete': False, 'exit_code': 2},
            {'area': [], 'complete': True, 'exit_code': 0},
            {'complete': True, 'exit_code': '0'},
        ]
        for index, change in enumerate(bad):
            with self.subTest(change=change):
                run = write_run(self.tmp.name, f'v{index}', 'main-files', 'linux', '0/1', {})
                meta = json.loads((run / 'run.json').read_text())
                meta.update(change)
                (run / 'run.json').write_text(json.dumps(meta))
                self.assertEqual(self.run_report([run], ['main-files:linux:1']), 1)


if __name__ == '__main__':
    unittest.main()
