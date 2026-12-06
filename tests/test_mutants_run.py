"""DE: Feste Mutationsbereiche ohne freie Argumente (#413). EN: Fixed mutation areas without free arguments."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import mutants_run as runner


class MutantsRunTests(unittest.TestCase):
    def test_every_area_lists_existing_files(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        for area, (_, _, _, files, _) in runner.AREAS.items():
            for pattern in files:
                with self.subTest(area=area, pattern=pattern):
                    self.assertTrue(list(root.glob(pattern)), f'{pattern} matches nothing')

    def test_main_crate_areas_also_run_on_windows_with_the_same_files(self):
        for name in ('main-crypto', 'main-hardening', 'main-files'):
            with self.subTest(name=name):
                linux, windows = runner.AREAS[name], runner.AREAS[name + '-windows']
                self.assertEqual((linux[0], windows[0]), ('linux', 'win32'))
                self.assertEqual(linux[3], windows[3])
                self.assertTrue(set(linux[4]) <= set(windows[4]))

    def test_command_is_fixed_per_area_and_shard(self):
        command = runner.command_for('main-crypto', '3/8', 'out')
        self.assertEqual(command[:4], ['cargo', 'mutants', '--in-place', '--no-shuffle'])
        self.assertIn('--shard', command)
        self.assertEqual(command[command.index('--shard') + 1], '3/8')
        self.assertIn('--lib', command)
        self.assertEqual(command[command.index('--lib') - 1], '-C')

    def test_invalid_areas_and_shards_never_run(self):
        for area, shard in [('sh', '0/1'), ('main-crypto', '8/8'), ('main-crypto', '-1/2'),
                            ('main-crypto', '0/0'), ('main-crypto', '1;id/2'), ('main-crypto', '01/2')]:
            with self.subTest(area=area, shard=shard), self.assertRaises(SystemExit):
                runner.command_for(area, shard, 'out')

    def test_wrong_platform_is_refused(self):
        with patch.object(runner.sys, 'argv', ['x', 'platform-windows', '0/1', 'out']), \
                patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.subprocess, 'run') as run:
            with self.assertRaises(SystemExit):
                runner.main()
            run.assert_not_called()

    def test_run_record_marks_only_known_exit_codes_complete(self):
        for code, complete in [(0, True), (2, True), (3, True), (1, False), (4, False)]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as tmp, \
                    patch.dict(os.environ, {}, clear=True), \
                    patch.object(runner.sys, 'argv', ['x', 'main-files', '0/1', tmp]), \
                    patch.object(runner.sys, 'platform', 'linux'), \
                    patch.object(runner.subprocess, 'run') as run:
                run.return_value.returncode = code
                if complete:
                    runner.main()
                else:
                    with self.assertRaises(SystemExit):
                        runner.main()
                record = json.loads((pathlib.Path(tmp) / 'run.json').read_text())
                self.assertTrue(record['platform'].startswith('linux-'))
                self.assertEqual(record['complete'], complete)
                self.assertEqual(record['exit_code'], code)

    def test_interrupted_retry_never_leaves_a_complete_record(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True), \
                patch.object(runner.sys, 'argv', ['x', 'main-files', '0/1', tmp]), \
                patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.subprocess, 'run', side_effect=KeyboardInterrupt):
            record = pathlib.Path(tmp) / 'run.json'
            record.write_text(json.dumps({'area': 'main-files', 'shard': '0/1',
                                          'platform': 'linux-x86_64', 'complete': True}))
            with self.assertRaises(KeyboardInterrupt):
                runner.main()
            self.assertFalse(json.loads(record.read_text())['complete'])


if __name__ == '__main__':
    unittest.main()
