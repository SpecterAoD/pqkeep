"""Fixed mutation areas without free arguments."""
import script_path  # noqa: F401  (makes scripts/ importable)
import json
import os
import pathlib
import re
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

    def test_every_source_file_of_the_hardening_library_is_mutated(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        covered = {path for area in ('platform-linux', 'platform-windows')
                   for pattern in runner.AREAS[area][3] for path in root.glob(pattern)}
        sources = {path for path in root.glob('crates/secretrun/src/**/*.rs')
                   if path.name != 'lib.rs' and not path.name.endswith(('_tests.rs', '_checks.rs'))}
        self.assertTrue(sources)
        self.assertEqual(sorted(str(x.relative_to(root)) for x in sources - covered), [])

    def test_the_tool_finds_every_module(self):
        # cargo-mutants does not evaluate `cfg_attr(..., path = ...)` and only warns, so the file would drop out silently.
        root = pathlib.Path(__file__).resolve().parent.parent
        sources = list(root.glob('crates/*/src/**/*.rs'))
        self.assertTrue(any('#[path = ' in path.read_text(encoding='utf-8') for path in sources))
        hidden = [str(path.relative_to(root)) for path in sources
                  if re.search(r'#\[cfg_attr\([^\]]*\bpath\s*=', path.read_text(encoding='utf-8'))]
        self.assertEqual(hidden, [])

    def test_only_the_windows_area_runs_elsewhere(self):
        self.assertEqual({name for name, area in runner.AREAS.items() if area[0] != 'linux'}, {'platform-windows'})
        self.assertEqual(runner.AREAS['platform-windows'][0], 'win32')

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
        with patch.object(runner.sys, 'argv', ['x', 'platform-linux', '0/1', 'out']), \
                patch.object(runner.sys, 'platform', 'darwin'), \
                patch.object(runner.subprocess, 'run') as run:
            with self.assertRaises(SystemExit):
                runner.main()
            run.assert_not_called()

    def test_run_record_marks_only_known_exit_codes_complete(self):
        for code, complete in [(0, True), (2, True), (3, True), (1, False), (4, False)]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as tmp, \
                    patch.dict(os.environ, {}, clear=True), \
                    patch.object(runner.sys, 'argv', ['x', 'main-hardening', '0/1', tmp]), \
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
                patch.object(runner.sys, 'argv', ['x', 'main-hardening', '0/1', tmp]), \
                patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.subprocess, 'run', side_effect=KeyboardInterrupt):
            record = pathlib.Path(tmp) / 'run.json'
            record.write_text(json.dumps({'area': 'main-hardening', 'shard': '0/1',
                                          'platform': 'linux-x86_64', 'complete': True}))
            with self.assertRaises(KeyboardInterrupt):
                runner.main()
            self.assertFalse(json.loads(record.read_text())['complete'])


    def test_root_areas_mutate_the_platform_with_root_tests(self):
        # Platform code vs. root tests (#425).
        for area, (os_name, base, tests) in runner.ROOT_TESTS.items():
            with self.subTest(area=area):
                self.assertEqual(runner.AREAS[area][0], os_name)
                self.assertEqual(runner.AREAS[area][3], runner.AREAS[base][3])
                command = runner.command_for(area, '0/2', 'out')
                for flag in ('--baseline=skip', '--timeout'):
                    self.assertIn(flag, command)
                self.assertEqual(command[-3:], ['--', '--', '--test-threads=1'])
                baseline = runner.baseline_for(area)
                self.assertEqual(baseline[:3], ['cargo', 'test', '--locked'])
                for package in ('pqkeep-cli', 'pqkeep-container', 'secretrun'):
                    self.assertIn(f'--test-package={package}', command)
                    self.assertIn(package, baseline)
                for test in tests:
                    self.assertIn(f'--test={test}', command)
                    self.assertIn(f'--test={test}', runner.baseline_for(area))
        self.assertIsNone(runner.baseline_for('main-hardening'))

    def test_process_wide_scanners_never_run_beside_other_tests(self):
        command = runner.command_for('platform-linux', '0/1', 'out')
        for _, name in runner.ci_locked_exec.EVIDENCE:
            self.assertEqual(command[command.index(name) - 1], '--skip')

    def test_library_areas_run_the_tests_of_all_packages(self):
        for area in runner.CONTAINER_AREAS:
            with self.subTest(area=area):
                command = runner.command_for(area, '0/2', 'out')
                self.assertIn('--baseline=skip', command)
                baseline = runner.baseline_for(area)
                for package in ('pqkeep-cli', 'pqkeep-container', 'pqkeep-age', 'pqkeep-openpgp'):
                    self.assertIn(f'--test-package={package}', command)
                    self.assertIn(package, baseline)
                for target in runner.AREAS[area][4]:
                    self.assertIn(target, command)
                    self.assertIn(target, baseline)

    def test_every_mutated_file_belongs_to_a_mutated_package(self):
        for area in runner.CONTAINER_AREAS:
            command = runner.command_for(area, '0/2', 'out')
            packages = {command[command.index('-p') + 1]}
            packages |= {x.split('=')[1] for x in command if x.startswith('--package=')}
            for pattern in runner.AREAS[area][3]:
                owner = pattern.split('/')[1] if pattern.startswith('crates/') else 'pqkeep-cli'
                with self.subTest(area=area, pattern=pattern):
                    self.assertIn(owner, packages)

    def test_red_baseline_refuses_the_run_and_leaves_it_incomplete(self):
        # Without a baseline an already red test would "catch" every mutant.
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True), \
                patch.object(runner.sys, 'argv', ['x', 'platform-linux-root', '0/1', tmp]), \
                patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.subprocess, 'run') as run:
            run.return_value.returncode = 101
            with self.assertRaises(SystemExit):
                runner.main()
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args[0][0], runner.baseline_for('platform-linux-root'))
            record = json.loads((pathlib.Path(tmp) / 'run.json').read_text())
            self.assertFalse(record['complete'])

if __name__ == '__main__':
    unittest.main()
