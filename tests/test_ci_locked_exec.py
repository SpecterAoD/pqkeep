"""DE: Keine lokale Rechteerhöhung, begrenzter CI-Aufruf. EN: Scoped CI elevation tests."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import os
import unittest
from unittest.mock import patch

import ci_locked_exec as runner


class LockedRunnerTests(unittest.TestCase):
    def test_every_skipped_residue_case_has_a_serial_profile_in_both_modes(self):
        cases = ('secret_stack', 'secret_heap', 'memory_residue',
                 'memory_residue_aead_stack')
        for case in cases:
            profile = 'test-' + case.replace('_', '-')
            for name in (profile, 'test-no-api-' + case.replace('_', '-')):
                with self.subTest(name=name):
                    command = runner.command_for(name)
                    self.assertIn(case, command)
                    self.assertEqual(command[-1], '--test-threads=1')
                    if case in ('secret_stack', 'secret_heap'):
                        self.assertEqual(command[-2], '--exact')
                    else:
                        self.assertEqual(command[-2], '--')

    def test_heap_regression_profile_is_fixed(self):
        self.assertEqual(runner.command_for('test-secret-heap'),
                         ['cargo', 'test', '--locked', '--test', 'secret_heap',
                          'copies_stay_in_the_locked_region_and_are_gone_afterwards',
                          '--', '--exact', '--test-threads=1'])

    def test_allocator_profiles_are_fixed(self):
        self.assertEqual(runner.command_for('test-no-api'),
                         ['cargo', 'test', '--locked', '--no-default-features',
                          '--features', 'secret-alloc', *runner.RESIDUE_SKIP])
        self.assertEqual(runner.command_for('test-no-alloc'),
                         ['cargo', 'test', '--locked', '--no-default-features', '--lib',
                          'allocator_tests'])

    def test_stack_regression_profile_is_fixed_and_local_unprivileged(self):
        command = ['cargo', 'test', '--locked', '--test', 'secret_stack',
                   'no_key_copy_stays_on_the_callers_stack',
                   '--', '--exact', '--test-threads=1']
        self.assertEqual(runner.command_for('test-secret-stack'), command)
        with patch.dict(os.environ, {}, clear=True), patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.sys, 'argv', ['runner', 'test-secret-stack']), \
                patch.object(runner.subprocess, 'run') as privileged, \
                patch.object(runner.os, 'execvp') as execute:
            runner.main()
            privileged.assert_not_called()
            execute.assert_called_once_with('cargo', command)

    def test_local_never_invokes_sudo(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.sys, 'argv', ['runner', 'test']), \
                patch.object(runner.subprocess, 'run') as privileged, \
                patch.object(runner.os, 'execvp') as execute:
            runner.main()
            privileged.assert_not_called()
            execute.assert_called_once_with('cargo', ['cargo', 'test', '--locked',
                                                      *runner.RESIDUE_SKIP])

    def test_linux_ci_changes_only_own_limit(self):
        import resource
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}, clear=True), \
                patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.sys, 'argv', ['runner', 'test']), \
                patch.object(runner.os, 'geteuid', return_value=1000), \
                patch.object(runner.os, 'getpid', return_value=123), \
                patch.object(resource, 'getrlimit', return_value=(runner.BUDGET, runner.BUDGET)), \
                patch.object(runner.subprocess, 'run') as privileged, \
                patch.object(runner.os, 'execvp') as execute:
            runner.main()
            privileged.assert_called_once_with([
                'sudo', '-n', 'prlimit', '--pid', '123',
                '--memlock=2147483648:2147483648',
            ], check=True)
            execute.assert_called_once_with('cargo', ['cargo', 'test', '--locked',
                                                      *runner.RESIDUE_SKIP])

    def test_windows_waits_and_propagates_failure_without_sudo(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}, clear=True), \
                patch.object(runner.sys, 'platform', 'win32'), \
                patch.object(runner.sys, 'argv', ['runner', 'test']), \
                patch.object(runner.subprocess, 'run') as execute, \
                patch.object(runner.os, 'execvp') as replace:
            execute.return_value.returncode = 7
            with self.assertRaises(SystemExit) as raised:
                runner.main()
            self.assertEqual(raised.exception.code, 7)
            execute.assert_called_once_with(['cargo', 'test', '--locked',
                                             *runner.RESIDUE_SKIP], check=False)
            replace.assert_not_called()

    def test_unknown_profiles_and_extra_arguments_never_execute(self):
        for arguments in [['runner', 'sh'], ['runner', 'test;whoami'],
                          ['runner', 'smoke-../../file'], ['runner', 'test', '--help']]:
            with self.subTest(arguments=arguments), \
                    patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}, clear=True), \
                    patch.object(runner.sys, 'argv', arguments), \
                    patch.object(runner.subprocess, 'run') as privilege, \
                    patch.object(runner.os, 'execvp') as execute:
                with self.assertRaises(SystemExit):
                    runner.main()
                privilege.assert_not_called()
                execute.assert_not_called()

    def test_fixed_fuzz_budget_and_toolchain(self):
        with patch.dict(os.environ, {'NIGHTLY': runner.NIGHTLY,
                                    'GITHUB_EVENT_NAME': 'pull_request'}, clear=True):
            command = runner.command_for('fuzz-stream_tamper')
            self.assertIn('-max_total_time=60', command)
            self.assertIn('-max_len=270000', command)
            self.assertIn('+' + runner.NIGHTLY, command)
        with patch.dict(os.environ, {'NIGHTLY': 'unexpected'}, clear=True):
            with self.assertRaises(SystemExit):
                runner.command_for('fuzz-stream_tamper')

    def test_root_ci_never_runs_sudo_or_tests(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}, clear=True), \
                patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.sys, 'argv', ['runner', 'test']), \
                patch.object(runner.os, 'geteuid', return_value=0), \
                patch.object(runner.subprocess, 'run') as privilege, \
                patch.object(runner.os, 'execvp') as execute:
            with self.assertRaises(SystemExit):
                runner.main()
            privilege.assert_not_called()
            execute.assert_not_called()


if __name__ == '__main__':
    unittest.main()
