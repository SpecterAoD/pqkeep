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

    def test_old_kernel_profile_requires_named_refusal(self):
        self.assertEqual(runner.command_for('test-old-kernel-lib'),
                         ['cargo', 'test', '--locked', '--lib'])
        self.assertEqual(runner.command_for('test-old-kernel-refusal'),
                         ['cargo', 'test', '--locked', '--test', 'landlock_fail_closed',
                          'incomplete_landlock_abi_refuses_key_generation', '--',
                          '--exact', '--ignored', '--test-threads=1'])
        self.assertEqual(runner.evidence_for('test-old-kernel-refusal'),
                         'incomplete_landlock_abi_refuses_key_generation')
        with self.assertRaises(SystemExit):
            run_profile('test-old-kernel-refusal', ['running 0 tests\n'])

    def test_old_kernel_monitoring_keeps_fake_provider_cases(self):
        self.assertEqual(runner.command_for('monitoring-fake'),
                         [runner.sys.executable, 'tests/test_backup_monitoring.py',
                          'MonitoringTests', '-v'])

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
        ok = ['test no_key_copy_stays_on_the_callers_stack ... ok\n']
        with patch.dict(os.environ, {}, clear=True), patch.object(runner.sys, 'platform', 'linux'), \
                patch.object(runner.sys, 'argv', ['runner', 'test-secret-stack']), \
                patch.object(runner.subprocess, 'run') as privileged, \
                patch.object(runner.subprocess, 'Popen', return_value=FakeProcess(ok)) as start, \
                patch.object(runner.os, 'execvp') as execute, patch.object(runner.sys, 'stdout'):
            runner.main()
            privileged.assert_not_called()
            execute.assert_not_called()
            self.assertEqual(start.call_args.args[0], command)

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


class FakeProcess:
    """DE/EN: Ersatz für `subprocess.Popen` mit fester Ausgabe / Popen stand-in with fixed output."""

    def __init__(self, lines, code=0):
        self.stdout = iter(lines)
        self.code = code

    def wait(self):
        return self.code


def run_profile(profile, lines, code=0):
    """DE/EN: Führt ein Profil lokal mit fester Testausgabe aus / runs a profile with fixed output."""
    with patch.dict(os.environ, {}, clear=True), patch.object(runner.sys, 'platform', 'linux'), \
            patch.object(runner.sys, 'argv', ['runner', profile]), \
            patch.object(runner.subprocess, 'Popen', return_value=FakeProcess(lines, code)) as start, \
            patch.object(runner.os, 'execvp') as replace, \
            patch.object(runner.sys, 'stdout'):
        runner.main()
    return start, replace


class EvidenceProfileTests(unittest.TestCase):
    """DE: Belegprofile scheitern, wenn ihr benannter Test nicht lief (SPEC 8a Regel 7).
    EN: Evidence profiles fail when their named test did not run (SPEC 8a rule 7)."""

    def test_zero_tests_run_is_a_failure(self):
        lines = ['running 0 tests\n', 'test result: ok. 0 passed; 0 failed\n']
        with self.assertRaises(SystemExit) as raised:
            run_profile('test-secret-stack', lines)
        self.assertIn('no_key_copy_stays_on_the_callers_stack', str(raised.exception.code))

    def test_other_test_passing_is_not_evidence(self):
        lines = ['test overflow_ends_abruptly_in_a_child_process ... ok\n']
        with self.assertRaises(SystemExit):
            run_profile('test-no-api-memory-residue', lines)

    def test_named_test_passing_is_accepted_with_or_without_module_path(self):
        cases = {
            'test-memory-residue': 'test no_secret_outside_locked_memory ... ok\r\n',
            'test-no-api-secret-heap':
                'test copies_stay_in_the_locked_region_and_are_gone_afterwards ... ok\n',
            'test-memory-residue-aead-stack':
                'test tests::aead_leaves_no_key_or_plaintext_outside_locked_memory ... ok\n',
        }
        for profile, line in cases.items():
            with self.subTest(profile=profile):
                start, replace = run_profile(profile, ['running 1 test\n', line])
                start.assert_called_once()
                replace.assert_not_called()

    def test_failing_command_keeps_its_exit_code(self):
        lines = ['test no_key_copy_stays_on_the_callers_stack ... FAILED\n']
        with self.assertRaises(SystemExit) as raised:
            run_profile('test-secret-stack', lines, code=101)
        self.assertEqual(raised.exception.code, 101)

    def test_full_suites_skip_exactly_the_evidence_tests(self):
        names = [name for _, name in runner.EVIDENCE]
        skipped = [runner.RESIDUE_SKIP[i + 1] for i, arg in enumerate(runner.RESIDUE_SKIP)
                   if arg == '--skip']
        self.assertEqual(sorted(skipped), sorted(names))
        self.assertEqual(len(names), 4)


if __name__ == '__main__':
    unittest.main()
