"""DE/EN: Schema-v2-, Generator- und Expected-Failure-Grenzfälle."""

import copy
import subprocess
import unittest
from unittest.mock import patch

import script_path  # noqa: F401
import check_attack_matrix as checker
import evidence_matrix
import run_expected_failures as runner


class EvidenceMatrixTests(unittest.TestCase):
    def setUp(self):
        self.matrix = checker.load(checker.ROOT / 'docs/en/security/attack-matrix.json')
        self.baseline = checker.load(checker.ROOT / 'docs/en/security/attack-baseline.json')

    def validate(self):
        return checker.validate(checker.ROOT, self.matrix, self.baseline)

    def test_covered_requires_can_fail_evidence(self):
        item = self.matrix['cases'][0]
        item['coverage_status'] = 'covered'
        item['gap'] = item['next_evidence'] = None
        with self.assertRaises(ValueError):
            self.validate()

    def test_claim_requires_source(self):
        item = copy.deepcopy(self.matrix['cases'][0])
        item.update(id='QA1-CLAIM-999', kind='claim', claim_sources=[],
                    evidence_refs=[], coverage_status='partial', gap={'de': 'Fehlt', 'en': 'Missing'},
                    next_evidence={'de': 'Prüfen', 'en': 'Check'})
        self.matrix['cases'].append(item)
        with self.assertRaises(ValueError):
            self.validate()
        item['claim_sources'] = [{'type': 'issue', 'ref': '#405'}]
        self.validate()
        item['claim_sources'][0]['extra'] = 'typo'
        with self.assertRaises(ValueError):
            self.validate()

    def test_claim_source_types_and_unsafe_document(self):
        item = copy.deepcopy(self.matrix['cases'][0])
        item.update(id='QA1-CLAIM-999', kind='claim', evidence_refs=[],
                    claim_sources=[{'type': 'doc', 'ref': 'docs/en/reference/SPEC.md#security'}])
        self.matrix['cases'].append(item)
        self.validate()
        for source in ({'type': 'doc', 'ref': 'docs/en/reference/SPEC.md:L522'},
                       {'type': 'advisory', 'ref': 'GHSA-9vh5-2vch-2r68'}):
            item['claim_sources'] = [source]
            self.validate()
        for source in ({'type': 'doc', 'ref': '../SPEC.md#security'},
                       {'type': 'issue', 'ref': '#0'},
                       {'type': 'advisory', 'ref': 'invalid'}):
            item['claim_sources'] = [source]
            with self.assertRaises(ValueError):
                self.validate()

    def test_finding_requires_expected_failure_and_message(self):
        item = copy.deepcopy(self.matrix['cases'][0])
        item.update(id='QA1-FIND-001', kind='finding', evidence_refs=[], coverage_status='partial',
                    gap={'de': 'Offen', 'en': 'Open'}, next_evidence={'de': 'Fix', 'en': 'Fix'})
        self.matrix['cases'].append(item)
        with self.assertRaises(ValueError):
            self.validate()
        ref = item['test_refs'][0]
        ref.update(stage='expected-failure', expected_message='known bug')
        self.validate()
        del ref['expected_message']
        with self.assertRaises(ValueError):
            self.validate()
        ref['expected_message'] = 'known bug'
        item['issues'] = []
        with self.assertRaises(ValueError):
            self.validate()

    def test_retired_finding_needs_no_expected_failure(self):
        item = copy.deepcopy(self.matrix['cases'][0])
        item.update(id='QA1-FIND-001', kind='finding', retired=True, evidence_refs=[],
                    coverage_status='partial', gap={'de': 'Behoben', 'en': 'Fixed'},
                    next_evidence={'de': 'Archiviert', 'en': 'Archived'})
        self.matrix['cases'].append(item)
        self.validate()
        item['test_refs'][0]['stage'] = 'expected-failure'
        item['test_refs'][0]['expected_message'] = 'known bug'
        with self.assertRaises(ValueError):
            self.validate()

    def test_finding_rejects_unsupported_windows_arm64(self):
        item = copy.deepcopy(self.matrix['cases'][0])
        item.update(id='QA1-FIND-001', kind='finding', evidence_refs=[], coverage_status='partial',
                    platforms=['windows-arm64'], gap={'de': 'Offen', 'en': 'Open'},
                    next_evidence={'de': 'Fix', 'en': 'Fix'})
        item['test_refs'][0].update(stage='expected-failure', expected_message='known bug')
        self.matrix['cases'].append(item)
        with self.assertRaises(ValueError):
            self.validate()

    def test_generator_is_deterministic_and_check_detects_stale(self):
        one = evidence_matrix.render(self.matrix, 'en')
        self.assertEqual(one, evidence_matrix.render(self.matrix, 'en'))
        # DE/EN: Leerfall an einer Kopie nur mit Angriffsfällen, unabhängig von echten Einträgen /
        # empty case on a copy with attack cases only, independent of real entries.
        attacks = copy.deepcopy(self.matrix)
        attacks['cases'] = [c for c in attacks['cases'] if c['kind'] == 'attack']
        self.assertIn('No claims or findings', evidence_matrix.render(attacks, 'en'))
        with self.assertRaises(ValueError):
            evidence_matrix.verify('stale', one)
        evidence_matrix.verify(one, one)

    def test_generator_renders_claim_source_and_status(self):
        item = copy.deepcopy(self.matrix['cases'][0])
        item.update(id='QA1-CLAIM-999', kind='claim', claim_sources=[{'type': 'issue', 'ref': '#405'}])
        self.matrix['cases'].append(item)
        rendered = evidence_matrix.render(self.matrix, 'en')
        self.assertIn('QA1-CLAIM-999', rendered)
        self.assertIn('issue: #405', rendered)
        self.assertIn('tests/crypto_tamper.rs::every_ciphertext_and_tag_byte', rendered)

    def test_generator_shows_active_and_retired_findings_in_both_languages(self):
        active = copy.deepcopy(self.matrix['cases'][0])
        active.update(id='QA1-FIND-001', kind='finding', retired=False, replacement=None)
        retired = copy.deepcopy(active)
        retired.update(id='QA1-FIND-002', retired=True, replacement='QA1-FIND-001')
        self.matrix['cases'].extend((active, retired))
        for language, lifecycle, inactive in (('en', 'active', 'retired'),
                                               ('de', 'aktiv', 'stillgelegt')):
            with self.subTest(language=language):
                rendered = evidence_matrix.render(self.matrix, language)
                self.assertIn(f'| QA1-FIND-001 | finding |', rendered)
                self.assertIn(f'| {lifecycle} | — |', rendered)
                self.assertIn(f'| {inactive} | QA1-FIND-001 |', rendered)

    def test_runner_rejects_success_missing_and_wrong_failure(self):
        case = {'id': 'QA1-FIND-001', 'kind': 'finding', 'retired': False, 'platforms': ['linux-x86_64'],
                'test_refs': [{'path': 'tests/bug.rs', 'symbol': 'repro', 'kind': 'rust-integration',
                               'stage': 'expected-failure', 'expected_message': 'known bug'}]}
        for output in ('running 1 test\ntest repro ... ok\n', 'running 0 tests\n',
                       'running 1 test\ntest repro ... FAILED\nother error\n'):
            with self.subTest(output=output), patch.object(runner.subprocess, 'run',
                    return_value=subprocess.CompletedProcess([], 0 if 'ok' in output else 101,
                                                              stdout=output, stderr='')):
                with self.assertRaises(ValueError):
                    runner.run_case(case, case['test_refs'][0], checker.ROOT)
        output = ('running 1 test\ntest repro ... FAILED\n\nfailures:\n\n'
                  "---- repro stdout ----\nthread 'repro' panicked at tests/bug.rs:1:1:\n"
                  'known bug\n\nfailures:\n    repro\n\n'
                  'test result: FAILED. 0 passed; 1 failed\n')
        with patch.object(runner.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 101, stdout=output, stderr='')):
            runner.run_case(case, case['test_refs'][0], checker.ROOT)

    def test_runner_rejects_message_outside_selected_failure(self):
        case = {'id': 'QA1-FIND-001'}
        ref = {'path': 'tests/bug.rs', 'symbol': 'repro', 'expected_message': 'known bug'}
        output = ('known bug in compiler warning\nrunning 1 test\ntest repro ... FAILED\n\n'
                  'failures:\n\n---- repro stdout ----\nother error\n\nfailures:\n'
                  '    repro\n\ntest result: FAILED. 0 passed; 1 failed\n')
        with patch.object(runner.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 101, stdout=output, stderr='')):
            with self.assertRaises(ValueError):
                runner.run_case(case, ref, checker.ROOT)

    def test_runner_accepts_failures_text_inside_selected_test(self):
        case = {'id': 'QA1-FIND-001'}
        ref = {'path': 'tests/bug.rs', 'symbol': 'repro', 'expected_message': 'known bug'}
        output = ('running 1 test\ntest repro ... FAILED\n\nfailures:\n\n'
                  "---- repro stdout ----\nfailures: preparing fixture\nthread 'repro' "
                  'panicked at tests/bug.rs:1:1:\nknown bug\n\n'
                  'failures:\n    repro\n\ntest result: FAILED. 0 passed; 1 failed\n')
        with patch.object(runner.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 101, stdout=output, stderr='')):
            runner.run_case(case, ref, checker.ROOT)

    def test_runner_rejects_printed_message_before_unrelated_panic(self):
        case = {'id': 'QA1-FIND-001'}
        ref = {'path': 'tests/bug.rs', 'symbol': 'repro', 'expected_message': 'known bug'}
        output = ('running 1 test\ntest repro ... FAILED\n\nfailures:\n\n'
                  "---- repro stdout ----\nknown bug\nthread 'repro' panicked at "
                  'tests/bug.rs:1:1:\nsetup failed\n\nfailures:\n    repro\n\n'
                  'test result: FAILED. 0 passed; 1 failed\n')
        with patch.object(runner.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 101, stdout=output, stderr='')):
            with self.assertRaises(ValueError):
                runner.run_case(case, ref, checker.ROOT)

    def test_runner_rejects_cleanup_message_after_unrelated_panic(self):
        case = {'id': 'QA1-FIND-001'}
        ref = {'path': 'tests/bug.rs', 'symbol': 'repro', 'expected_message': 'known bug'}
        output = ('running 1 test\ntest repro ... FAILED\n\nfailures:\n\n'
                  "---- repro stdout ----\nthread 'repro' (22) panicked at "
                  'tests/bug.rs:1:1:\nsetup failed\n'
                  'note: run with RUST_BACKTRACE=1 to display a backtrace\n'
                  'known bug from Drop\n\nfailures:\n    repro\n\n'
                  'test result: FAILED. 0 passed; 1 failed\n')
        with patch.object(runner.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 101, stdout=output, stderr='')):
            with self.assertRaises(ValueError):
                runner.run_case(case, ref, checker.ROOT)

    def test_runner_accepts_multiline_panic_with_error_detail(self):
        case = {'id': 'QA1-FIND-001'}
        ref = {'path': 'tests/bug.rs', 'symbol': 'repro', 'expected_message': 'known bug'}
        output = ('running 1 test\ntest repro ... FAILED\n\nfailures:\n\n'
                  "---- repro stdout ----\nthread 'repro' (22) panicked at "
                  'tests/bug.rs:1:1:\nknown bug\nError: secondary detail\n\n'
                  'failures:\n    repro\n\ntest result: FAILED. 0 passed; 1 failed\n')
        with patch.object(runner.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 101, stdout=output, stderr='')):
            runner.run_case(case, ref, checker.ROOT)

    def test_runner_accepts_expected_returned_error(self):
        case = {'id': 'QA1-FIND-001'}
        ref = {'path': 'tests/bug.rs', 'symbol': 'repro', 'expected_message': 'known bug'}
        output = ('running 1 test\ntest repro ... FAILED\n\nfailures:\n\n'
                  '---- repro stdout ----\nError: "known bug"\n\n'
                  'failures:\n    repro\n\ntest result: FAILED. 0 passed; 1 failed\n')
        with patch.object(runner.subprocess, 'run',
                          return_value=subprocess.CompletedProcess([], 101, stdout=output, stderr='')):
            runner.run_case(case, ref, checker.ROOT)

    def test_runner_skips_retired_findings(self):
        case = {'id': 'QA1-FIND-001', 'kind': 'finding', 'retired': True,
                'platforms': ['linux-x86_64'], 'features': ['default'], 'test_refs': []}
        with patch.object(runner, 'load', side_effect=[{'cases': [case]}, {}]), \
                patch.object(runner, 'validate'), patch.object(runner, 'current_platform',
                return_value='linux-x86_64'), patch.object(runner, 'run_case') as run, \
                patch('sys.argv', ['run_expected_failures.py']):
            runner.main()
        run.assert_not_called()

    def test_runner_uses_each_declared_feature_profile(self):
        case = {'id': 'QA1-FIND-001', 'kind': 'finding', 'retired': False, 'platforms': ['linux-x86_64'],
                'features': ['default', 'no-default', 'api'],
                'test_refs': [{'path': 'tests/bug.rs', 'symbol': 'repro', 'kind': 'rust-integration',
                               'stage': 'expected-failure', 'expected_message': 'known bug'}]}
        output = ('running 1 test\ntest repro ... FAILED\n\nfailures:\n\n'
                  "---- repro stdout ----\nthread 'repro' panicked at tests/bug.rs:1:1:\n"
                  'known bug\n\nfailures:\n    repro\n\n'
                  'test result: FAILED. 0 passed; 1 failed\n')
        result = subprocess.CompletedProcess([], 101, stdout=output, stderr='')
        with patch.object(runner, 'load', side_effect=[{'cases': [case]}, {}]), \
                patch.object(runner, 'validate'), patch.object(runner, 'current_platform',
                return_value='linux-x86_64'), patch.object(runner, 'run_case') as run, \
                patch('sys.argv', ['run_expected_failures.py']):
            runner.main()
        self.assertEqual(['default', 'no-default', 'api'], [call.args[3] for call in run.call_args_list])
        with patch.object(runner.subprocess, 'run', return_value=result) as cargo:
            for profile in case['features']:
                runner.run_case(case, case['test_refs'][0], checker.ROOT, profile)
                command = cargo.call_args.args[0]
                self.assertEqual(runner.FEATURE_FLAGS[profile], command[3:3 + len(runner.FEATURE_FLAGS[profile])])


if __name__ == '__main__':
    unittest.main()
