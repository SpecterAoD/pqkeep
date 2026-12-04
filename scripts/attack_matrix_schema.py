"""DE/EN: Offline matrix case and reference validation."""

import json
from pathlib import PurePosixPath
import re

STATUSES = {'covered', 'partial', 'missing', 'manual', 'not-applicable'}
PLATFORMS = {'linux-x86_64', 'linux-arm64', 'windows-x86_64', 'windows-arm64'}
CASE_KEYS = set('id category component_paths scenario expected_behavior boundary implementation_state '
                'coverage_status automation platforms features preconditions test_refs ci_refs priority '
                'issues v2_ids evidence_refs gap next_evidence retired replacement kind can_fail_evidence'.split())
REF_KEYS = {'path', 'symbol', 'kind', 'stage'}
KINDS = {'rust-integration', 'rust-unit', 'doctest', 'python', 'fuzz', 'manual'}
CASE_KINDS = {'attack', 'claim', 'finding'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def shape(value, keys):
    require(isinstance(value, dict) and set(value) == keys, 'Felder / fields: ' + ', '.join(sorted(keys)))


def nonempty(value):
    require(isinstance(value, str) and bool(value.strip()), 'Text fehlt / missing text')


def bilingual(value):
    shape(value, {'de', 'en'})
    for text in value.values():
        nonempty(text)


def selection(value, choices):
    require(isinstance(value, str) and value in choices, 'Ungültiger Wert / invalid value')


def sequence(value, minimum=0):
    require(isinstance(value, list) and len(value) >= minimum, 'Liste fehlt / missing list')


def strings(value, minimum=0):
    sequence(value, minimum)
    for item in value:
        nonempty(item)
    require(len(set(value)) == len(value), 'Doppelte Werte / duplicate values')


def version(value):
    require(isinstance(value, str) and re.fullmatch(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)', value),
            'Ungültige Version / invalid version')


def sha(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{40}', value), 'Commit-SHA / commit SHA')


def safe_path(root, value, existing=True):
    nonempty(value)
    relative = PurePosixPath(value)
    require(not relative.is_absolute() and not any(x in value for x in ('\\', ':'))
            and '..' not in relative.parts and value == relative.as_posix() and value != '.',
            'Unsicherer Pfad / unsafe path')
    resolved = (root / value).resolve()
    require(resolved.is_relative_to(root.resolve()), 'Pfad außerhalb / path escapes root')
    if existing:
        require(resolved.is_file(), 'Datei fehlt / missing file: ' + value)
    return resolved


def unique(items):
    sequence(items)
    ids = []
    for item in items:
        require(isinstance(item, dict), 'Objekt fehlt / missing object')
        nonempty(item.get('id'))
        ids.append(item['id'])
    require(len(ids) == len(set(ids)), 'Doppelte ID / duplicate ID')
    return {item['id']: item for item in items}


def reference(root, ref):
    keys = REF_KEYS | ({'expected_message'} if ref.get('stage') == 'expected-failure' else set())
    shape(ref, keys)
    selection(ref['kind'], KINDS)
    selection(ref['stage'], {'existing', 'planned', 'expected-failure'})
    nonempty(ref['symbol'])
    if ref['stage'] == 'expected-failure':
        require(ref['kind'] == 'rust-integration' and ref['path'].startswith('tests/')
                and len(PurePosixPath(ref['path']).parts) == 2 and ref['path'].endswith('.rs'),
                'Expected-failure braucht Cargo-Integrationstest / requires Cargo integration test')
        nonempty(ref['expected_message'])
    path = safe_path(root, ref['path'], ref['stage'] != 'planned')
    if ref['stage'] == 'planned' or ref['kind'] == 'manual':
        return
    text = path.read_text(encoding='utf-8')
    # DE: Nur Symbol-Präsenz, kein Rust-/Python-Parser. EN: Symbol presence, not a language parser.
    symbol = re.escape(ref['symbol'].split('::')[-1])
    if ref['kind'] == 'fuzz':
        found = ref['symbol'] == 'fuzz_target!' and 'fuzz_target!(' in text
    elif ref['kind'] == 'doctest':
        found = re.search(r'\bstruct\s+' + symbol + r'\b', text) and '```compile_fail' in text
    else:
        keyword = 'def' if ref['kind'] == 'python' else 'fn'
        found = re.search(r'\b' + keyword + r'\s+' + symbol + r'\s*\(', text)
    require(found, 'Testsymbol fehlt / missing test symbol: ' + ref['path'] + '::' + ref['symbol'])


def ci_reference(root, ref):
    shape(ref, {'workflow', 'job', 'matrix_filter', 'gate', 'stage'})
    selection(ref['stage'], {'existing', 'planned'})
    selection(ref['gate'], {'optional', 'required-except-arm64', 'none'})
    nonempty(ref['job'])
    strings(ref['matrix_filter'], 1)
    path = safe_path(root, ref['workflow'], ref['stage'] == 'existing')
    require(ref['workflow'].startswith('.github/workflows/') and path.suffix in {'.yml', '.yaml'},
            'Workflow-Pfad / workflow path')
    if ref['stage'] == 'planned':
        return
    text = path.read_text(encoding='utf-8')
    # DE: Bekannte Repo-Form, kein allgemeiner YAML-Parser. EN: Known repository form, not YAML parsing.
    match = re.search(r'^  ' + re.escape(ref['job']) + r':\s*\n(.*?)(?=^  [\w-]+:|\Z)', text, re.M | re.S)
    require(match, 'CI-Job fehlt / missing CI job')
    for runner in ref['matrix_filter']:
        require(runner in match[1], 'CI-Matrix fehlt / missing CI matrix value')


def case_proofs(root, item):
    expected_failures = [ref for ref in item['test_refs'] if ref['stage'] == 'expected-failure']
    require(bool(expected_failures) == (item['kind'] == 'finding' and not item['retired']),
            'Expected-failure nur für aktive Findings / expected-failure only for active findings')
    if item['kind'] == 'claim':
        sequence(item['claim_sources'], 1)
        for source in item['claim_sources']:
            claim_source(root, source)
    sequence(item['can_fail_evidence'])
    for proof in item['can_fail_evidence']:
        shape(proof, {'type', 'ref', 'run'})
        selection(proof['type'], {'mutation', 'negative-control'})
        nonempty(proof['ref'])
        nonempty(proof['run'])


def case(root, item):
    selection(item.get('kind'), CASE_KINDS)
    shape(item, CASE_KEYS | ({'claim_sources'} if item['kind'] == 'claim' else set()))
    category = 'CRY|FMT|FS|MEM|ISO|REC|API|PLT' if item['kind'] == 'attack' else ('CLAIM' if item['kind'] == 'claim' else 'FIND')
    require(re.fullmatch(r'QA1-(' + category + r')-\d{3}', item['id']), 'Fall-ID / case ID')
    nonempty(item['category'])
    strings(item['component_paths'], 1)
    for path in item['component_paths']:
        safe_path(root, path)
    for field in ('scenario', 'expected_behavior', 'boundary', 'preconditions'):
        bilingual(item[field])
    selection(item['implementation_state'], {'implemented', 'documented-only', 'not-implemented', 'not-applicable'})
    selection(item['coverage_status'], STATUSES)
    selection(item['automation'], {'automated', 'automatable', 'manual', 'not-applicable'})
    strings(item['platforms'], 1)
    require(set(item['platforms']) <= PLATFORMS, 'Plattform / platform')
    if item['kind'] == 'finding':
        require('windows-arm64' not in item['platforms'],
                'Windows ARM64 nicht unterstützt / Windows ARM64 is unsupported')
    strings(item['features'], 1)
    require(set(item['features']) <= {'default', 'no-default', 'api'}, 'Features / features')
    for field, check in [('test_refs', reference), ('ci_refs', ci_reference)]:
        sequence(item[field])
        require(len({json.dumps(r, sort_keys=True) for r in item[field]}) == len(item[field]), 'Doppelter Verweis / duplicate reference')
        for ref in item[field]:
            check(root, ref)
    case_proofs(root, item)
    if item['coverage_status'] == 'covered':
        require(item['kind'] != 'finding', 'Offener Fund nicht covered / open finding cannot be covered')
        require(item['automation'] == 'automated' and any(r['stage'] == 'existing' and r['kind'] != 'manual'
                for r in item['test_refs']), 'Covered ohne Test / covered without test')
        require(bool(item['can_fail_evidence']), 'Covered ohne Kann-scheitern-Beleg / covered without can-fail evidence')
        require(item['gap'] is None and item['next_evidence'] is None, 'Covered mit Lücke / covered with gap')
    else:
        bilingual(item['gap'])
        bilingual(item['next_evidence'])
    selection(item['priority'], {'P1', 'P2', 'P3'})
    sequence(item['issues'], 1)
    require(all(type(n) is int and n > 0 for n in item['issues']), 'Issue / issue')
    strings(item['v2_ids'])
    v2 = (root / 'docs/en/reference/V2_TESTS.md').read_text(encoding='utf-8')
    for ident in item['v2_ids']:
        require(re.search(r'^\| ' + re.escape(ident) + r' \|', v2, re.M), 'v2-ID fehlt / missing v2 ID')
    strings(item['evidence_refs'])
    require(type(item['retired']) is bool, 'Stilllegung / retirement')
    require(item['replacement'] is None or isinstance(item['replacement'], str), 'Ersatz / replacement')


def claim_source(root, source):
    shape(source, {'type', 'ref'})
    selection(source['type'], {'doc', 'issue', 'advisory'})
    nonempty(source['ref'])
    if source['type'] == 'doc':
        path, marker, anchor = source['ref'].partition('#')
        if not marker:
            path, marker, anchor = source['ref'].rpartition(':')
            require(bool(re.fullmatch(r'L?[1-9]\d*', anchor)), 'Dokument-Zeile / document line')
        require(path.startswith('docs/') and bool(marker) and bool(anchor),
                'Dokumentquelle mit Anker/Zeile / document source with anchor/line')
        safe_path(root, path)
    elif source['type'] == 'issue':
        require(re.fullmatch(r'#[1-9]\d*', source['ref']), 'Issue-Quelle / issue source')
    else:
        require(re.fullmatch(r'GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}', source['ref']),
                'Advisory-Quelle / advisory source')
