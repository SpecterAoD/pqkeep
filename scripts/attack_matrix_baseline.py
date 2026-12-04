"""DE/EN: Historical execution-record validation."""

from datetime import datetime

from attack_matrix_schema import (PLATFORMS, bilingual, nonempty, reference, require, selection,
                                  sequence, sha, shape)

EVIDENCE_KEYS = set('id source_commit observed_utc origin result run_id job_id attempt url platform '
                    'runner features environment scope limits'.split())


def evidence(root, item, cases):
    shape(item, EVIDENCE_KEYS)
    sha(item['source_commit'])
    nonempty(item['observed_utc'])
    require(item['observed_utc'].endswith('Z'), 'UTC-Zeit / UTC timestamp')
    datetime.fromisoformat(item['observed_utc'].replace('Z', '+00:00'))
    selection(item['origin'], {'local', 'ci'})
    selection(item['result'], {'passed', 'failed', 'skipped', 'not-run', 'unknown'})
    selection(item['platform'], PLATFORMS)
    selection(item['features'], {'default', 'no-default', 'api'})
    nonempty(item['runner'])
    shape(item['environment'], {'kernel', 'page_size', 'toolchain'})
    for key in ('kernel', 'toolchain'):
        nonempty(item['environment'][key])
    page = item['environment']['page_size']
    require(page == 'unknown' or type(page) is int and page > 0, 'Seitengröße / page size')
    if item['origin'] == 'ci':
        for field in ('run_id', 'job_id', 'attempt'):
            require(type(item[field]) is int and item[field] > 0, 'CI-Identität / CI identity')
        expected = f"https://github.com/SpecterAoD/pqkeep/actions/runs/{item['run_id']}/job/{item['job_id']}"
        require(item['url'] == expected, 'CI-URL / CI URL')
    else:
        require(all(item[k] is None for k in ('run_id', 'job_id', 'attempt', 'url')), 'Lokaler Lauf / local run')
    bilingual(item['limits'])
    sequence(item['scope'], 1)
    seen = set()
    for scope in item['scope']:
        shape(scope, {'case_id', 'test_refs'})
        require(scope['case_id'] in cases and scope['case_id'] not in seen, 'Nachweis-Fall / evidence case')
        seen.add(scope['case_id'])
        target = cases[scope['case_id']]
        require(item['platform'] in target['platforms'] and item['id'] in target['evidence_refs'], 'Nachweis-Zuordnung / evidence mapping')
        require(('no-default' in target['features']) if item['features'] == 'no-default'
                else bool({'api', 'default'} & set(target['features'])), 'Feature-Zuordnung / feature mapping')
        sequence(scope['test_refs'], 1)
        for ref in scope['test_refs']:
            require(ref in target['test_refs'], 'Fremder Test / unrelated test')
            reference(root, ref)
            if item['result'] == 'passed':
                require(ref['stage'] == 'existing' and ref['kind'] != 'manual'
                        and target['coverage_status'] != 'not-applicable', 'Unbelegter Erfolg / unsupported pass')
