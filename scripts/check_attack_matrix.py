#!/usr/bin/env python3
"""DE: Offline-Referenzprüfung, kein Testlauf. EN: Offline reference validation, not execution."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from attack_matrix_baseline import evidence
from attack_matrix_schema import case, require, shape, sha, unique, version

ROOT = Path(__file__).resolve().parent.parent


def validate(root, matrix, baseline):
    shape(matrix, {'schema_version', 'matrix_version', 'reviewed_source_commit', 'cases'})
    shape(baseline, {'schema_version', 'baseline_version', 'matrix_version', 'evidence'})
    for document in (matrix, baseline):
        require(type(document['schema_version']) is int and document['schema_version'] == 2, 'Schema / schema')
        version(document['matrix_version'])
    version(baseline['baseline_version'])
    require(matrix['matrix_version'] == baseline['matrix_version'], 'Versionskonflikt / version mismatch')
    sha(matrix['reviewed_source_commit'])
    cases = unique(matrix['cases'])
    require(bool(cases), 'Leerer Katalog / empty catalogue')
    attacks = {x.split('-')[1] for x, item in cases.items() if item.get('kind') == 'attack'}
    require(attacks == {'CRY', 'FMT', 'FS', 'MEM', 'ISO', 'REC', 'API', 'PLT'},
            'Kategorien fehlen / missing categories')
    records = unique(baseline['evidence'])
    for item in cases.values():
        case(root, item)
        for ident in item['evidence_refs']:
            require(ident in records and any(s['case_id'] == item['id'] for s in records[ident]['scope']), 'Nachweis fehlt / missing evidence')
        if item['replacement'] is not None:
            require(item['retired'] and item['replacement'] in cases and item['replacement'] != item['id'], 'Ersatz-ID / replacement ID')
    for item in records.values():
        evidence(root, item, cases)
    return Counter(c['coverage_status'] for c in cases.values())


def pairs(items):
    # DE: JSON-Duplikate nicht still überschreiben. EN: Never silently overwrite duplicate JSON keys.
    result = {}
    for key, value in items:
        require(key not in result, 'Doppelter JSON-Schlüssel / duplicate JSON key')
        result[key] = value
    return result


def load(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=pairs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--summary', action='store_true', help='DE/EN: Fallübersicht / case summary')
    args = parser.parse_args()
    matrix = load(ROOT / 'docs/en/security/attack-matrix.json')
    baseline = load(ROOT / 'docs/en/security/attack-baseline.json')
    counts = validate(ROOT, matrix, baseline)
    print('OK: Angriffsmatrix / attack matrix:', dict(sorted(counts.items())))
    if args.summary:
        print('| ID | Status | DE | EN |')
        print('|---|---|---|---|')
        for item in matrix['cases']:
            text = [item['scenario'][lang].replace('|', '\\|').replace('\n', ' ') for lang in ('de', 'en')]
            print(f"| {item['id']} | {item['coverage_status']} | {text[0]} | {text[1]} |")


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError, AttributeError) as error:
        print(f'FEHLER / ERROR: {error}', file=sys.stderr)
        sys.exit(1)
