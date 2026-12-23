#!/usr/bin/env python3
"""DE: Offline-Referenzprüfung, kein Testlauf. EN: Offline reference validation, not execution."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from attack_matrix_schema import case, require, shape, sha, unique, version

ROOT = Path(__file__).resolve().parent.parent


def validate(root, matrix):
    shape(matrix, {'schema_version', 'matrix_version', 'reviewed_source_commit', 'cases'})
    require(type(matrix['schema_version']) is int and matrix['schema_version'] == 2, 'Schema / schema')
    version(matrix['matrix_version'])
    sha(matrix['reviewed_source_commit'])
    cases = unique(matrix['cases'])
    require(bool(cases), 'Leerer Katalog / empty catalogue')
    attacks = {x.split('-')[1] for x, item in cases.items() if item.get('kind') == 'attack'}
    require(attacks == {'CRY', 'FMT', 'FS', 'MEM', 'ISO', 'REC', 'API', 'PLT'},
            'Kategorien fehlen / missing categories')
    for item in cases.values():
        case(root, item)
        if item['replacement'] is not None:
            require(item['retired'] and item['replacement'] in cases and item['replacement'] != item['id'], 'Ersatz-ID / replacement ID')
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
    counts = validate(ROOT, matrix)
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
