#!/usr/bin/env python3
"""DE/EN: Generate the bilingual evidence views from the authoritative JSON matrix."""

import argparse
import sys

from check_attack_matrix import ROOT, load, validate


def cell(value):
    return str(value).replace('|', '\\|').replace('\n', ' ')


def render(matrix, language):
    if language not in {'de', 'en'}:
        raise ValueError('language / Sprache')
    heading = '# Nachweis-Matrix' if language == 'de' else '# Evidence matrix'
    note = ('Erzeugte Sicht aus [attack-matrix.json](../../en/security/attack-matrix.json). '
            'Nur `covered` ist verifiziert; `partial` bleibt ungeprüft.' if language == 'de' else
            'Generated view of [attack-matrix.json](attack-matrix.json). '
            'Only `covered` is verified; `partial` remains unverified.')
    labels = ('ID', 'Art', 'Aussage', 'Herkunft', 'Test', 'Kann-scheitern-Beleg', 'Status',
              'Lebenszyklus', 'Ersatz', 'Plattformen') if language == 'de' else (
        'ID', 'Kind', 'Claim / finding', 'Source', 'Test', 'Can-fail evidence', 'Status',
        'Lifecycle', 'Replacement', 'Platforms')
    rows = [heading, '', note, '', '| ' + ' | '.join(labels) + ' |',
            '| ' + ' | '.join('---' for _ in labels) + ' |']
    selected = sorted((item for item in matrix['cases'] if item['kind'] in {'claim', 'finding'}),
                      key=lambda item: item['id'])
    for item in selected:
        sources = item['claim_sources'] if item['kind'] == 'claim' else [f"#{n}" for n in item['issues']]
        source_text = ', '.join(f"{s['type']}: {s['ref']}" if isinstance(s, dict) else s for s in sources)
        tests = ', '.join(f"{ref['path']}::{ref['symbol']} ({ref['stage']})" for ref in item['test_refs']) or '—'
        proofs = ', '.join(f"{proof['type']}: {proof['ref']} ({proof['run']})" for proof in item['can_fail_evidence']) or '—'
        lifecycle = ('stillgelegt' if language == 'de' else 'retired') if item['retired'] else (
            'aktiv' if language == 'de' else 'active')
        values = (item['id'], item['kind'], item['expected_behavior'][language], source_text,
                  tests, proofs, item['coverage_status'], lifecycle, item['replacement'] or '—',
                  ', '.join(item['platforms']))
        rows.append('| ' + ' | '.join(cell(value) for value in values) + ' |')
    if not selected:
        rows += ['', 'Noch keine Schutzaussagen oder Funde erfasst.' if language == 'de' else
                 'No claims or findings recorded yet.']
    return '\n'.join(rows) + '\n'


def verify(actual, expected):
    if actual != expected:
        raise ValueError('Nachweis-Matrix veraltet / evidence matrix is stale')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='DE/EN: Nur prüfen / check only')
    args = parser.parse_args()
    matrix = load(ROOT / 'docs/en/security/attack-matrix.json')
    baseline = load(ROOT / 'docs/en/security/attack-baseline.json')
    validate(ROOT, matrix, baseline)
    for language in ('en', 'de'):
        path = ROOT / f'docs/{language}/security/EVIDENCE_MATRIX.md'
        expected = render(matrix, language)
        if args.check:
            verify(path.read_text(encoding='utf-8'), expected)
        else:
            path.write_text(expected, encoding='utf-8')
    print('OK: Nachweis-Matrix / evidence matrix')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError) as error:
        print(f'FEHLER / ERROR: {error}', file=sys.stderr)
        sys.exit(1)
