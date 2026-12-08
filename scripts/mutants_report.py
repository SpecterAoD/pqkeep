#!/usr/bin/env python3
"""DE: Fasst die Läufe von `mutants_run.py` zusammen (#413). Eine Mutante gilt nur als überlebt, wenn sie
in **jedem** Lauf, der sie enthielt, überlebt hat: Code in einem `cfg`-Zweig einer anderen Plattform
wird dort nicht übersetzt und „überlebt“ scheinbar. Erkannt (Test rot) oder Zeitüberschreitung gilt
als bemerkt; irgendwo nicht übersetzbar und nirgends erkannt gilt als nicht übersetzbar. Fehlt ein erwarteter Teil oder ist ein Lauf unvollständig, scheitert die Auswertung
(SPEC 8a Regel 7). Aufruf: `mutants_report.py --expect BEREICH:PLATTFORM:ANZAHL ... --out DATEI ORDNER...`.
EN: Summarises `mutants_run.py` runs (#413). A mutant counts as missed only if it survived in **every**
run that contained it: code in another platform's `cfg` branch is not compiled there and survives
spuriously. Caught (test red) or timeout counts as detected; unviable somewhere and caught nowhere
counts as unviable (code not compiled where it was "missed"). A missing expected shard or an incomplete
run fails the report (SPEC 8a rule 7). Exit: 1 incomplete, 2 missed mutants, 0 otherwise.
"""
import argparse
import json
import pathlib
import sys

OUTCOMES = ('caught', 'timeout', 'missed', 'unviable')
# DE/EN: Wie `mutants_run.COMPLETE`: Exit-Codes eines vollständigen Laufs / exit codes of a complete run.
COMPLETE_CODES = {0, 2, 3}


def load_run(directory):
    """DE: Ein Lauf: Metadaten und Mutanten je Ergebnis. EN: One run: metadata and mutants per outcome."""
    meta = json.loads((directory / 'run.json').read_text(encoding='utf-8'))
    if not isinstance(meta, dict) or not {'area', 'platform', 'shard', 'complete'} <= meta.keys():
        raise ValueError('run record lacks required fields')
    if not all(isinstance(meta[k], str) for k in ('area', 'platform', 'shard')):
        raise ValueError('run record identifiers must be strings')
    code = meta.get('exit_code')
    if not isinstance(meta['complete'], bool) or (code is not None and (
            isinstance(code, bool) or not isinstance(code, int))):
        raise ValueError('run record has invalid complete/exit_code types')
    if meta['complete'] != (code in COMPLETE_CODES):
        raise ValueError('run record completion contradicts its exit code')
    out = directory / 'mutants.out'
    lists = {}
    for outcome in OUTCOMES:
        path = out / f'{outcome}.txt'
        lists[outcome] = ([line for line in path.read_text(encoding='utf-8').splitlines() if line]
                          if path.exists() else None)
    if code == 2 and not lists['missed']:
        raise ValueError('run exit code 2 requires missed mutants')
    if code == 3 and not lists['timeout']:
        raise ValueError('run exit code 3 requires timed-out mutants')
    return meta, lists


def check_complete(runs, expected):
    """DE: Fehlende oder unvollständige Teile als Liste. EN: Missing or incomplete shards as a list."""
    problems = []
    seen = {(m['area'], m['platform'], m['shard']) for m, _ in runs}
    for area, platform, count in expected:
        for k in range(count):
            if (area, platform, f'{k}/{count}') not in seen:
                problems.append(f'missing shard {area} {platform} {k}/{count}')
    for meta, lists in runs:
        label = f"{meta['area']} {meta['platform']} {meta['shard']}"
        if not meta.get('complete'):
            problems.append(f"incomplete run {label} (exit {meta.get('exit_code')})")
        elif any(lists[o] is None for o in OUTCOMES):
            problems.append(f'result lists missing in {label}')
    return problems


def combine(runs):
    """DE: Ergebnis je Mutante über alle Läufe. EN: Outcome per mutant across all runs."""
    states = {}
    for meta, lists in runs:
        for outcome in OUTCOMES:
            for name in lists[outcome] or ():
                states.setdefault(name, {}).setdefault(outcome, set()).add(meta['platform'])
    result = {}
    for name, found in states.items():
        if 'caught' in found or 'timeout' in found:
            result[name] = 'detected'
        elif 'unviable' in found:
            # DE: Dort, wo der Code übersetzt wird, baut die Mutante nicht; „überlebt“ anderswo heißt
            #     dann nur „nicht übersetzt“ (z. B. Linux-Code unter Windows, #425).
            # EN: Where the code is compiled the mutant does not build; "missed" elsewhere then only
            #     means "not compiled" (e.g. Linux code on Windows, #425).
            result[name] = 'unviable'
        else:
            result[name] = 'missed'
    return states, result


def render(states, result, problems):
    """DE/EN: Markdown-Bericht."""
    counts = {k: sum(1 for v in result.values() if v == k) for k in ('detected', 'missed', 'unviable')}
    lines = ['## Mutationstest / mutation test', '',
             f"Erkannt / detected: {counts['detected']} · Überlebt / missed: {counts['missed']} · "
             f"nicht übersetzbar / unviable: {counts['unviable']}", '']
    if problems:
        lines += ['**Unvollständig – Ergebnis nicht verwertbar / incomplete – result not usable:**', '']
        lines += [f'- {p}' for p in problems] + ['']
    missed = sorted(n for n, v in result.items() if v == 'missed')
    if missed:
        lines += ['**Überlebte Mutanten (Fund nach SPEC 8a Regel 7) / missed mutants:**', '']
        for name in missed:
            platforms = ', '.join(sorted(states[name]['missed']))
            lines.append(f'- [ ] `{name}` ({platforms})')
        lines += ['', 'Triage: Testlücke → Test rot/grün; gleichwertig → schriftliche Begründung und '
                      'Freigabe des Maintainers / test gap → red/green test; equivalent → written '
                      'reason and maintainer approval.']
    return '\n'.join(lines) + '\n'


def parse_expect(value):
    area, platform, count = value.split(':')
    if not count.isdigit() or int(count) < 1:
        raise argparse.ArgumentTypeError('expected AREA:PLATFORM:COUNT')
    return area, platform, int(count)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--expect', type=parse_expect, action='append', required=True)
    parser.add_argument('--out', type=pathlib.Path, required=True)
    parser.add_argument('runs', nargs='*', type=pathlib.Path)
    args = parser.parse_args(argv)
    runs, unreadable = [], []
    for directory in args.runs:
        try:
            runs.append(load_run(directory))
        except (OSError, ValueError, KeyError) as error:
            unreadable.append(f'unreadable run {directory.name}: {error.__class__.__name__}')
    problems = unreadable + check_complete(runs, args.expect)
    states, result = combine(runs)
    args.out.write_text(render(states, result, problems), encoding='utf-8')
    if problems:
        return 1
    return 2 if any(v == 'missed' for v in result.values()) else 0


if __name__ == '__main__':
    sys.exit(main())
