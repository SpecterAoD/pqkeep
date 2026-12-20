#!/usr/bin/env python3
"""DE: Entfernt die Upstream-Testmodule (`#[cfg(test)] mod …`) aus der vendorten age-Kopie (#478).
EN: Removes the upstream test modules (`#[cfg(test)] mod …`) from the vendored age copy (#478).

DE: Die Testmodule enthalten feste Testvektoren und veröffentlichte Testschlüssel, die als
    Code-Scanning-Funde erscheinen würden. `vendor_age_tests.py` wendet diesen Schritt in der CI auf
    Original + Funktionspatch an und verlangt Bytegleichheit mit `vendor/age-0.13.0`; die
    vollständigen Upstream-Tests laufen auf dem Funktionsstand mit Tests.
EN: The test modules contain fixed test vectors and published test keys that would show up as
    code-scanning findings. `vendor_age_tests.py` applies this step in CI to original + functional
    patch and requires byte equality with `vendor/age-0.13.0`; the full upstream tests run on the
    functional tree with tests.

Aufruf / usage: python3 scripts/age_strip_tests.py PAKETORDNER [--dry-run]
"""
import re
import sys
from pathlib import Path

ATTR = re.compile(r'^\s*#\[cfg\((all\()?test[^\]]*\)\]\s*$')
MOD = re.compile(r'^\s*(pub(\(crate\))?\s+)?mod\s+(\w+)\s*([{;])')


def block_end(text: str, start: int) -> int:
    """DE/EN: Index nach der schließenden Klammer des Blocks, der bei text[start] == '{' beginnt."""
    depth, i, n = 0, start, len(text)
    while i < n:
        c = text[i]
        if text.startswith('//', i):
            i = text.index('\n', i)
            continue
        if text.startswith('/*', i):
            i = text.index('*/', i) + 2
            continue
        m = re.match(r'b?r(#*)"', text[i:])
        if m:
            end = '"' + m.group(1)
            i = text.index(end, i + len(m.group(0))) + len(end)
            continue
        if c == '"' or (c == 'b' and text.startswith('b"', i)):
            i = i + (2 if c == 'b' else 1)
            while text[i] != '"':
                i += 2 if text[i] == '\\' else 1
            i += 1
            continue
        if c == "'":
            m = re.match(r"'(\\.|[^\\'])'", text[i:]) or re.match(r"'\\u\{[0-9a-fA-F]+\}'", text[i:])
            if m:
                i += len(m.group(0))
                continue
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError('unbalanced')


def strip(path: Path) -> list:
    lines = path.read_text().split('\n')
    removed = []
    i = 0
    while i < len(lines) - 1:
        if not ATTR.match(lines[i]):
            i += 1
            continue
        # DE/EN: weitere Attribute zwischen cfg(test) und mod / further attributes in between.
        j = i + 1
        while j < len(lines) and lines[j].lstrip().startswith('#['):
            j += 1
        m = MOD.match(lines[j]) if j < len(lines) else None
        if not m:
            i += 1
            continue
        if m.group(4) == ';':
            removed.append(m.group(3))
            del lines[i:j + 1]
            continue
        text = '\n'.join(lines)
        offset = sum(len(l) + 1 for l in lines[:j])
        end = block_end(text, text.index('{', offset))
        end_line = text.count('\n', 0, end)
        removed.append(m.group(3))
        del lines[i:end_line + 1]
        # DE/EN: eine Leerzeile vor dem entfernten Block entfällt mit / drop one preceding blank line.
        if i > 0 and lines[i - 1].strip() == '' and (i >= len(lines) or lines[i].strip() == ''):
            del lines[i - 1]
            i -= 1
    path.write_text('\n'.join(lines))
    return removed


def strip_package(root: Path, dry_run: bool = False) -> list:
    """DE/EN: Alle Testmodule eines Pakets entfernen / strip all test modules of a package."""
    changed = []
    for rs in sorted((root / 'src').rglob('*.rs')):
        if rs.name == 'tagged_tests.rs':
            continue
        before = rs.read_text()
        names = strip(rs)
        if names:
            changed.append((rs.relative_to(root).as_posix(), names))
        if dry_run:
            rs.write_text(before)
    tagged = root / 'src' / 'native' / 'tagged_tests.rs'
    if tagged.exists():
        changed.append(('src/native/tagged_tests.rs', ['file']))
        if not dry_run:
            tagged.unlink()
    return changed


if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if a != '--dry-run']
    if len(args) != 1:
        print(__doc__)
        sys.exit(2)
    for path, names in strip_package(Path(args[0]), '--dry-run' in sys.argv):
        print(path, names)
