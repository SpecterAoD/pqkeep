#!/usr/bin/env python3
"""Findet Übersetzungen der Doku, die hinter der englischen Fassung zurückliegen (Git-Verlauf).

DE: Englisch ist die führende Sprache (`README.md`, `docs/en/…`); Übersetzungen liegen in
`README.de.md`/`docs/de/…` (weitere Sprachen: `X.<sprache>.md`, `docs/<sprache>/…`). Eine Übersetzung
gilt als veraltet, wenn die englische Datei nach dem letzten Commit der Übersetzung geändert wurde.
Commits, die die Übersetzung nicht berühren, tragen die Zeile `Translation: not needed` in der
Nachricht und zählen nicht. Mit `--open-issues` wird je veralteter Datei ein Issue mit dem Label
`needs translation` angelegt (nur für Änderungen seit `--since`, kein zweites Issue mit gleichem Titel).

EN: English is the leading language (`README.md`, `docs/en/…`); translations live in
`README.de.md`/`docs/de/…` (other languages: `X.<language>.md`, `docs/<language>/…`). A translation is
outdated when the English file changed after the translation's last commit. Commits that do not affect
the translation carry the line `Translation: not needed` in their message and do not count. With
`--open-issues` one issue with the label `needs translation` is opened per outdated file (only for
changes since `--since`, never a second issue with the same title).

Aufruf / Usage:
    check_translations.py [--repo PFAD] [--since REV] [--json] [--exit-code] [--open-issues]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

EXEMPT = re.compile(r"^Translation: not needed\s*$", re.I | re.M)
LANG_NAMES = {"de": "German", "fr": "French", "es": "Spanish", "it": "Italian", "pt": "Portuguese",
              "nl": "Dutch", "pl": "Polish", "ja": "Japanese", "zh": "Chinese"}
SKIP_DIRS = {"en", "images", "releases", "security"}
ROOT_MD = re.compile(r"^[A-Za-z_]+\.md$")
ROOT_TR = re.compile(r"^([A-Za-z_]+)\.([a-z]{2}(?:-[A-Za-z]{2})?)\.md$")


@dataclass
class Stale:
    lang: str
    english: str
    translation: str
    commits: list[str] = field(default_factory=list)  # "abcdef0 Betreff / subject"

    @property
    def title(self) -> str:
        return f"Update {LANG_NAMES.get(self.lang, self.lang)} translation: {self.english}"


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return done.stdout


def pairs(repo: Path) -> list[tuple[str, str, str]]:
    """(Sprache, englische Datei, Übersetzung) für alle vorhandenen Paare."""
    found: list[tuple[str, str, str]] = []
    tracked = set(git(repo, "ls-files", "*.md").split("\n"))
    for path in sorted(tracked):
        match = ROOT_TR.match(path)
        if match and f"{match.group(1)}.md" in tracked:
            found.append((match.group(2), f"{match.group(1)}.md", path))
        parts = path.split("/")
        if len(parts) > 2 and parts[0] == "docs" and parts[1] not in SKIP_DIRS and "archive" not in parts:
            english = "/".join(["docs", "en", *parts[2:]])
            if english in tracked:
                found.append((parts[1], english, path))
    return found


def latest(repo: Path, path: str) -> str:
    return git(repo, "log", "-1", "--format=%H", "--", path).strip()


def newer_commits(repo: Path, english: str, translation: str, since: str | None) -> list[str]:
    """Englische Commits nach dem letzten Übersetzungs-Commit (und nach `since`), ohne Ausnahmen."""
    base = latest(repo, translation)
    if not base:
        return []
    args = ["log", "--format=%H%x1f%h%x1f%s%x1f%B%x1e", "HEAD", f"^{base}"]
    if since:
        args.append(f"^{since}")
    out = git(repo, *args, "--", english)
    result = []
    for record in out.split("\x1e"):
        if not record.strip():
            continue
        _, short, subject, body = record.strip("\n").split("\x1f", 3)
        if not EXEMPT.search(body):
            result.append(f"{short} {subject}")
    return result


def find_stale(repo: Path, since: str | None = None) -> list[Stale]:
    stale = []
    for lang, english, translation in pairs(repo):
        commits = newer_commits(repo, english, translation, since)
        if commits:
            stale.append(Stale(lang, english, translation, commits))
    return stale


def issue_body(item: Stale) -> str:
    commits = "\n".join(f"- `{c}`" for c in item.commits[:20])
    return (
        f"EN: The English text of `{item.english}` changed after its translation `{item.translation}` "
        f"was last updated:\n\n{commits}\n\nPlease update the translation. If the change does not affect "
        "it, add the line `Translation: not needed` to the message of such commits in the future and "
        "close this issue with a short note.\n\n"
        f"DE: Der englische Text von `{item.english}` wurde geändert, nachdem die Übersetzung "
        f"`{item.translation}` zuletzt aktualisiert wurde (Commits oben). Bitte die Übersetzung anpassen. "
        "Betrifft die Änderung sie nicht, künftig die Zeile `Translation: not needed` in die "
        "Commit-Nachricht schreiben und dieses Issue mit einer kurzen Notiz schließen.\n"
    )


def open_issues(repo: Path, stale: list[Stale]) -> list[str]:
    """Legt fehlende Issues an; liefert die Titel der neu angelegten."""
    listing = subprocess.run(
        ["gh", "issue", "list", "--label", "needs translation", "--state", "open", "--limit", "500",
         "--json", "title"], cwd=repo, capture_output=True, text=True, check=True).stdout
    existing = {entry["title"] for entry in json.loads(listing or "[]")}
    created = []
    for item in stale:
        if item.title in existing:
            continue
        subprocess.run(["gh", "issue", "create", "--title", item.title, "--body", issue_body(item),
                        "--label", "needs translation", "--label", "type:documentation"],
                       cwd=repo, check=True)
        created.append(item.title)
    return created


def last_success(repo: Path) -> str | None:
    """Commit des letzten erfolgreichen Workflow-Laufs auf `main` (leer ohne `gh`/ohne Lauf)."""
    done = subprocess.run(
        ["gh", "run", "list", "--workflow", "translations.yml", "--branch", "main", "--status",
         "success", "--limit", "1", "--json", "headSha", "--jq", ".[0].headSha"],
        cwd=repo, capture_output=True, text=True)
    return done.stdout.strip() or None if done.returncode == 0 else None


def resolve_since(repo: Path, explicit: str | None, last: str | None) -> str | None:
    """DE: Bevorzugt den Stand des letzten erfolgreichen Laufs, wenn er in der Historie liegt – so
    gehen die Änderungen übersprungener, wartender Läufe nicht verloren. EN: Prefers the commit of the
    last successful run if it is part of the history, so changes of skipped pending runs are not lost."""
    if explicit and set(explicit) == {"0"}:
        explicit = None
    if last:
        known = subprocess.run(["git", "merge-base", "--is-ancestor", last, "HEAD"], cwd=repo,
                               capture_output=True)
        if known.returncode == 0:
            return last
    return explicit or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--since", help="nur Änderungen nach diesem Commit / only changes after this commit")
    parser.add_argument("--since-last-run", action="store_true",
                        help="Stand des letzten erfolgreichen Laufs bevorzugen / prefer the last successful run")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--exit-code", action="store_true", help="Exit 1 bei veralteten Übersetzungen")
    parser.add_argument("--open-issues", action="store_true")
    args = parser.parse_args(argv)
    # DE/EN: leerer Wert (manueller Start) oder lauter Nullen (neuer Branch) = alles / empty or all zeros = everything
    last = last_success(args.repo) if args.since_last_run else None
    since = resolve_since(args.repo, args.since, last)
    stale = find_stale(args.repo, since)
    if args.json:
        print(json.dumps([asdict(s) for s in stale], indent=2, ensure_ascii=False))
    else:
        for item in stale:
            print(f"{item.translation}: {len(item.commits)} neuere englische Commits / newer English commits")
        if not stale:
            print("alle Übersetzungen aktuell / all translations up to date")
    if args.open_issues:
        for title in open_issues(args.repo, stale):
            print(f"Issue angelegt / created: {title}")
    return 1 if (args.exit_code and stale) else 0


if __name__ == "__main__":
    sys.exit(main())
