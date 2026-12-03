#!/usr/bin/env python3
"""Tests für check_translations.py mit einem temporären Git-Repository / tests with a temporary repo."""
import script_path  # noqa: F401  (DE: scripts/ importierbar. EN: makes scripts/ importable.)
import subprocess
import tempfile
import unittest
from pathlib import Path

import check_translations as ct


def run(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def commit(repo, message, **files):
    for name, text in files.items():
        path = repo / name.replace("__", "/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    run(repo, "add", "-A")
    run(repo, "-c", "user.name=t", "-c", "user.email=t@example.org", "commit", "-q", "-m", message)


class TranslationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        run(self.repo, "init", "-q")

    def tearDown(self):
        self.tmp.cleanup()

    def start(self):
        commit(self.repo, "initial", **{"docs__en__user__A.md": "one", "docs__de__user__A.md": "eins",
                                        "README.md": "r", "README.de.md": "r-de"})

    def test_pairs_cover_root_and_docs(self):
        self.start()
        found = ct.pairs(self.repo)
        self.assertIn(("de", "docs/en/user/A.md", "docs/de/user/A.md"), found)
        self.assertIn(("de", "README.md", "README.de.md"), found)

    def test_up_to_date_after_joint_commit(self):
        self.start()
        self.assertEqual(ct.find_stale(self.repo), [])

    def test_english_change_makes_translation_stale(self):
        self.start()
        commit(self.repo, "docs: change A again", **{"docs__en__user__A.md": "two"})
        stale = ct.find_stale(self.repo)
        self.assertEqual([s.translation for s in stale], ["docs/de/user/A.md"])
        self.assertEqual(len(stale[0].commits), 1)
        self.assertIn("change A again", stale[0].commits[0])
        self.assertEqual(stale[0].title, "Update German translation: docs/en/user/A.md")

    def test_exempt_trailer_is_ignored(self):
        self.start()
        commit(self.repo, "docs: typo\n\nTranslation: not needed", **{"docs__en__user__A.md": "two"})
        self.assertEqual(ct.find_stale(self.repo), [])

    def test_updating_translation_clears_staleness(self):
        self.start()
        commit(self.repo, "docs: change A", **{"docs__en__user__A.md": "two"})
        commit(self.repo, "docs: translate A", **{"docs__de__user__A.md": "zwei"})
        self.assertEqual(ct.find_stale(self.repo), [])

    def test_since_limits_to_new_changes(self):
        self.start()
        commit(self.repo, "docs: old change", **{"docs__en__user__A.md": "two"})
        mark = ct.git(self.repo, "rev-parse", "HEAD").strip()
        self.assertEqual(len(ct.find_stale(self.repo)), 1)
        self.assertEqual(ct.find_stale(self.repo, since=mark), [])
        commit(self.repo, "docs: new change", **{"docs__en__user__A.md": "three"})
        stale = ct.find_stale(self.repo, since=mark)
        self.assertEqual(len(stale[0].commits), 1)
        self.assertIn("new change", stale[0].commits[0])

    def test_archive_and_english_only_files_are_ignored(self):
        commit(self.repo, "initial", **{"docs__en__security__archive__P.md": "p",
                                        "docs__en__user__B.md": "b"})
        commit(self.repo, "change", **{"docs__en__user__B.md": "b2"})
        self.assertEqual(ct.find_stale(self.repo), [])

    def test_resolve_since_prefers_last_run_if_in_history(self):
        self.start()
        first = ct.git(self.repo, "rev-parse", "HEAD").strip()
        commit(self.repo, "docs: second", **{"docs__en__user__A.md": "two"})
        second = ct.git(self.repo, "rev-parse", "HEAD").strip()
        self.assertEqual(ct.resolve_since(self.repo, second, first), first)
        self.assertEqual(ct.resolve_since(self.repo, second, "f" * 40), second)
        self.assertEqual(ct.resolve_since(self.repo, "0" * 40, None), None)
        self.assertEqual(ct.resolve_since(self.repo, "", None), None)

    def test_issue_body_is_bilingual_and_lists_commits(self):
        item = ct.Stale("de", "docs/en/user/A.md", "docs/de/user/A.md", ["abc1234 docs: change A"])
        body = ct.issue_body(item)
        self.assertIn("EN:", body)
        self.assertIn("DE:", body)
        self.assertIn("`abc1234 docs: change A`", body)
        self.assertIn("Translation: not needed", body)


if __name__ == "__main__":
    unittest.main()
