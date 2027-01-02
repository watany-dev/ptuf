#!/usr/bin/env python3

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("formal_git", ROOT / "scripts/formal-git.py")
formal_git = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(formal_git)


class ParseCases(unittest.TestCase):
    def test_reads_cases_tlc_wraps_over_several_lines(self):
        text = (
            '<<"CASE", "push", <<"--force">>, 2, 2, FALSE, FALSE>>\n'
            'noise\n<<  "CASE",\n  "commit",\n  <<"-m", "-n">>,\n  0,\n  2, TRUE,\n TRUE >>\n'
            '<<"CASE", "feat", <<>>, 0, 0>>\n'
        )
        self.assertEqual(
            formal_git.parse_cases(text),
            [
                ("push", ["--force"], 2, False, False),
                ("commit", ["-m", "-n"], 2, True, True),
                ("feat", [], 0, False, False),
            ],
        )

    def test_collects_steps_from_every_configuration(self):
        steps = formal_git.state_steps()
        self.assertIn("git reset --hard", steps)
        self.assertIn("git -c alias.p='push --force' p", steps)

    def test_reads_the_option_tables_of_the_matchers(self):
        tables = formal_git.grammars((ROOT / "src/rules/git/reading.rs").read_text())
        self.assertEqual(set(tables), {"push", "commit", "reset", "reflog"})
        bare, takes = tables["commit"]
        self.assertTrue({"--no-verify", "-n", "--gpg-sign", "-S"} <= set(bare))
        self.assertTrue({"--message", "-m", "--trailer"} <= set(takes))
        self.assertEqual(set(bare) & set(takes), set())


if __name__ == "__main__":
    unittest.main()
