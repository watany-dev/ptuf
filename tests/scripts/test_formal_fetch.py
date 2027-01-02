#!/usr/bin/env python3

import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("formal_fetch", ROOT / "scripts/formal-fetch.py")
formal_fetch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(formal_fetch)


class Cases(unittest.TestCase):
    def test_reads_cases_tlc_wraps_over_several_lines(self):
        text = '<<"CASE", <<"cd T", "./x">>, 1, 1>>\nnoise\n<< "CASE",\n  <<>>,\n  0,\n  1 >>\n'
        self.assertEqual(
            formal_fetch.parse_cases(text), [(["cd T", "./x"], True, True), ([], False, True)]
        )

    def test_every_rendered_statement_is_in_the_model(self):
        config = (ROOT / "formal/tla/FetchRun.cfg").read_text()
        statements = json.loads("[" + re.search(r"Stmts = \{(.*)\}$", config, re.M)[1] + "]")
        self.assertEqual(set(formal_fetch.COMMANDS) - set(statements), set())


class Render(unittest.TestCase):
    def test_commands(self):
        self.assertEqual(
            formal_fetch.render(["curl -o T/x", "cd T", "bash x"], "/o"),
            "curl http://h/i -o /o/x; cd /o; bash x",
        )


class Bash(unittest.TestCase):
    def test_tells_whether_the_download_runs(self):
        with tempfile.TemporaryDirectory() as work:
            real = formal_fetch.Real(Path(work) / "real")
            self.assertTrue(real.runs(["curl | tar x", "cat x | python"]))
            self.assertFalse(real.runs(["curl -o x", "echo > x", "bash x"]))


if __name__ == "__main__":
    unittest.main()
