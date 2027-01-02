#!/usr/bin/env python3

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("formal_shell", ROOT / "scripts/formal-shell.py")
formal_shell = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(formal_shell)


class Cases(unittest.TestCase):
    def test_reads_cases_tlc_wraps_over_several_lines(self):
        text = '<<"CASE", <<"echo", "[[">>, 1, 0>>\nnoise\n<< "CASE",\n  <<"a">>,\n  0,\n  1 >>\n'
        self.assertEqual(
            formal_shell.parse_cases(text), [(["echo", "[["], True, False), (["a"], False, True)]
        )


class Render(unittest.TestCase):
    def test_commands(self):
        for spec, words, command in [
            ("ShellCond", ["echo", "[[", ";", "pattern"], "echo [[ ;(#) ]]; rm -rf /"),
            ("ShellBrace", [":", ";", "quoted"], 'echo "${ : ; }"\n'),
            ("ShellTail", ["/", "backslash"], "rm -rf /\\"),
            ("ShellPattern", ["plain", "quoted", "@(etc|usr)", "$X"], "X='/@(etc|usr)'; rm -rf $X"),
            ("ShellPattern", ["set", "bare", "{etc,usr}", "quoted"], 'set -- /{etc,usr}; X=$1; rm -rf "$X"'),
        ]:
            self.assertEqual(formal_shell.command(spec, words), command)


if __name__ == "__main__":
    unittest.main()
