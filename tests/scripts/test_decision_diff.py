import importlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/decision-diff"))
compare = importlib.import_module("compare")
inputs = importlib.import_module("inputs")

DENY, ASK, ALLOW = ("Deny", "core.a"), ("Ask", "core.b"), ("Allow", "-")


def row(command, old=DENY, new=ALLOW):
    return ("default", inputs.bash(command), old, new)


def declaration(**changes):
    return json.dumps({"rule": "core.a", "pattern": "rm .*", "reason": "why", **changes})


class Judging(unittest.TestCase):
    def test_only_a_weaker_decision_or_a_panic_fails(self):
        for old, new in ((DENY, ASK), (DENY, ALLOW), (ASK, ALLOW), (ASK, ("Monitor", "x")), (ALLOW, ("Panic", "-"))):
            self.assertTrue(compare.is_looser(old, new), (old, new))
        for old, new in ((DENY, DENY), (ALLOW, DENY), (ASK, DENY), (ALLOW, ALLOW), (("Panic", "-"), ALLOW)):
            self.assertFalse(compare.is_looser(old, new), (old, new))

    def test_a_panic_is_never_stricter(self):
        for old, new in ((ALLOW, ASK), (ALLOW, DENY), (ASK, DENY), (("Monitor", "x"), ASK)):
            self.assertTrue(compare.is_stricter(old, new), (old, new))
        for old, new in ((DENY, DENY), (DENY, ASK), (ALLOW, ("Panic", "-")), (("Panic", "-"), DENY)):
            self.assertFalse(compare.is_stricter(old, new), (old, new))

    def test_a_declaration_covers_its_rule_and_the_whole_command(self):
        declared, problems = compare.parse_declarations({"loosened.d/a.jsonl": declaration()})
        self.assertEqual(problems, [])
        rows = [row("rm x"), row("echo; rm x"), row("rm x", old=("Deny", "core.other")), row("rm x\nrm y")]
        left, unused = compare.undeclared(rows, declared)
        self.assertEqual(left, [rows[1], rows[2]])
        self.assertEqual(unused, [])

    def test_a_declaration_never_covers_a_panic(self):
        declared, _ = compare.parse_declarations({"a": declaration()})
        rows = [row("rm x", new=("Panic", "-"))]
        self.assertEqual(compare.undeclared(rows, declared)[0], rows)

    def test_an_unused_declaration_is_named(self):
        declared, _ = compare.parse_declarations({"a": "\n" + declaration()})
        self.assertEqual(compare.undeclared([], declared), ([], ["a:2"]))

    def test_malformed_declarations_are_problems(self):
        for text in ("{", "[]", declaration(reason=""), declaration(pattern="("), declaration(extra=1), '{"rule": "x"}'):
            declared, problems = compare.parse_declarations({"a": text})
            self.assertEqual((declared, len(problems)), ([], 1), text)

    def test_the_report_says_what_changed(self):
        text = compare.report([row("rm x")], [], ["a:1"], 10, "main")
        for part in ("10 inputs", "1 undeclared", "Deny (core.a) -> Allow (-): 1", "'rm x'", "a:1", "loosened.d/README.md"):
            self.assertIn(part, text)
        text = compare.report([], [row("ls", old=ALLOW, new=ASK)], [], 10, "main")
        for part in ("1 stricter", "Allow (-) -> Ask (core.b): 1", "'ls'", "0 undeclared"):
            self.assertIn(part, text)
        self.assertNotIn("loosened.d/README.md", text)


class Generating(unittest.TestCase):
    def test_rust_strings_are_read_as_rust_reads_them(self):
        source = 'let a = "rm \\"x\\"\\n"; let b = r#"cat "f""#; // "not this"\nlet q = \'"\'; let c = "a \\\n   b\\u{41}";'
        self.assertEqual(list(inputs.rust_strings(source)), ['rm "x"\n', 'cat "f"', "not this", "a bA"])

    def test_one_more_string_does_not_redraw_the_others(self):
        before = set(inputs.generate({"rm -rf /", "cat .env"}, [], scale=0.01))
        after = set(inputs.generate({"rm -rf /", "cat .env", "git push --force"}, [], scale=0.01))
        self.assertLess(before, after)

    def test_past_regressions_are_among_the_inputs(self):
        calls = set(inputs.generate(set(), []))
        for command in (
            "pushd .claude; popd +1; rm settings.json",
            "cd .claude &\\\n& true; rm settings.json",
            "cd /etc && cat .env",
            "cat [l]ink/secret",
            "find / -exec chmod 600 {} +",
            "find /usr ! -links 1 -o -delete",
            "git switch feature && git symbolic-ref HEAD refs/heads/main && git reset --hard",
            "git switch feature && git branch -M main && git reset --hard",
        ):
            self.assertTrue(json.dumps(inputs.bash(command)) in calls, command)

    def test_every_input_is_a_hook_call(self):
        for call in map(json.loads, inputs.generate({"rm -rf /"}, [], scale=0.01)):
            self.assertEqual(set(call), {"tool_name", "tool_input"})


if __name__ == "__main__":
    unittest.main()
