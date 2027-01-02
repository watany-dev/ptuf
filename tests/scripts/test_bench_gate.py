import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/bench-gate.py"
spec = importlib.util.spec_from_file_location("bench_gate", SCRIPT)
bench_gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench_gate)

OUTPUT = """\
ptuf hot-path benchmarks (warm = in-process, cold = fresh process, e2e = real binary)

warm  shell_parse_simple           n=500   min=    950 ns  p50=   1.28 µs  p95=   1.40 µs
cold  decide_deny                  n=20    min= 602.11 µs  p50= 725.91 µs  p95=   1.01 ms

e2e   hook_deny                    n=60    min=   2.50 ms  p50=   2.38 ms  p95=   3.16 ms
"""


class Parse(unittest.TestCase):
    def test_reads_the_fastest_sample_of_every_tier(self):
        self.assertEqual(
            bench_gate.parse(OUTPUT),
            {"warm shell_parse_simple": 950, "cold decide_deny": 602110, "e2e hook_deny": 2500000},
        )

    def test_reads_what_the_harness_prints(self):
        source = (SCRIPT.parents[1] / "benches/hot_path.rs").read_text(encoding="utf-8")
        self.assertIn('"{tier:<5} {name:<28} n={:<5} min={:>10}  p50={:>10}  p95={:>10}"', source)


class Judge(unittest.TestCase):
    def judge(self, *measured, confirm=3):
        """`measured` holds the (base, head) runs of each measurement."""
        left = iter(measured)
        *_, regressed = bench_gate.judge(lambda: next(left), 20, confirm)
        return regressed, len(list(left))

    def test_only_more_than_the_threshold_counts(self):
        self.assertEqual(self.judge(([{"a": 100}], [{"a": 120}])), ([], 0))
        self.assertEqual(self.judge(([{"a": 100}], [{"a": 121}]), confirm=0), (["a"], 0))
        self.assertEqual(self.judge(([{"a": 100}], [{"a": 10}])), ([], 0))

    def test_one_slow_run_is_noise(self):
        self.assertEqual(self.judge(([{"a": 100}, {"a": 300}], [{"a": 300}, {"a": 101}])), ([], 0))

    def test_a_regression_is_measured_again(self):
        slow, fine = ([{"a": 100}], [{"a": 150}]), ([{"a": 100}], [{"a": 105}])
        self.assertEqual(self.judge(slow, fine, slow), ([], 1))
        self.assertEqual(self.judge(slow, slow, slow, slow, slow), (["a"], 1))

    def test_a_benchmark_of_one_side_is_not_compared(self):
        self.assertEqual(self.judge(([{"a": 1, "old": 1}], [{"a": 1, "new": 9}])), ([], 0))


class Report(unittest.TestCase):
    def test_says_what_changed_and_what_was_not_compared(self):
        text = bench_gate.report({"a": 1000, "b": 1000, "old": 1}, {"a": 1500, "b": 900}, ["a"], 20)
        for part in ("1 of 2 more than 20% slower", "| `a` | 1.00 µs | 1.50 µs | **+50.0%** |", "| -10.0% |", "not compared: `old` (base)"):
            self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()
