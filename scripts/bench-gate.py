#!/usr/bin/env python3
"""Fail when a benchmark of the hook hot path got slower than in the base.

Builds `benches/hot_path.rs` and the release binary from this tree and from the
commit it left the base at, then runs the two in turns on this machine. Noise on
a shared runner only ever adds time, so each side is judged by its fastest
sample over all turns: the medians of two runs of one build differ by up to 2x.
A slower benchmark gets more turns before it counts.

Usage: bench-gate.py [--base REV] [--threshold PCT] [--confirm N]

Exit status: 0 no regression, 1 regression, 2 no comparison.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "target/bench-gate"
# Turns per side before the first verdict, and again for each confirmation.
TURNS = 8
# A line of the harness: `warm  decide_deny_rm  n=500  min=  92.86 µs  p50=…`.
LINE = re.compile(r"^(warm|cold|e2e) +(\w+) +n=\d+ +min= *([\d.]+) (ns|µs|ms) ", re.M)
UNIT = {"ns": 1, "µs": 1e3, "ms": 1e6}


def parse(output):
    """{benchmark: fastest sample in ns} of one run of the harness."""
    return {f"{tier} {name}": float(value) * UNIT[unit] for tier, name, value, unit in LINE.findall(output)}


def fastest(runs):
    return {name: min(run[name] for run in runs if name in run) for name in {name for run in runs for name in run}}


def slower(base, head, threshold):
    """The benchmarks of both sides that got slower by more than `threshold` percent."""
    return sorted(name for name in base.keys() & head.keys() if head[name] > base[name] * (1 + threshold / 100))


def judge(measure, threshold, confirm):
    """`measure()` runs both sides in turns and returns their runs, as (base, head).
    Returns the fastest samples of each side and the regressions. A benchmark
    that is slower is measured up to `confirm` more times."""
    base, head = [], []
    for _ in range(1 + confirm):
        more_base, more_head = measure()
        base += more_base
        head += more_head
        regressed = slower(fastest(base), fastest(head), threshold)
        if not regressed:
            break
    return fastest(base), fastest(head), regressed


def report(base, head, regressed, threshold):
    both = sorted(base.keys() & head.keys())
    lines = [
        f"### Hot-path benchmarks: {len(regressed)} of {len(both)} more than {threshold:g}% slower",
        "",
        "| Benchmark | Base | This tree | Change |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name in both:
        change = f"{(head[name] / base[name] - 1) * 100:+.1f}%"
        shown = f"**{change}**" if name in regressed else change
        lines.append(f"| `{name}` | {base[name] / 1e3:.2f} µs | {head[name] / 1e3:.2f} µs | {shown} |")
    alone = [f"`{name}` ({'base' if name in base else 'this tree'})" for name in sorted(base.keys() ^ head.keys())]
    if alone:
        lines.append(f"\nOnly on one side, not compared: {', '.join(alone)}")
    return "\n".join(lines)


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True, encoding="utf-8").stdout


def checkout(base):
    tree = WORK / "base"
    if tree.exists():
        git("worktree", "remove", "--force", str(tree))
    git("worktree", "prune")
    git("worktree", "add", "--detach", str(tree), base)
    return tree


def build(tree, target):
    """Returns the harness and the release binary of `tree`."""
    env = {**os.environ, "CARGO_TARGET_DIR": str(target)}
    command = ["cargo", "bench", "--no-run", "--locked", "--bench", "hot_path", "--message-format=json"]
    done = subprocess.run(command, cwd=tree, env=env, capture_output=True, check=False, encoding="utf-8")
    messages = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    built = {m["target"]["name"]: m["executable"] for m in messages if m.get("executable")}
    if done.returncode != 0 or not {"hot_path", "ptuf"} <= built.keys():
        print(f"bench-gate: cannot build {tree}\n{done.stderr}", file=sys.stderr)
        sys.exit(2)
    return built["hot_path"], built["ptuf"]


def copy(built, folder):
    """A fresh copy of both files: of two identical binaries, the one that had
    been on disk for longer started up to 12% slower."""
    folder.mkdir()
    return tuple(shutil.copy(path, folder / name) for path, name in zip(built, ("hot_path", "ptuf"), strict=True))


def run(built, home):
    harness, binary = built
    # An empty home, so that neither side reads a policy or writes to the audit log of the user.
    env = {**os.environ, "HOME": home, "XDG_CONFIG_HOME": home, "PTUF_BENCH_BIN": binary}
    done = subprocess.run([harness], cwd=home, env=env, capture_output=True, check=False, encoding="utf-8")
    if done.returncode != 0:
        print(f"bench-gate: {harness} failed\n{done.stderr}", file=sys.stderr)
        sys.exit(2)
    return parse(done.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--threshold", type=float, default=20.0, help="allowed slowdown in percent")
    parser.add_argument("--confirm", type=int, default=3, help="how many more times to measure a regression")
    args = parser.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    tree = checkout(git("merge-base", args.base, "HEAD").strip())
    with ThreadPoolExecutor(2) as pool:
        built = list(pool.map(build, (tree, ROOT), (WORK / "base-target", ROOT / "target")))
    with tempfile.TemporaryDirectory() as home:
        base, head = (copy(pair, Path(home, side)) for pair, side in zip(built, ("base", "head"), strict=True))

        def measure():
            runs = {base: [], head: []}
            # Each side goes first in every other turn.
            for turn in range(TURNS):
                for side in (base, head) if turn % 2 == 0 else (head, base):
                    runs[side].append(run(side, home))
            return runs[base], runs[head]

        fast_base, fast_head, regressed = judge(measure, args.threshold, args.confirm)
    if not fast_base.keys() & fast_head.keys():
        print("bench-gate: the two sides have no benchmark in common", file=sys.stderr)
        return 2
    print(report(fast_base, fast_head, regressed, args.threshold))
    return 1 if regressed else 0


if __name__ == "__main__":
    sys.exit(main())
