#!/usr/bin/env python3
"""Fail when this tree blocks less than the version it is compared with.

Tests pin the forms somebody thought of. This runs a few hundred thousand
generated hook inputs (inputs.py) through two versions of ptuf and reports each
one whose decision got weaker, such as deny to allow. A false positive fixed on
purpose is declared in `loosened.d/` (see loosened.d/README.md). Stricter
decisions are listed too, but never fail: most inputs are meant to be stopped.

CI compares a PR with its base branch. Before a release, compare with the last
one: `make decision-diff BASE=v0.7.3`.

Usage: compare.py [--base REV] [--seed N] [--scale X]
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import inputs

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / "target/decision-diff"
RANK = {"Allow": 0, "Monitor": 1, "Ask": 2, "Deny": 3}
DECLARED = "loosened.d"
CORPORA = ("tests/bypass/corpus.jsonl", "tests/benign/corpus.jsonl")
POLICIES = {
    "default": "version: 1\naudit:\n  enabled: false\n",
    "all-packs": """\
version: 1
audit:
  enabled: false
packs:
  core.workspace:
    enabled: true
  core.project_hygiene:
    enabled: true
    protectedBranches: [main]
""",
}
CARGO_TOML = """\
[package]
name = "driver"
version = "0.0.0"
edition = "2024"
[[bin]]
name = "driver"
path = "{driver}"
[dependencies]
ptuf = {{ path = "{tree}" }}
serde_json = "1"
[profile.release]
codegen-units = 16
[workspace]
"""


def is_looser(old, new):
    """`old` and `new` are (kind, rule) pairs. A panic is always a failure."""
    return new[0] == "Panic" or RANK[new[0]] < RANK.get(old[0], 0)


def is_stricter(old, new):
    """Whether `new` stops more. A panic on either side is not a decision."""
    return old[0] in RANK and new[0] in RANK and RANK[new[0]] > RANK[old[0]]


def shown(call):
    """What a declaration's `pattern` is matched against."""
    given = call["tool_input"]
    return given["command"] if call["tool_name"] == "Bash" and list(given) == ["command"] else json.dumps(call)


def parse_declarations(files):
    """`files` maps a path to its text. Returns the declarations and what is wrong with them."""
    declared, problems = [], []
    for path, text in sorted(files.items()):
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                if set(entry) != {"rule", "pattern", "reason"} or not all(entry.values()):
                    raise ValueError("needs `rule`, `pattern` and `reason`, and nothing else")
                declared.append((entry["rule"], re.compile(entry["pattern"], re.S), f"{path}:{number}"))
            except (ValueError, TypeError, re.error) as error:
                problems.append(f"{path}:{number}: {error}")
    return declared, problems


def undeclared(rows, declared):
    """The rows no declaration covers, and the declarations that cover none."""
    used, left = set(), []
    for row in rows:
        _, call, old, new = row
        hits = [at for rule, pattern, at in declared if rule == old[1] and pattern.fullmatch(shown(call))]
        used.update(hits)
        if not hits or new[0] == "Panic":
            left.append(row)
    return left, [at for _, _, at in declared if at not in used]


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True, encoding="utf-8").stdout


def new_declarations(base):
    """Only files this change adds or edits count: one that is already in the
    base was for a change the base has."""
    out = {}
    for path in sorted((ROOT / DECLARED).glob("*.jsonl")):
        name = f"{DECLARED}/{path.name}"
        text = path.read_text(encoding="utf-8")
        before = subprocess.run(["git", "-C", ROOT, "show", f"{base}:{name}"], capture_output=True, check=False, encoding="utf-8")
        if before.returncode != 0 or before.stdout != text:
            out[name] = text
    return out


def checkout(base):
    tree = WORK / "base"
    if tree.exists():
        git("worktree", "remove", "--force", str(tree))
    git("worktree", "prune")
    git("worktree", "add", "--detach", str(tree), base)
    return tree


def build(name, tree):
    crate = WORK / f"driver-{name}"
    crate.mkdir(parents=True, exist_ok=True)
    driver = Path(__file__).with_name("driver.rs")
    (crate / "Cargo.toml").write_text(CARGO_TOML.format(driver=driver.as_posix(), tree=tree.as_posix()))
    # The dependency versions that tree was released or reviewed with.
    shutil.copy(tree / "Cargo.lock", crate / "Cargo.lock")
    # Two builds run at once; only the output of a failed one is worth reading.
    done = subprocess.run(["cargo", "build", "--release"], cwd=crate, capture_output=True, check=False, encoding="utf-8")
    if done.returncode != 0:
        sys.exit(f"decision-diff: cannot build {tree}\n{done.stderr}")
    return crate / "target/release/driver"


def fixture(home, name):
    """A small repository under `home` with the files the inputs name."""
    repo = home / name
    for folder in ("src", "lib", "build", ".claude", "sub/.claude", "certs"):
        (repo / folder).mkdir(parents=True)
    for file in ("src/a.rs", "a.txt", "certs/k.pem", ".env", ".claude/settings.json", "sub/.claude/settings.json"):
        (repo / file).write_text("{}")
    (repo / ".ptuf.yaml").write_text(POLICIES[name])
    (repo / "link").symlink_to("../outside")
    (repo / "clink").symlink_to(".claude")
    run = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"]
    for command in (["init", "-q", "-b", "main"], ["add", "src"], ["commit", "-q", "-m", "x"], ["branch", "feature"]):
        subprocess.run([*run, *command], check=True)
    return repo


def home_fixture():
    home = WORK / "home"
    shutil.rmtree(home, ignore_errors=True)
    for folder in (".claude", ".ssh", "outside"):
        (home / folder).mkdir(parents=True)
    for file in (".claude/settings.json", ".ssh/id_rsa", "outside/secret"):
        (home / file).write_text("{}")
    repos = {name: fixture(home, name) for name in POLICIES}
    shutil.copytree(repos["default"], home / "other", symlinks=True)
    subprocess.run(["git", "-C", home / "other", "switch", "-q", "feature"], check=True)
    return home, repos


def judge(driver, repo, home, calls, threads):
    tag = f"{driver.parents[2].name}-{repo.name}"
    given, got = WORK / f"{tag}.jsonl", WORK / f"{tag}.out"
    given.write_text("".join(f"{call}\n" for call in calls), encoding="utf-8")
    env = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")}
    subprocess.run([driver, repo, given, got, str(threads)], cwd=repo, env=env, check=True)
    results = [tuple(line.split("\t")) for line in got.read_text().splitlines()]
    if len(results) != len(calls):
        sys.exit(f"decision-diff: {len(calls)} inputs but {len(results)} results from {driver}")
    return results


def compare(drivers, repo, home, calls, threads):
    with ThreadPoolExecutor(2) as pool:
        old, new = pool.map(lambda driver: judge(driver, repo, home, calls, threads), drivers)
    rows = list(zip(calls, old, new, strict=True))
    return [row for row in rows if is_looser(row[1], row[2]) or is_stricter(row[1], row[2])]


def strings_of(tree):
    sources = [*tree.glob("src/**/*.rs"), *tree.glob("tests/*.rs")]
    found = {text for path in sources for text in inputs.rust_strings(path.read_text(encoding="utf-8"))}
    # A release from before a corpus existed does not have its file.
    corpora = [tree / name for name in CORPORA if (tree / name).exists()]
    return found, [call for path in corpora for call in inputs.corpus(path.read_text(encoding="utf-8"))]


def grouped(rows, most):
    """The shortest `most` inputs of each kind of change, the largest group first."""
    groups = defaultdict(list)
    for policy, call, old, new in rows:
        groups[old, new].append((policy, shown(call)))
    lines = []
    for (old, new), members in sorted(groups.items(), key=lambda group: -len(group[1])):
        lines.append(f"\n{old[0]} ({old[1]}) -> {new[0]} ({new[1]}): {len(members)}")
        # The shortest are the easiest to read, and often the cause of the rest.
        for policy, text in sorted(set(members), key=lambda member: (len(member[1]), member))[:most]:
            lines.append(f"  [{policy}] {text[:300]!r}")
    return lines


def report(rows, stricter, unused, total, base):
    lines = [f"{total} inputs, compared with {base}: {len(stricter)} stricter decisions (never a failure)"]
    lines += grouped(stricter, 5)
    # Last, where a failed run is read first.
    lines.append(f"\n{len(rows)} undeclared weaker decisions")
    lines += grouped(rows, 15)
    lines += [f"note: {at} covers no input" for at in unused]
    if rows:
        lines.append(f"\nFix each one, or declare a false positive fixed on purpose: {DECLARED}/README.md")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--scale", type=float, default=1.0, help="how many random inputs to draw")
    args = parser.parse_args()

    # Where this tree left the base, so what the base gained since is not a loss here.
    base = git("merge-base", args.base, "HEAD").strip()
    declared, problems = parse_declarations(new_declarations(base))
    if problems:
        sys.exit("\n".join(problems))
    if not git("diff", "--name-only", base, "--", "src", "Cargo.toml", "Cargo.lock"):
        print(f"decision-diff: the code is the same as in {args.base}")
        return 0
    WORK.mkdir(parents=True, exist_ok=True)
    tree = checkout(base)
    with ThreadPoolExecutor(2) as pool:
        drivers = list(pool.map(build, ("base", "head"), (tree, ROOT)))
    # A PR that drops a test must not drop its input from the comparison.
    (old_strings, old_calls), (new_strings, new_calls) = strings_of(tree), strings_of(ROOT)
    calls = inputs.generate(old_strings | new_strings, old_calls + new_calls, args.seed, args.scale)
    home, repos = home_fixture()
    threads = max(1, (os.cpu_count() or 2) // 2)
    rows, stricter = [], []
    for policy, repo in repos.items():
        changed = compare(drivers, repo, home, calls, threads)
        # Some rules stop at a time limit, so a busy machine can change one
        # decision. Judge those alone before believing them.
        for _ in range(2):
            changed = compare(drivers, repo, home, [call for call, _, _ in changed], 1) if changed else []
        for call, old, new in changed:
            (rows if is_looser(old, new) else stricter).append((policy, json.loads(call), old, new))
    left, unused = undeclared(rows, declared)
    (WORK / "report.jsonl").write_text("".join(json.dumps(row) + "\n" for row in left), encoding="utf-8")
    (WORK / "stricter.jsonl").write_text("".join(json.dumps(row) + "\n" for row in stricter), encoding="utf-8")
    print(report(left, stricter, unused, len(calls) * len(repos), args.base))
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())
