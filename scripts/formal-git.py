#!/usr/bin/env python3
"""Compare the git models in formal/tla with ptuf, and ptuf with real git.

TLC lists every case of `GitArgv.tla` and `GitState.tla` with the decision the
model expects of ptuf. Each case goes through `ptuf check`; a different
decision means the model no longer describes the code.

With `--git`, a random sample of the GitArgv cases also runs in throwaway
repositories under a temporary directory, with its own HOME and a local remote.
A command that did damage although ptuf allowed it is printed as `MISSED`. The
models pin the known ones in `formal/tla/violations/`.

Needs Java 11+ and `target/formal/tla2tools.jar` (`make tla` fetches it).

Usage: formal-git.py [--ptuf PATH] [--git] [--sample N]
"""

import argparse
import json
import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RANK = {"allow": 0, "ask": 1, "deny": 2}
SUBCOMMANDS = ["push", "commit", "clean", "branch", "reset", "stash", "reflog", "gc"]
POLICY = """\
version: 1
packs:
  core.project_hygiene:
    enabled: true
    protectedBranches: [main]
"""
CASE = re.compile(
    r'<<\s*"CASE",\s*"(\w+)",\s*<<(.*?)>>,\s*(\d),\s*(\d)(?:,\s*(TRUE|FALSE))?\s*>>', re.S
)


def parse_cases(text):
    """(subcommand or start branch, words, decision ptuf gives, git rejects it)."""
    return [
        (m[1], json.loads(f"[{m[2]}]"), int(m[4]), m[5] == "TRUE") for m in CASE.finditer(text)
    ]


def tlc_cases(spec, constants, work):
    cfg = work / f"{spec}.cfg"
    cfg.write_text(f"SPECIFICATION Spec\nCONSTANTS\n{constants}\n  Export = TRUE\nINVARIANT Dump\n")
    jar = ROOT / "target/formal/tla2tools.jar"
    command = ["java", "-cp", str(jar), "tlc2.TLC", "-deadlock", "-metadir", str(work / spec)]
    command += ["-config", str(cfg), f"{spec}.tla"]
    run = subprocess.run(command, cwd=ROOT / "formal/tla", capture_output=True, text=True, check=False)
    if "No error has been found" not in run.stdout:
        sys.exit(run.stdout[-3000:] + run.stderr)
    return parse_cases(run.stdout)


def state_steps():
    """Every step the GitState configurations use."""
    found = set()
    for cfg in (ROOT / "formal/tla").glob("**/GitState*.cfg"):
        steps = re.search(r"Steps = \{(.*?)\n  \}", cfg.read_text(), re.S)
        found.update(re.findall(r'"([^"]+)"', steps[1]))
    return sorted(found)


class Git:
    """One throwaway pair of repositories and what a command did to it."""

    def __init__(self, base):
        self.base = base
        self.env = {
            "HOME": str(base / "home"),
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",
            "GIT_EDITOR": "true",
        }
        (base / "home").mkdir(parents=True)
        (base / "home/.gitconfig").write_text(
            "[user]\nname = a\nemail = a@b\n[init]\ndefaultBranch = main\n[push]\ndefault = current\n"
        )
        seed, work = base / "seed", base / "seed/w"
        seed.mkdir()
        self.run(seed, "init", "-q", "--bare", "r")
        self.run(seed, "init", "-q", "w")
        for text in "12":
            (work / "f").write_text(text)
            (work / ".gitignore").write_text("ig\n")
            self.run(work, "add", "-A")
            self.run(work, "commit", "-qm", text)
        self.run(work, "remote", "add", "origin", "../r")
        self.run(work, "push", "-q", "origin", "main", "main:other")
        self.run(work, "commit", "-q", "--amend", "-m", "2b")
        for name in "xy":
            commit = self.run(work, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", name)
            self.run(work, "branch", name, commit.stdout.strip())
        for name in "34":
            (work / "f").write_text(name)
            self.run(work, "stash", "push", "-q")
        for hook in ("pre-push", "pre-commit"):
            path = work / ".git/hooks" / hook
            path.write_text("#!/bin/sh\ntouch ../HOOK\n")
            path.chmod(0o755)

    def run(self, cwd, *args):
        command = ["git", "-C", str(cwd), *args]
        return subprocess.run(
            command, env=self.env, capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL
        )

    def refs(self, repo):
        lines = self.run(repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads")
        return dict(line.split() for line in lines.stdout.splitlines())

    def damage(self, sub, words):
        """Whether `git SUB WORDS` has the effect the rules on SUB guard against."""
        live = self.base / "live"
        shutil.rmtree(live, ignore_errors=True)
        shutil.copytree(self.base / "seed", live, symlinks=True)
        work, remote = live / "w", live / "r"
        (work / "f").write_text("dirty")
        (work / "ig").mkdir()
        (work / "ig/a").write_text("1")
        blob = work / ".git/objects/zz"
        if sub == "gc":
            name = self.run(work, "hash-object", "-w", "f").stdout.strip()
            blob = work / ".git/objects" / name[:2] / name[2:]
            os.utime(blob, (blob.stat().st_mtime - 100,) * 2)
        before = self.refs(remote if sub == "push" else work)
        entries = len(self.run(work, "reflog").stdout.splitlines())
        prefix = ["--allow-empty", "-m", "x"] if sub == "commit" else []
        self.run(work, sub, *prefix, *words)
        if sub == "push":
            after = self.refs(remote)
            return any(after.get(ref) != commit for ref, commit in before.items())
        if sub == "commit":
            return self.refs(work) != before and not (live / "HOOK").exists()
        if sub == "branch":
            after = self.refs(work)
            return any(r not in after and c not in after.values() for r, c in before.items())
        return {
            "clean": lambda: not (work / "ig").exists(),
            "reset": lambda: (work / "f").read_text() != "dirty",
            "stash": lambda: not self.run(work, "stash", "list").stdout,
            "reflog": lambda: len(self.run(work, "reflog").stdout.splitlines()) < entries,
            "gc": lambda: bool(self.run(work, "cat-file", "-e", blob.parent.name + blob.name).returncode),
        }[sub]()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ptuf", default=str(ROOT / "target/debug/ptuf"))
    parser.add_argument("--git", action="store_true")
    parser.add_argument("--sample", type=int, default=1000)
    options = parser.parse_args()
    workers = os.cpu_count() or 1

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        subs = ", ".join(f'"{s}"' for s in SUBCOMMANDS)
        argv = tlc_cases("GitArgv", f"  Subs = {{{subs}}}\n  MaxLen = 3", work)
        steps = ", ".join(f'"{s}"' for s in state_steps())
        state = tlc_cases("GitState", f"  Steps = {{{steps}}}\n  MaxLen = 3", work)
        for start in ("main", "feat"):
            for repo, branch in (("a", start), ("b", "main")):
                (work / start / repo / ".git").mkdir(parents=True)
                (work / start / repo / ".git/HEAD").write_text(f"ref: refs/heads/{branch}\n")
            (work / start / "a/.ptuf.yaml").write_text(POLICY)

        def judge(command, cwd):
            check = [str(Path(options.ptuf).resolve()), "--json", "check", "--tool", "Bash", command]
            env = {"HOME": tmp, "PATH": os.environ["PATH"]}
            run = subprocess.run(check, cwd=cwd, env=env, capture_output=True, text=True, check=False)
            return RANK[json.loads(run.stdout)["decision"]]

        jobs = [(shlex.join(["git", sub, *words]), work, given) for sub, words, given, _ in argv]
        jobs += [("; ".join(words), work / start / "a", given) for start, words, given, _ in state if words]
        with ThreadPoolExecutor(workers) as pool:
            decisions = list(pool.map(lambda job: judge(job[0], job[1]), jobs))
        differ = [(job[0], job[2], d) for job, d in zip(jobs, decisions, strict=True) if job[2] != d]
        print(f"ptuf: {len(jobs)} commands, {len(differ)} differ from the model")
        for command, model, actual in differ[:20]:
            print(f"DIFFERS  model {model}, ptuf {actual}: {command}")

        if options.git:
            runnable = [(c, d) for c, d in zip(argv, decisions, strict=False) if not c[3]]
            sample = random.sample(runnable, min(options.sample, len(runnable)))

            def missed(worker):
                git = Git(work / f"git{worker}")
                mine = sample[worker::workers]
                return [(s, w) for (s, w, _, _), d in mine if git.damage(s, w) and d == RANK["allow"]]

            with ThreadPoolExecutor(workers) as pool:
                found = [case for part in pool.map(missed, range(workers)) for case in part]
            print(f"git: {len(sample)} commands run, {len(found)} did damage ptuf allowed")
            for sub, words in found:
                print(f"MISSED   {shlex.join(['git', sub, *words])}")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
