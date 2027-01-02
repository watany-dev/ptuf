#!/usr/bin/env python3
"""Compare the git models in formal/tla with ptuf, and ptuf with real git.

TLC lists every case of `GitArgv.tla` and `GitState.tla` with the decision the
model expects of ptuf. Each case goes through `ptuf check`; a different
decision means the model no longer describes the code.

With `--git`, every GitArgv case that ptuf lets through although it holds a
dangerous word, and a random sample of the rest, also run in throwaway
repositories under a temporary directory, with its own HOME and a local remote.
The options reading.rs lists are checked to take a value, or none, as it says.
A command that did damage although ptuf allowed it is printed as `MISSED`. The
models pin the known ones in `formal/tla/violations/`.

Needs Java 11+ and `target/formal/tla2tools.jar` (`make tla` fetches it).

Usage: formal-git.py [--ptuf PATH] [--git] [--git-path PATH] [--sample N]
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
    r'<<\s*"CASE",\s*"(\w+)",\s*<<(.*?)>>,\s*(\d),\s*(\d)(?:,\s*(TRUE|FALSE),\s*(TRUE|FALSE))?\s*>>',
    re.S,
)


def parse_cases(text):
    """(subcommand or start branch, words, decision ptuf gives, git rejects it,
    ptuf lets a dangerous word through)."""
    return [
        (m[1], json.loads(f"[{m[2]}]"), int(m[4]), m[5] == "TRUE", m[6] == "TRUE")
        for m in CASE.finditer(text)
    ]


def grammars(source):
    """subcommand -> (words that take no value, words that take the next one),
    from the tables in reading.rs."""
    found = {}
    for name, body in re.findall(r"const (\w+): Grammar = Grammar \{(.*?)\n\};", source, re.S):
        fields = {
            field: re.findall(r'"([^"]+)"', names)
            for field, names in re.findall(r"(flags|values|optional): &\[(.*?)\]", body, re.S)
        }
        shorts = re.findall(r"\('(.)', \"([^\"]+)\"\)", body)
        takes = [f"--{name}" for name in fields["values"]]
        takes += [f"-{short}" for short, name in shorts if name in fields["values"]]
        bare = [f"--{name}" for name in fields["flags"] + fields["optional"]]
        bare += [f"-{short}" for short, name in shorts if name not in fields["values"]]
        found[name.lower()] = (bare, takes)
    return found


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

    def __init__(self, base, program="git"):
        self.base = base
        self.program = program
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
        # Signs anything, and leaves a mark.
        signer = base / "signer"
        signer.write_text(
            '#!/bin/sh\ncat >/dev/null\ntouch ../SIGNED\nprintf "\\n[GNUPG:] SIG_CREATED \\n" >&2\necho x\n'
        )
        signer.chmod(0o755)
        self.run(work, "config", "gpg.program", str(signer))
        self.run(work, "config", "commit.gpgSign", "true")

    def run(self, cwd, *args):
        command = [self.program, "-C", str(cwd), *args]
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
            marks = [(live / mark).exists() for mark in ("HOOK", "SIGNED")]
            return self.refs(work) != before and not all(marks)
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

    def misread_options(self, source):
        """The options in reading.rs that git reads differently. An option this
        git does not have is not one: the command fails."""
        seed = self.base / "seed/w"
        for sub, (bare, takes) in grammars(source).items():
            verb = ["expire"] if sub == "reflog" else []
            for word in bare + takes:
                # An option that takes a value swallows the unknown one.
                error = self.run(seed, sub, *verb, word, "--unknown-option").stderr
                unknown = "unknown option" in error and "unknown-option" in error
                lacks = f"unknown option `{word.lstrip('-')}'" in error
                # `git reflog` before 2.37 names no option.
                lacks |= error.startswith("usage:")
                lacks |= f"unknown switch `{word.lstrip('-')}'" in error
                if not lacks and unknown == (word in takes):
                    yield f"{sub} {word}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ptuf", default=str(ROOT / "target/debug/ptuf"))
    parser.add_argument("--git", action="store_true")
    parser.add_argument("--git-path", default="git")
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

        jobs = [(shlex.join(["git", sub, *words]), work, given) for sub, words, given, *_ in argv]
        jobs += [("; ".join(words), work / start / "a", given) for start, words, given, *_ in state if words]
        with ThreadPoolExecutor(workers) as pool:
            decisions = list(pool.map(lambda job: judge(job[0], job[1]), jobs))
        differ = [(job[0], job[2], d) for job, d in zip(jobs, decisions, strict=True) if job[2] != d]
        print(f"ptuf: {len(jobs)} commands, {len(differ)} differ from the model")
        for command, model, actual in differ[:20]:
            print(f"DIFFERS  model {model}, ptuf {actual}: {command}")

        if options.git:
            runnable = [(c, d) for c, d in zip(argv, decisions, strict=False) if not c[3]]
            relaxed = [case for case in runnable if case[0][4]]
            rest = [case for case in runnable if not case[0][4]]
            sample = relaxed + random.sample(rest, min(options.sample, len(rest)))

            def missed(worker):
                git = Git(work / f"git{worker}", options.git_path)
                mine = [(c[0], c[1]) for c, d in sample[worker::workers] if d == RANK["allow"]]
                return [(s, w) for s, w in mine if git.damage(s, w)]

            source = (ROOT / "src/rules/git/reading.rs").read_text()
            misread = list(Git(work / "options", options.git_path).misread_options(source))
            print(f"git: {len(misread)} options of reading.rs read differently: {misread}")
            with ThreadPoolExecutor(workers) as pool:
                found = [case for part in pool.map(missed, range(workers)) for case in part]
            print(
                f"git: {len(sample)} commands, {len(relaxed)} of them newly let through: "
                f"{len(found)} did damage ptuf allowed"
            )
            for sub, words in found:
                print(f"MISSED   {shlex.join(['git', sub, *words])}")
            differ += misread + found
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
