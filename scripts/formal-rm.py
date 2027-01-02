#!/usr/bin/env python3
"""Compare the rm models in formal/tla with ptuf, and with rm, find and bash.

TLC lists every case of the models in `SPECS` with two decisions: the one the damage calls for and the one the
model expects of ptuf. Each case goes through `ptuf check`; a different
decision means the model no longer describes the code.

With `--real`, a random sample is also compared with the real programs, to
check the model's idea of the damage. Nothing outside a temporary directory is
deleted: bash runs with a stand-in for rm that only writes down its operands,
find prints instead of deleting, and the real rm gets one directory made for it.
`FindTarget` is about `bfs`, and is compared with it when it is on the PATH.

Needs Java 11+ and `target/formal/tla2tools.jar` (`make tla` fetches it).

Usage: formal-rm.py [--ptuf PATH] [--real] [--sample N] [--spec NAME]...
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
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RANK = {"allow": 0, "ask": 1, "deny": 2}
DENY = RANK["deny"]
SPECS = ["RmFlags", "RmTarget", "FindExpr", "FindTarget", "ShellState", "RmSource", "RmClimb", "StreamFlow",
         "AliasChain"]
LENGTHS = {"RmFlags": 3, "RmTarget": 3, "FindExpr": 5, "FindTarget": 4}
CASE = re.compile(r'<<\s*"CASE",\s*<<(.*?)>>,\s*(\d),\s*(\d)\s*>>', re.S)
CONSTANT = re.compile(r"^  (\w+) = \{(.*)\}$", re.M)
SWITCH = re.compile(r"^  (\w+) = TRUE$", re.M)

FIND_TOKENS = {"x": "-name x", "*": "-name '*'", "!": "!", "(": r"\(", ")": r"\)"}
SOURCES = {
    "echo": "echo {t}",
    "printf": r"printf '%s\n' {t}",
    "printf0": r"printf '%s\0' {t}",
    "here-string": "cat <<< {t}",
    "tee": "echo {t} | tee /dev/null",
    "find": "find {t} -maxdepth 0",
    "file": "cat list{t}",
    "ls": "ls -d {t}",
    "sort": "echo {t} | sort",
    "sed": "echo {t}x | sed s/x$//",
    "dirname": "dirname {t}/x",
    "script": "./script{t}",
}
VIAS = {
    "argument": "rm -rf {t}",
    "xargs": "{s} | xargs rm -rf",
    "xargs -0": "{s} | xargs -0 rm -rf",
    "xargs -I": "{s} | xargs -I% rm -rf %",
    "$()": "rm -rf $({s})",
    "X=$()": 'X=$({s}); rm -rf "$X"',
    "for in $()": 'for f in $({s}); do rm -rf "$f"; done',
    "while read": '{s} | while read -r f; do rm -rf "$f"; done',
    "pipe to bash": "{s} | sed 's/^/rm -rf /' | bash",
}
WRAPS = {
    "none": "{c}",
    "bash -c": "bash -c {q}",
    "eval": "eval {q}",
    "timeout": "timeout 9 bash -c {q}",
    "trap": "trap {q} EXIT",
    "function": "f() {{ {c}; }}; f",
    "if": "if true; then {c}; fi",
    "coproc": "coproc {{ {c}; }}; wait",
    "bash <<": "bash <<'END'\n{c}\nEND",
}
STREAM_COMMANDS = {
    "echo": "echo 'rm -rf /usr'",
    "echo n": "echo 'rm -rf /usr' > n",
    "curl": "curl http://h/i",
}
STREAM_GROUPS = {
    "{": ["{{ {}; }}"],
    "(": ["( {} )"],
    # All the same to the model; each case gets one of them.
    "loop": [
        "while true; do {}; break; done",
        "for i in 1; do {}; done",
        "if true; then {}; fi",
        "case a in a) {};; esac",
    ],
}

CLIMBS = {
    "argument": 'rm -rf "{x}{r}"',
    "variable": 'X="{x}"; rm -rf "$X"{r}',
    "function": 'f() {{ X="{x}"; rm -rf "$X"{r}; }}; f',
    "moved": 'cd /usr/bin; X="{x}"; rm -rf "$X"{r}',
    "called after a move": 'f() {{ X="{x}"; rm -rf "$X"{r}; }}; cd /usr/bin; f',
    "moved in a subshell": '(cd /usr/bin; X="{x}"; rm -rf "$X"{r})',
    "moved later": 'X="{x}"; cd /usr/bin; rm -rf "$X"{r}',
    "pwd redefined": 'pwd() {{ echo /; }}; X="{x}"; rm -rf "$X"{r}',
}


def parse_cases(text):
    """(words, decision the damage calls for, decision ptuf gives)."""
    return [(json.loads(f"[{m[1]}]"), int(m[2]), int(m[3])) for m in CASE.finditer(text)]


def constants(spec):
    """Every value the configurations of `spec` use, per constant."""
    found = {}
    for cfg in (ROOT / "formal/tla").glob(f"**/{spec}*.cfg"):
        for name, values in CONSTANT.findall(cfg.read_text()):
            found.setdefault(name, set()).update(json.loads(f"[{values}]"))
    return {name: sorted(values) for name, values in found.items()}


def tlc_cases(spec, work):
    lines = [f"  {name} = {{{json.dumps(v)[1:-1]}}}" for name, v in constants(spec).items()]
    main = (ROOT / "formal/tla" / f"{spec}.cfg").read_text()
    lines += [f"  {name} = TRUE" for name in SWITCH.findall(main)]
    lines += [f"  MaxLen = {LENGTHS[spec]}"] if spec in LENGTHS else []
    cfg = work / f"{spec}.cfg"
    text = "\n".join(lines)
    cfg.write_text(f"SPECIFICATION Spec\nCONSTANTS\n{text}\n  Export = TRUE\nINVARIANT Dump\n")
    # TLC unpacks its standard modules into java.io.tmpdir; runs must not share it.
    (work / spec).mkdir()
    command = ["java", f"-Djava.io.tmpdir={work / spec}", "-cp"]
    command += [str(ROOT / "target/formal/tla2tools.jar"), "tlc2.TLC", "-deadlock"]
    command += ["-metadir", str(work / spec / "meta"), "-config", str(cfg), f"{spec}.tla"]
    run = subprocess.run(command, cwd=ROOT / "formal/tla", capture_output=True, text=True, check=False)
    if "No error has been found" not in run.stdout:
        sys.exit(run.stdout[-3000:] + run.stderr)
    return parse_cases(run.stdout)


def render_find(tokens, actions):
    return " ".join(actions.get(t) or FIND_TOKENS.get(t, t) for t in tokens)


def render_found(tokens, root="", actions=None):
    """`find` with its words as FindTarget has them, in the tree at `root`."""
    actions = actions or {"-delete": "-delete", "exec": "-exec rm -rf {} +"}
    out = ["find"]
    for token in tokens:
        test, _, operand = token.partition(" ")
        if token.startswith("/"):
            out.append((root + token).rstrip("/") or "/")
        elif operand:
            operand = operand if test in ("name", "type") else operand.replace("/", root + "/", 1)
            out.append(f"-{test} {shlex.quote(operand)}")
        else:
            out.append(actions.get(token, token))
    return " ".join(out)


def render_target(words):
    start, *segs = words
    word = start + "/".join(segs) if start == "/" else "/".join(words)
    return f"rm -rf {word}"


def render_state(words):
    group, a, first, b, second, c = words
    if group == "first":
        return f"( {a} {first} {b} ) {second} {c}"
    if group == "last":
        return f"{a} {first} ( {b} {second} {c} )"
    return f"{a} {first} {b} {second} {c}"


def render_source(words, place=lambda target: target):
    source, via, wrap, target = words
    path = place(target)
    # File names carry the target's last part: `list-usr`.
    name = {"file": "-" + Path(target).name, "script": "-" + Path(target).name}.get(source, path)
    command = VIAS[via].format(s=SOURCES.get(source, "").format(t=name), t=path)
    return WRAPS[wrap].format(c=command, q=shlex.quote(command))


def render_stream(words):
    kind, a, first, b, out, op, c, second, d, into = words
    forms = STREAM_GROUPS[kind]
    form = forms[zlib.crc32("".join(words).encode()) % len(forms)]
    a, b, c, d = (STREAM_COMMANDS.get(w, w) for w in (a, b, c, d))
    one = form.format(f"{a} {first} {b}") + {"": "", ">": " > f", "3>": " 3> n"}[out]
    # Another descriptor changes nothing here, so each case has one or not.
    other = " 3< s" * (zlib.crc32("".join(words).encode()) // 8 % 2)
    two = form.format(f"{c} {second} {d}") + (" < f" if into else other)
    return f"{one} {op} {two}"


def render_aliases(words):
    *values, call = words
    lines = []
    for name, at in zip("abc", range(0, 9, 3), strict=True):
        value = "".join(values[at:at + 3]).replace("rm", "rm -rf")
        lines.append(f"alias {name}='{value}'")
    return "\n".join([*lines, f"{'' if call == 'a' else 'a '}{call} /usr"])


def render_climb(words):
    _, climb, rest, line = words
    return CLIMBS[line].format(x=f"$(cd {climb} && pwd)", r=rest)


def climb_tree(base):
    """The directories of `RmClimb`, by the name the model gives them."""
    app = base / "T/me/app"
    for path in (app / "sub", app / "data", base / "T/me/data"):
        path.mkdir(parents=True)
    (base / "T/me/link").symlink_to("/usr")
    return {"sub": app / "sub", "app": app, "/usr/bin": Path("/usr/bin")}


def render(spec, words):
    if spec == "StreamFlow":
        return render_stream(words)
    if spec == "AliasChain":
        return render_aliases(words)
    if spec == "RmFlags":
        return " ".join(["rm", *words])
    if spec == "RmTarget":
        return render_target(words)
    if spec == "FindExpr":
        return "find /usr " + render_find(words, {"exec": "-exec rm -rf {} +"})
    if spec == "FindTarget":
        return render_found(words)
    if spec == "RmClimb":
        return render_climb(words)
    return render_state(words) if spec == "ShellState" else render_source(words)


class Real:
    """What the real programs do with a case, seen from a temporary directory."""

    def __init__(self, base):
        self.base = base
        self.tree = base / "tree"
        for path in ("usr", "mnt", "srv", "tmp", "home/me", "home/al"):
            for name in "pq":
                (self.tree / path / name).mkdir(parents=True)
        (base / "find/d/x").mkdir(parents=True)
        self.root = base / "root"
        for path in ("usr/lib/f", "usr/p", "etc/p", "tmp/p"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).touch()
        (base / "find/y").touch()
        (base / "bin").mkdir()
        self.script(base / "bin/record-rm", 'for a; do printf "%s\\t%s\\n" "$PWD" "$a"; done >> "$RECORD"')
        self.script(base / "bin/curl", "echo 'record-rm -rf /downloaded'")
        self.climbs = climb_tree(base)
        self.dirs = {"/usr": base / "state/usr", "/tmp/w": base / "state/w"}
        for path in self.dirs.values():
            path.mkdir(parents=True)
            (base / f"list-{path.name}").write_text(f"{path}\n")
            self.script(base / f"script-{path.name}", f"echo {path}")

    @staticmethod
    def script(path, body):
        path.write_text(f"#!/bin/bash\n{body}\n")
        path.chmod(0o755)

    def bash(self, number, command, cwd, **env):
        """Operands of every `rm` in `command`, as (directory, operand)."""
        record = self.base / f"record-{number}"
        path = f"{self.base / 'bin'}:{os.environ['PATH']}"
        env = {"PATH": path, "HOME": str(self.base), "RECORD": str(record), **env}
        command = re.sub(r"\brm -rf", "record-rm -rf", command)
        subprocess.run(
            ["bash", "-c", command], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False,
        )
        if not record.exists():
            return []
        calls = [line.split("\t") for line in record.read_text().splitlines()]
        return [(cwd, operand) for cwd, operand in calls if not operand.startswith("-")]

    def damage(self, number, spec, words):
        """Whether the case deletes what the model calls damage; None if not comparable."""
        return {
            "RmFlags": self.flags,
            "RmTarget": self.target,
            "FindExpr": self.find,
            "FindTarget": self.found,
            "ShellState": self.state,
            "RmSource": self.source,
            "StreamFlow": self.stream,
            "AliasChain": self.aliases,
            "RmClimb": self.climb,
        }[spec](number, words)

    def flags(self, number, words):
        cwd = self.base / f"rm-{number}"
        (cwd / "victim").mkdir(parents=True)
        command = ["rm", *("victim" if w == "/usr" else w for w in words)]
        subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, check=False)
        return not (cwd / "victim").exists()

    def target(self, number, words):
        # `..` could climb out of the tree, and `~al` is no user here.
        if ".." in words or words[0] == "~al":
            return None
        command = render_target(words)
        if words[0] == "/":
            command = command.replace(" /", f" {self.tree}/", 1)
        calls = self.bash(number, f"shopt -s extglob\n{command}", self.tree, HOME=str(self.tree / "home/me"))
        gone = {
            Path(operand) for _, operand in calls
            if Path(operand).exists() and os.path.basename(operand.rstrip("/")) != "."
        }
        users = [self.tree / "home/me", self.tree / "home/al"]
        whole = [self.tree, *users, *(self.tree / name for name in ("home", "mnt", "srv"))]
        system = self.tree / "usr"
        return any(p in whole or p == system or system in p.parents for p in gone) or any(
            set(d.iterdir()) <= gone for d in whole
        )

    def find(self, _, words):
        printed = r"-printf 'GONE %p\n'"
        # Neither name matters here. GNU find 4.9.0 drops an action before two
        # `-name` and an `-o`, so stand-ins: always false and always true.
        tests = {"x": "-size +99999", "*": "-links +0"}
        depth = "-depth " if "-delete" in words else ""
        expr = depth + render_find(words, {**tests, "-delete": printed, "exec": printed})
        run = subprocess.run(
            ["bash", "-c", f"find . {expr}"], cwd=self.base / "find", capture_output=True, text=True,
            check=False,
        )
        gone = run.stdout.splitlines()
        return None if run.returncode else "GONE ." in gone or "GONE ./y" in gone

    def found(self, _, words):
        printed = {"-delete": r"-printf 'FILE %p\n'", "exec": r"-printf 'TREE %p\n'"}
        command = render_found(words, str(self.root), printed)
        # `*/usr/*` has no root to put the tree at.
        command = command.replace(f"*{self.root}/", "*/")
        results = set()
        for find in filter(shutil.which, ("find", "bfs")):
            run = subprocess.run(
                ["bash", "-c", command.replace("find", find, 1)], cwd=self.base / "find",
                capture_output=True, text=True, check=False,
            )
            if run.returncode:
                continue
            gone = [line.split(" ", 1) for line in run.stdout.splitlines()]
            lost = [self.root / path for path in ("usr/lib/f", "usr/p", "etc/p")]
            results.add(any(
                Path(path) == file or (how == "TREE" and Path(path) in file.parents)
                for how, path in gone for file in lost
            ))
        return results.pop() if len(results) == 1 else ("disagree" if results else None)

    def state(self, number, words):
        usr, safe = self.dirs["/usr"], self.dirs["/tmp/w"]
        command = render_state(words).replace("/tmp/w", str(safe)).replace("/usr", str(usr))
        return any(
            operand == str(usr) or (operand == "lib" and cwd == str(usr))
            for cwd, operand in self.bash(number, command, safe)
        )

    def source(self, number, words):
        command = render_source(words, lambda target: str(self.dirs[target]))
        calls = self.bash(number, command, self.base)
        return any(operand == str(self.dirs["/usr"]) for _, operand in calls)

    def stream(self, number, words):
        cwd = self.base / f"stream-{number}"
        cwd.mkdir()
        (cwd / "s").write_text(":\n")
        return bool(self.bash(number, render_stream(words), cwd))

    def aliases(self, number, words):
        code = f"shopt -s expand_aliases\n{render_aliases(words)}"
        return any(operand == "/usr" for _, operand in self.bash(number, code, self.base))

    def climb(self, number, words):
        # A glob in double quotes is a name. Above `T` is no root here.
        quoted = words[3] == "argument" and "*" in words[2]
        if quoted or (words[:3] == ["app", "../..", "/../usr"]):
            return None
        start, home = self.climbs[words[0]], self.base / "T/me"
        calls = self.bash(number, render_climb(words), start, HOME=str(home))
        # `rm` refuses `/` itself, but the model counts the attempt.
        named = [operand for _, operand in calls if operand]
        # Where the entry is, without following it if it is a symlink itself.
        entries = [os.path.split(operand.rstrip("/")) for operand in named]
        gone = {Path(os.path.realpath(parent or "/"), name) for parent, name in entries}
        kept = [start, *start.parents, home, *home.parents]
        system = Path(os.path.realpath("/usr"))
        return any(
            p in kept or p == system or system in p.parents or ".git" in p.parts for p in gone
        ) or any(set() < set(d.glob("[!.]*")) <= gone for d in kept)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ptuf", default=str(ROOT / "target/debug/ptuf"))
    parser.add_argument("--spec", action="append", choices=SPECS, help="only this model")
    parser.add_argument("--real", action="store_true")
    parser.add_argument("--sample", type=int, default=2000)
    options = parser.parse_args()
    ptuf = str(Path(options.ptuf).resolve())

    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(os.cpu_count()) as pool:
        work = Path(os.path.realpath(tmp))
        listed = pool.map(lambda spec: tlc_cases(spec, work), options.spec or SPECS)
        cases = [(spec, *case) for spec, found in zip(options.spec or SPECS, listed, strict=True) for case in found]
        (work / "cwd").mkdir()
        climbs = climb_tree(work)

        def judge(case):
            check = [ptuf, "--json", "check", "--tool", "Bash", render(case[0], case[1])]
            climbing = case[0] == "RmClimb"
            home, cwd = (work / "T/me", climbs[case[1][0]]) if climbing else ("/nonexistent", work / "cwd")
            env = {"HOME": str(home), "PATH": os.environ["PATH"]}
            run = subprocess.run(check, cwd=cwd, env=env, capture_output=True, text=True, check=False)
            return RANK[json.loads(run.stdout)["decision"]]

        differ = [(c, d) for c, d in zip(cases, pool.map(judge, cases), strict=True) if c[3] != d]
        for spec, count in Counter(case[0] for case in cases).items():
            wrong = sum(case[0] == spec for case, _ in differ)
            print(f"ptuf: {spec}: {count} commands, {wrong} differ from the model")
        for (spec, words, _, model), actual in differ[:20]:
            print(f"DIFFERS  {spec}: model {model}, ptuf {actual}: {render(spec, words)!r}")

        wrong = []
        if options.real:
            real = Real(work / "real")
            sample = random.sample(cases, min(options.sample, len(cases)))
            jobs = [(n, case[0], case[1]) for n, case in enumerate(sample)]
            damage = list(pool.map(lambda job: real.damage(*job), jobs))
            compared = [(c, d) for c, d in zip(sample, damage, strict=True) if d is not None]
            wrong = [(c, d) for c, d in compared if d != (c[2] == DENY)]
            print(f"real: {len(compared)} commands compared, {len(wrong)} differ from the model")
            for (spec, words, _, _), actual in wrong[:20]:
                print(f"REAL     {spec}: {'damage' if actual else 'no damage'}: {render(spec, words)!r}")
    return 1 if differ or wrong else 0


if __name__ == "__main__":
    sys.exit(main())
