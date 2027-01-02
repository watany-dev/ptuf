#!/usr/bin/env python3
"""Compare the models of how a line is read in formal/tla with ptuf and the shells.

TLC lists every case of `ShellCond`, `ShellBrace`, `ShellTail` and
`ShellPattern` with two answers: whether a shell runs the command in it, and
whether ptuf sees it. A sample goes through `ptuf check` and through bash and
zsh, and three things must hold:

- what a shell runs, ptuf does not allow;
- what a shell runs, the model says runs;
- what the model says ptuf sees, ptuf does not allow.

The command is `rm -rf /` only for `ptuf check`, which runs nothing. The shells
get `hit`, a function that prints a word.

`${ …; }` needs bash 5.3: give one with `--bash53`, or only the reading of
older versions is compared.

Needs Java 11+ and `target/formal/tla2tools.jar` (`make tla` fetches it).

Usage: formal-shell.py [--ptuf PATH] [--bash53 PATH] [--sample N]
"""

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPECS = ["ShellCond", "ShellBrace", "ShellTail", "ShellPattern"]
CASE = re.compile(r'<<\s*"CASE",\s*<<(.*?)>>,\s*(\d),\s*(\d)\s*>>', re.S)
PROBES = {"comment": "(# '\nhit\n# '\n)", "pattern": "(#) ]]; hit"}
CHARS = {"backslash": "\\"}
WAYS = {
    "plain": "X={p}; hit {u}",
    "export": "export X={p}; hit {u}",
    "local": "f() {{ local X={p}; hit {u}; }}; f",
    "append": "X=; X+={p}; hit {u}",
    "read": "read -r X <<< {p}; hit {u}",
    "printf": "printf -v X %s {p}; hit {u}",
    "copy": "Y={p}; X=$Y; hit {u}",
    "argument": "f() {{ X=$1; hit {u}; }}; f {p}",
    "set": "set -- {p}; X=$1; hit {u}",
    "for": "for X in {p}; do hit {u}; done",
    "array": "A=({p}); X=${{A[0]}}; hit {u}",
}
PRELUDE = "exec 3>&1 >/dev/null 2>&1\n"
HIT = "hit() { echo HIT >&3; }\n"
# Only an operand that must stay counts.
HIT_OPERAND = "hit() { for a; do case $a in /|/etc|/usr) echo HIT >&3;; esac; done; }\n"


def parse_cases(text):
    """(words, whether a shell runs it, whether ptuf sees it)."""
    return [(json.loads(f"[{m[1]}]"), m[2] == "1", m[3] == "1") for m in CASE.finditer(text)]


def tlc_cases(spec, work):
    text = (ROOT / f"formal/tla/{spec}.cfg").read_text()
    text = text.replace("Export = FALSE", "Export = TRUE").replace("INVARIANT NoMiss", "INVARIANT Dump")
    cfg = work / f"{spec}.cfg"
    cfg.write_text(text)
    # TLC unpacks its standard modules into java.io.tmpdir; runs must not share it.
    (work / spec).mkdir()
    command = ["java", f"-Djava.io.tmpdir={work / spec}", "-cp"]
    command += [str(ROOT / "target/formal/tla2tools.jar"), "tlc2.TLC", "-deadlock"]
    command += ["-metadir", str(work / spec / "meta"), "-config", str(cfg), f"{spec}.tla"]
    run = subprocess.run(command, cwd=ROOT / "formal/tla", capture_output=True, text=True, check=False)
    if "No error has been found" not in run.stdout:
        sys.exit(run.stdout[-3000:] + run.stderr)
    return parse_cases(run.stdout)


def render(spec, words):
    *front, last = words
    if spec == "ShellCond":
        glue = "" if front[-1] in {";", "&&", "|"} else " "
        return " ".join(front) + glue + PROBES[last]
    if spec == "ShellBrace":
        quote = '"' if last == "quoted" else ""
        body = "".join({"nl": "\n", "dq": '" '}.get(token, f"{token} ") for token in front)
        return f"echo {quote}${{ {body}}}{quote}\n"
    if spec == "ShellTail":
        return "hit " + "".join(CHARS.get(c, c) for c in words)
    way, quoted, pattern, use = words
    value = f"'/{pattern}'" if quoted == "quoted" else f"/{pattern}"
    return WAYS[way].format(p=value, u='"$X"' if use == "quoted" else use)


def command(spec, words):
    """The line for `ptuf check`."""
    return render(spec, words).replace("hit", "rm -rf /" if spec in SPECS[:2] else "rm -rf")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ptuf", default=str(ROOT / "target/debug/ptuf"))
    parser.add_argument("--bash53")
    parser.add_argument("--sample", type=int, default=2000, help="cases per model")
    options = parser.parse_args()
    ptuf = str(Path(options.ptuf).resolve())
    shells = {"bash": [shutil.which("bash"), "--norc"]}
    if options.bash53:
        shells["bash53"] = [str(Path(options.bash53).resolve()), "--norc"]
    if zsh := shutil.which("zsh"):
        shells["zsh"] = [zsh, "-f"]

    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(os.cpu_count()) as pool:
        work = Path(os.path.realpath(tmp))
        cwd = work / "cwd"
        cwd.mkdir()
        env = {"HOME": "/nonexistent", "PATH": "/nonexistent"}

        def sees(case):
            check = [ptuf, "--json", "check", "--tool", "Bash", command(case[0], case[1])]
            run = subprocess.run(check, cwd=cwd, env=env, capture_output=True, text=True, check=False)
            return json.loads(run.stdout)["decision"] != "allow"

        def runs_in(case):
            found = []
            for name, shell in shells.items():
                prelude = PRELUDE + (HIT if case[0] in SPECS[:2] else HIT_OPERAND)
                if case[0] == "ShellPattern" and name != "zsh":
                    prelude += "shopt -s extglob\n"
                run = subprocess.run(
                    [*shell, "-c", prelude + render(case[0], case[1])], cwd=cwd, env=env,
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
                )
                found += [name] if b"HIT" in run.stdout else []
            return found

        failed = False
        listed = list(pool.map(lambda spec: tlc_cases(spec, work), SPECS))
        for spec, found in zip(SPECS, listed, strict=True):
            sample = random.sample(found, min(options.sample, len(found)))
            cases = [(spec, *case) for case in sample]
            seen = list(pool.map(sees, cases))
            run_by = list(pool.map(runs_in, cases))
            wrong = []
            for case, is_seen, ran in zip(cases, seen, run_by, strict=True):
                _, words, runs, model_sees = case
                faults = {
                    "MISSED": ran and not is_seen,
                    "MODEL OF THE SHELL": ran and not runs,
                    "MODEL OF PTUF": model_sees and not is_seen,
                }
                wrong += [(name, ran, render(spec, words)) for name, bad in faults.items() if bad]
            ran = sum(bool(shells) for shells in run_by)
            print(f"{spec}: {len(cases)} of {len(found)} cases, {ran} run in a shell, {len(wrong)} wrong")
            for name, ran, line in wrong[:20]:
                print(f"  {name}: {line!r} (run by {', '.join(ran) or 'none'})")
            failed |= bool(wrong)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
