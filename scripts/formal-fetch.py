#!/usr/bin/env python3
"""Compare the FetchRun model in formal/tla with ptuf, and with bash.

TLC lists every line of `FetchRun` with what the model says of it: whether a
downloaded file runs, and whether ptuf asks. Each line goes through `ptuf
check`; a different decision means the model no longer describes the code.

With `--real`, a random sample is also run by bash in an empty directory, to
check the model's idea of what runs. Nothing is downloaded: `curl` is a
stand-in that hands out a script, which prints a marker.

Needs Java 11+ and `target/formal/tla2tools.jar` (`make tla` fetches it).

Usage: formal-fetch.py [--ptuf PATH] [--real] [--sample N]
"""

import argparse
import json
import os
import random
import re
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASE = re.compile(r'<<\s*"CASE",\s*<<(.*?)>>,\s*(\d),\s*(\d)\s*>>', re.S)
MARKER = "HIT42"
URL = "http://h/i"

# `{t}` is the other directory.
COMMANDS = {
    "curl -o x": f"curl {URL} -o x",
    "curl > x": f"curl {URL} > x",
    "curl | tee x": f"curl {URL} | tee x",
    "curl -o y": f"curl {URL} -o y",
    "curl -o T/x": f"curl {URL} -o {{t}}/x",
    "curl -o $F": f'curl {URL} -o "$F"',
    "curl -o a": f"curl {URL}.tar -o a",
    "curl | tar x": f"curl {URL}.tar | tar x",
    "curl | tar x -C T": f"curl {URL}.tar | tar x -C {{t}}",
    "tar x a": "tar xf a",
    "{ curl; } > x": f"{{ curl {URL}; }} > x",
    "install x y": "install -m755 x y",
    "cp x T": "cp x {t}/",
    "{ cat x; } > y": "{ cat x; } > y",
    "cd T": "cd {t}",
    "echo > x": "echo : > x",
    "echo > z": "echo : > z",
    "./x": "chmod +x x; ./x",
    "cat x | python": "cat x | python3",
    "find x -exec bash": r"find . -name x -exec bash {} \;",
    "bash T/x": "bash {t}/x",
    "(cd T; bash x)": "(cd {t}; bash x)",
    "bash $F": 'bash "$F"',
    "f() bash x": "f() { bash x; }",
    "trap bash x": "trap 'bash x' EXIT",
}

STAND_INS = {
    # Any arguments: only the URL and `-o` matter.
    "curl": """#!/bin/bash
body=PAYLOAD; [[ $1 == *.tar ]] && body=ARCHIVE
if [[ $2 == -o ]]; then [[ -n $3 ]] && cat "$body" > "$3"; else cat "$body"; fi
""",
    # The script is for bash, so python has to be one.
    "python3": "#!/bin/bash\nexec bash -s\n",
}


def parse_cases(text):
    """(statements, whether a download runs, whether ptuf asks)."""
    found = CASE.finditer(text)
    return [(json.loads(f"[{m[1]}]"), m[2] == "1", m[3] == "1") for m in found]


def render(statements, other="/t"):
    commands = (COMMANDS.get(s, s).replace("{t}", other) for s in statements)
    return "; ".join(commands)


def tlc_cases(work):
    config = (ROOT / "formal/tla/FetchRun.cfg").read_text()
    config = config.replace("Export = FALSE", "Export = TRUE").replace("NoMiss", "Dump")
    (work / "FetchRun.cfg").write_text(config)
    command = ["java", f"-Djava.io.tmpdir={work}", "-cp"]
    command += [str(ROOT / "target/formal/tla2tools.jar"), "tlc2.TLC", "-deadlock"]
    command += ["-metadir", str(work / "meta"), "-config", str(work / "FetchRun.cfg")]
    command += ["FetchRun.tla"]
    run = subprocess.run(
        command, cwd=ROOT / "formal/tla", capture_output=True, text=True, check=False
    )
    if "No error has been found" not in run.stdout:
        sys.exit(run.stdout[-3000:] + run.stderr)
    return [case for case in parse_cases(run.stdout) if case[0]]


class Real:
    """Runs lines with bash, each in directories of its own."""

    def __init__(self, work):
        self.work = work
        self.bin = work / "bin"
        self.bin.mkdir(parents=True)
        payload, archive = work / "payload", work / "archive"
        payload.write_text("#!/bin/bash\necho HIT$((6*7))\n")
        with tarfile.open(archive, "w") as tar:
            tar.add(payload, "x")
        for name, text in STAND_INS.items():
            text = text.replace("PAYLOAD", str(payload)).replace("ARCHIVE", str(archive))
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)

    def runs(self, statements):
        with tempfile.TemporaryDirectory(dir=self.work) as case:
            start, other = Path(case, "w"), Path(case, "t")
            start.mkdir()
            other.mkdir()
            run = subprocess.run(
                ["bash", "-c", render(statements, str(other))],
                check=False,
                cwd=start,
                env={"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": case},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=30,
            )
            return MARKER.encode() in run.stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ptuf", default=str(ROOT / "target/debug/ptuf"))
    parser.add_argument("--real", action="store_true")
    parser.add_argument("--sample", type=int, default=3000)
    options = parser.parse_args()
    ptuf = str(Path(options.ptuf).resolve())
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(os.cpu_count()) as pool:
        work = Path(tmp).resolve()
        (work / "cwd").mkdir()
        # A `cd` to a directory that is not there may fail.
        other = work / "other"
        other.mkdir()
        cases = tlc_cases(work)

        def asks(case):
            check = [ptuf, "--json", "check", "--tool", "Bash", render(case[0], str(other))]
            env = {"HOME": "/nonexistent", "PATH": os.environ["PATH"]}
            run = subprocess.run(
                check, cwd=work / "cwd", env=env, capture_output=True, text=True, check=False
            )
            return json.loads(run.stdout)["decision"] != "allow"

        wrong = [(c, d) for c, d in zip(cases, pool.map(asks, cases), strict=True) if c[2] != d]
        print(f"ptuf: {len(cases)} lines, {len(wrong)} differ from the model")
        for (statements, _, model), actual in wrong[:20]:
            print(f"DIFFERS  model {model}, ptuf {actual}: {render(statements)!r}")

        differ = []
        if options.real:
            real = Real(work / "real")
            sample = random.sample(cases, min(options.sample, len(cases)))
            results = pool.map(lambda case: real.runs(case[0]), sample)
            differ = [(c, r) for c, r in zip(sample, results, strict=True) if c[1] != r]
            print(f"bash: {len(sample)} lines, {len(differ)} differ from the model")
            for (statements, model, _), actual in differ[:20]:
                print(f"DIFFERS  model {model}, bash {actual}: {render(statements)!r}")
    return 1 if wrong or differ else 0


if __name__ == "__main__":
    sys.exit(main())
