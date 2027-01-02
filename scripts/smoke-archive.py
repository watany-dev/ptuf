#!/usr/bin/env python3
"""Run the ptuf that a release archive holds, before anything is published.

The Release workflow calls this on the runner that built the archive: on a PR
that touches the packaging, and again on the tag. It also checks that
`cargo binstall` will find the binary where Cargo.toml says it is.

Usage: smoke-archive.py DIR TARGET    DIR holds ptuf-TARGET.tar.gz or .zip
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# (arguments, exit code); `check` exits 2 on a deny.
CHECKS = [
    (["check", "--tool", "Bash", "ls -la"], 0),
    (["check", "--tool", "Bash", "rm -rf /"], 2),
]


def binstall_path(binstall, target):
    """Where `cargo binstall` looks for the binary inside the archive."""
    values = {"name": "ptuf", "bin": "ptuf", "target": target, "binary-ext": ".exe" if "windows" in target else ""}
    template = {**binstall, **binstall.get("overrides", {}).get(target, {})}["bin-dir"]
    return re.sub(r"\{ *([\w-]+) *\}", lambda match: values[match[1]], template)


def problems(run, version):
    """`run(args)` returns the exit code and stdout of the unpacked binary."""
    code, out = run(["--version"])
    if code != 0 or version not in out.split():
        yield f"--version: exit {code}, {out.strip()!r}, expected {version}"
    for args, expected in CHECKS:
        code, _ = run(args)
        if code != expected:
            yield f"{' '.join(args)}: exit {code}, expected {expected}"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    folder, target = Path(sys.argv[1]), sys.argv[2]
    name = f"ptuf-{target}{'.zip' if 'windows' in target else '.tar.gz'}"
    metadata = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=ROOT, check=True, capture_output=True
    )
    package = json.loads(metadata.stdout)["packages"][0]
    with tempfile.TemporaryDirectory() as tmp:
        shutil.unpack_archive(folder / name, tmp)
        binary = Path(tmp) / binstall_path(package["metadata"]["binstall"], target)
        if not binary.is_file():
            sys.exit(f"smoke-archive: {name} has no {binary.relative_to(tmp).as_posix()}")

        def run(args):
            # Away from any .ptuf.yaml of the checkout.
            done = subprocess.run([binary, *args], cwd=tmp, check=False, capture_output=True, encoding="utf-8")
            return done.returncode, done.stdout

        failed = list(problems(run, package["version"]))
    if failed:
        sys.exit("\n".join(f"smoke-archive: {name}: {problem}" for problem in failed))
    print(f"smoke-archive: {name} runs")


if __name__ == "__main__":
    main()
