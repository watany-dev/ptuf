#!/usr/bin/env python3
"""Keep changelog entries in one file per PR, and collect them at release.

Every PR used to add its entry at the same place in CHANGELOG.md, so each merge
put all other open PRs in conflict. An entry now lives in its own file under
`changelog.d/`; the format is in `changelog.d/README.md`.

Usage:
  changelog.py check [--base REF]   what CI runs on a PR
  changelog.py release X.Y.Z        move every entry into a new CHANGELOG section
  changelog.py tag vX.Y.Z           what the Release workflow runs before it builds
"""

import argparse
import datetime
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIR = "changelog.d"
README = f"{DIR}/README.md"
KINDS = ["Security", "Fixed", "Added", "Changed", "Deprecated", "Removed"]
HEADINGS = [f"{kind} (BREAKING)" for kind in KINDS] + KINDS
# For a change that users do not see; the release drops it.
NONE = "None"
VERSION = re.compile(r"\d+\.\d+\.\d+")
RELEASED = re.compile(r"^## \[(\d+\.\d+\.\d+)\]", re.M)
UNRELEASED = re.compile(r"^## \[Unreleased\]\n(.*?)(?=^## \[|^\[Unreleased\]:|\Z)", re.M | re.S)
LINK = re.compile(r"^\[Unreleased\]: (\S+)/compare/v(\S+?)\.\.\.HEAD$", re.M)


class Invalid(Exception):
    pass


def is_fragment(path):
    return path.startswith(f"{DIR}/") and path != README


def parse(text):
    """Split `### Heading` blocks into [(heading, body)]."""
    lead, *blocks = re.split(r"^### ", text, flags=re.M)
    if lead.strip():
        raise Invalid("must start with a `### ` heading")
    out = []
    for block in blocks:
        heading, _, body = block.partition("\n")
        heading, body = heading.strip(), body.strip("\n").rstrip()
        if heading not in [*HEADINGS, NONE]:
            raise Invalid(f"unknown heading `### {heading}`; use one of {', '.join([*HEADINGS, NONE])}")
        if not body.startswith("- "):
            raise Invalid(f"`### {heading}` needs at least one `- ` entry")
        if re.search(r"^#{1,2} |^\[[^\]]+\]: ", body, re.M):
            raise Invalid("must not hold a `## ` heading or a link definition")
        out.append((heading, body))
    if not out:
        raise Invalid("has no entry")
    return out


def parse_fragments(files):
    """`files` is {path: text}. Returns ({path: blocks}, problems)."""
    parsed, problems = {}, []
    for path, text in sorted(files.items(), key=lambda item: natural(item[0])):
        if "/" in path.removeprefix(f"{DIR}/") or not path.endswith(".md"):
            problems.append(f"{path}: only `{DIR}/<name>.md` is collected at release")
            continue
        try:
            parsed[path] = parse(text)
        except Invalid as error:
            problems.append(f"{path}: {error}")
    return parsed, problems


def natural(path):
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.split(r"(\d+)", path)]


def unreleased(changelog):
    match = UNRELEASED.search(changelog)
    if not match:
        raise Invalid("CHANGELOG.md has no `## [Unreleased]` section")
    return match


def check(base, head, changed):
    """Problems of a PR. `base` and `head` are (changelog, fragments) pairs and
    `changed` maps each path to its git status letter."""
    (old_log, old_files), (new_log, new_files) = base, head
    _, problems = parse_fragments(new_files)
    if set(RELEASED.findall(new_log)) - set(RELEASED.findall(old_log)):
        if new_files:
            problems.append(f"this PR cuts a release but leaves {', '.join(sorted(new_files))}")
        if unreleased(new_log).group(1).strip():
            problems.append("this PR cuts a release but leaves entries under `[Unreleased]`")
        for path, blocks in parse_fragments(old_files)[0].items():
            if any(heading != NONE and body not in new_log for heading, body in blocks):
                problems.append(f"{path}: its entry is not in CHANGELOG.md; run `changelog.py release`")
        return problems
    if unreleased(old_log).group(1) != unreleased(new_log).group(1):
        problems.append(f"CHANGELOG.md: move the `[Unreleased]` change to `{DIR}/<name>.md` (see {README})")
    for path in sorted(set(old_files) - set(new_files)):
        problems.append(f"{path}: only a release removes an entry; to withdraw it, use `### {NONE}`")
    wrote = any(is_fragment(path) and status != "D" for path, status in changed.items())
    if any(path.startswith("src/") for path in changed) and not wrote:
        problems.append(
            f"src/ changed without `{DIR}/<name>.md` (see {README}); "
            f"if users will not notice the change, say why under `### {NONE}`"
        )
    return problems


def release(changelog, files, version, date):
    """Return CHANGELOG.md with every entry moved into a section for `version`."""
    if not VERSION.fullmatch(version):
        raise Invalid(f"`{version}` is not X.Y.Z")
    if version in RELEASED.findall(changelog):
        raise Invalid(f"CHANGELOG.md already has {version}")
    parsed, problems = parse_fragments(files)
    if problems:
        raise Invalid("\n".join(problems))
    section = unreleased(changelog)
    pending = section.group(1).strip()
    blocks = (parse(pending) if pending else []) + [block for blocks in parsed.values() for block in blocks]
    merged = [
        f"### {heading}\n" + "\n".join(body for kind, body in blocks if kind == heading) + "\n"
        for heading in HEADINGS
        if any(kind == heading for kind, _ in blocks)
    ]
    if not merged:
        raise Invalid("nothing to release")
    text = (
        changelog[: section.start()]
        + f"## [Unreleased]\n\n## [{version}] - {date}\n\n"
        + "\n".join(merged)
        + "\n"
        + changelog[section.end() :]
    )
    text, links = LINK.subn(
        lambda m: f"[Unreleased]: {m[1]}/compare/v{version}...HEAD\n[{version}]: {m[1]}/compare/v{m[2]}...v{version}",
        text,
    )
    if links != 1:
        raise Invalid("CHANGELOG.md has no `[Unreleased]:` compare link")
    return text


def check_tag(changelog, files, tag):
    """Problems of a tagged commit. An `-rc` tag does not close the section."""
    version = tag.removeprefix("v")
    if "-" in version:
        return []
    problems = [f"{path}: not collected into CHANGELOG.md" for path in sorted(files)]
    if version not in RELEASED.findall(changelog):
        problems.append(f"CHANGELOG.md has no `## [{version}]` section")
    if unreleased(changelog).group(1).strip():
        problems.append("CHANGELOG.md still has entries under `[Unreleased]`")
    return problems


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True, encoding="utf-8").stdout


def at_commit(rev):
    names = git("ls-tree", "-r", "-z", "--name-only", rev, f"{DIR}/").split("\0")
    files = {name: git("show", f"{rev}:{name}") for name in names if is_fragment(name)}
    return git("show", f"{rev}:CHANGELOG.md"), files


def in_worktree():
    paths = [path for path in (ROOT / DIR).rglob("*") if path.is_file()]
    files = {path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8") for path in paths}
    return (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), {k: v for k, v in files.items() if is_fragment(k)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").add_argument("--base", default="origin/main")
    commands.add_parser("release").add_argument("version")
    commands.add_parser("tag").add_argument("tag")
    args = parser.parse_args()
    try:
        if args.command == "check":
            base = git("merge-base", args.base, "HEAD").strip()
            fields = git("diff", "--name-status", "--no-renames", "-z", base, "HEAD").split("\0")
            # The trailing NUL leaves one empty field after the last pair.
            statuses = dict(zip(fields[1::2], fields[::2], strict=False))
            problems = check(at_commit(base), at_commit("HEAD"), statuses)
        elif args.command == "tag":
            problems = check_tag(*in_worktree(), args.tag)
        else:
            changelog, files = in_worktree()
            today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
            text = release(changelog, files, args.version, today)
            (ROOT / "CHANGELOG.md").write_text(text, encoding="utf-8")
            for path in files:
                (ROOT / path).unlink()
            print(f"moved {len(files)} files into CHANGELOG.md [{args.version}]")
            problems = []
    except Invalid as error:
        problems = [str(error)]
    for problem in problems:
        print(f"changelog: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
