//! Git commands that print file contents, rewritten so that ptuf can run
//! them itself.
//!
//! What `git show HEAD:f` prints is not in the file system, so the only way
//! to check it is to ask git. ptuf does so before the user has agreed to
//! the command. The command is therefore built anew from a list of options
//! that only select what is printed: `--output`, `--ext-diff`, `--textconv`,
//! `-O` and every other option is dropped, and so is `-c`.

use super::injection_reads::{is_number, split_options};

/// Options that take a value, kept or not, so that the value is not read
/// as a revision.
const VALUE_SHORT: &[char] = &['n', 'S', 'G', 'L', 'O', 'U', 'l'];
const VALUE_SHORT_GREP: &[char] = &['e', 'f', 'A', 'B', 'C', 'm'];
const VALUE_LONG: &[&str] = &[
    "max-count",
    "skip",
    "since",
    "after",
    "until",
    "before",
    "author",
    "committer",
    "grep",
    "output",
    "date",
    "encoding",
    "unified",
    "max-depth",
    "threads",
    "contents",
    "ignore-rev",
    "ignore-revs-file",
    "context",
    "after-context",
    "before-context",
];

/// Options that select commits, lines or sides of a merge.
const KEPT_LOG: &[&str] = &[
    "n",
    "S",
    "G",
    "L",
    "U",
    "W",
    "c",
    "m",
    "i",
    "E",
    "F",
    "P",
    "max-count",
    "skip",
    "since",
    "after",
    "until",
    "before",
    "author",
    "committer",
    "grep",
    "all",
    "branches",
    "tags",
    "remotes",
    "reverse",
    "merges",
    "no-merges",
    "first-parent",
    "follow",
    "cc",
    "cached",
    "staged",
    "pickaxe-regex",
    "pickaxe-all",
    "walk-reflogs",
    "g",
    "root",
    "unified",
    "function-context",
];
const KEPT_GREP: &[&str] = &[
    "e",
    "f",
    "i",
    "w",
    "v",
    "E",
    "F",
    "P",
    "G",
    "A",
    "B",
    "C",
    "m",
    "W",
    "p",
    "h",
    "cached",
    "untracked",
    "no-index",
    "and",
    "or",
    "not",
    "ignore-case",
    "word-regexp",
    "invert-match",
    "extended-regexp",
    "fixed-strings",
    "perl-regexp",
    "max-count",
    "context",
    "after-context",
    "before-context",
    "function-context",
];

/// Options that leave the contents out.
const SUMMARIES: &[&str] = &[
    "s",
    "no-patch",
    "stat",
    "shortstat",
    "numstat",
    "dirstat",
    "summary",
    "name-only",
    "name-status",
    "quiet",
    "q",
    "l",
    "files-with-matches",
    "files-without-match",
    "count",
    "check",
    "raw",
];

/// Options every diff gets. A configured pretty format may run gpg, and
/// colours are control characters.
const SAFE_DIFF: &[&str] = &[
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--submodule=short",
];

const SAFE_GREP: &[&str] = &["--no-textconv", "--no-color"];

/// Options that make `git log` print patches.
const PATCH: &[&str] = &[
    "p",
    "u",
    "patch",
    "c",
    "cc",
    "L",
    "U",
    "unified",
    "patch-with-stat",
];

/// The git arguments that print what `git SUB ARGS` prints, or more.
/// `None` when it prints no file contents, or the files are in the work
/// tree and can be read there.
pub(super) fn read_only_command(sub: &str, args: &[&str]) -> Option<Vec<String>> {
    let short = if sub == "grep" {
        VALUE_SHORT_GREP
    } else {
        VALUE_SHORT
    };
    let dashes = args.iter().position(|a| *a == "--").unwrap_or(args.len());
    let (before, paths) = args.split_at(dashes);
    let (options, operands) = split_options(before.iter().copied(), short, VALUE_LONG);
    let has = |names: &[&str]| options.iter().any(|(name, _)| names.contains(name));
    let patch = has(PATCH);
    let summary = has(SUMMARIES) && !patch;
    let (command, kept): (&[&str], _) = match sub {
        "show" if !summary => (&["show", "-p", "--pretty=medium"], KEPT_LOG),
        "log" if patch => (&["log", "-p", "--pretty=medium"], KEPT_LOG),
        "whatchanged" if patch => (&["log", "-p", "-m", "--pretty=medium"], KEPT_LOG),
        // Anything else compares with the work tree, where git may run a
        // configured filter.
        "diff" if !summary && (has(&["cached", "staged"]) || operands.iter().any(is_range)) => {
            (&["diff"], KEPT_LOG)
        },
        // `git diff A B`; `diff-tree` never looks at the work tree.
        "diff" if !summary && operands.len() > 1 => (&["diff-tree", "-p", "-r"], KEPT_LOG),
        "grep" if !summary && !has(&["c", "L"]) => (&["grep"], KEPT_GREP),
        "cat-file" => {
            let object = operands
                .last()
                .filter(|_| has(&["p"]) || operands[0] == "blob")?;
            return Some(vec!["cat-file".into(), "-p".into(), (*object).into()]);
        },
        "blame" | "annotate" => {
            let file = paths.get(1).or_else(|| operands.get(1))?;
            let object = format!("{}:./{file}", operands.first()?);
            return Some(vec!["cat-file".into(), "-p".into(), object]);
        },
        _ => return None,
    };
    let safe = if sub == "grep" { SAFE_GREP } else { SAFE_DIFF };
    let mut out: Vec<String> = command
        .iter()
        .chain(safe)
        .map(ToString::to_string)
        .collect();
    for (name, value) in options {
        if is_number(name) {
            out.push(name.to_owned());
        } else if !kept.contains(&name) {
        } else if name.len() == 1 {
            out.push(format!("-{name}{}", value.unwrap_or_default()));
        } else if let Some(value) = value {
            out.push(format!("--{name}={value}"));
        } else {
            out.push(format!("--{name}"));
        }
    }
    out.extend(operands.iter().chain(paths).map(ToString::to_string));
    Some(out)
}

/// `a..b`, but not the path `../a`.
fn is_range(arg: &&str) -> bool {
    arg.contains("..") && !arg.split('/').any(|part| part == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rebuilt(line: &str) -> Option<String> {
        let words: Vec<&str> = line.split(' ').collect();
        let out = read_only_command(words[0], &words[1..])?.join(" ");
        Some(out.replace(&format!(" {}", SAFE_DIFF.join(" ")), ""))
    }

    #[test]
    fn keeps_what_selects_and_drops_the_rest() {
        for (line, want) in [
            ("show HEAD:f", "show -p --pretty=medium HEAD:f"),
            ("show -p --stat x", "show -p --pretty=medium x"),
            (
                "log -p -3 -Sx -n 2 --since=1 --grep y --oneline --output z -- f",
                "log -p --pretty=medium -3 -Sx -n2 --since=1 --grep=y -- f",
            ),
            ("whatchanged -p", "log -p -m --pretty=medium"),
            ("diff --cached -U5 f", "diff --cached -U5 f"),
            ("diff a..b", "diff a..b"),
            ("diff origin/a...b", "diff origin/a...b"),
            ("diff a b", "diff-tree -p -r a b"),
            ("cat-file -p a", "cat-file -p a"),
            ("cat-file blob a", "cat-file -p a"),
            ("blame -L 1,2 a f", "cat-file -p a:./f"),
            ("annotate a -- f", "cat-file -p a:./f"),
            (
                "grep -n -C 2 -e x --threads 4 a -- f",
                "grep --no-textconv --no-color -C2 -ex a -- f",
            ),
        ] {
            assert_eq!(rebuilt(line).as_deref(), Some(want), "{line}");
        }
    }

    #[test]
    fn leaves_alone_what_prints_no_objects() {
        for line in [
            "status",
            "show --stat a",
            "log",
            "log --stat",
            "whatchanged",
            "diff",
            "diff a",
            "diff ../a",
            "diff --stat a..b",
            "diff --stat a b",
            "diff --cached --name-only",
            "cat-file -t a",
            "cat-file -p",
            "blame f",
            "blame -- f",
            "grep -l x",
            "grep -c x",
            "grep -L x",
        ] {
            assert_eq!(rebuilt(line), None, "{line}");
        }
    }
}
