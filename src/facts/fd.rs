//! What an `fd` command line searches, and what it runs on each entry.

use super::shell::{Argv, head_basename};

const FD_HEADS: &[&str] = &["fd", "fdfind"];

/// Short options that take the rest of the cluster or the next word.
const SHORT_VALUES: &str = "dtESeocjC";

/// Long options that take the next word. clap accepts no abbreviations.
const LONG_VALUES: &[&str] = &[
    "and",
    "base-directory",
    "batch-size",
    "change-newer-than",
    "change-older-than",
    "changed-after",
    "changed-before",
    "changed-within",
    "color",
    "exact-depth",
    "exclude",
    "extension",
    "format",
    "ignore-contain",
    "ignore-file",
    "max-depth",
    "max-results",
    "maxdepth",
    "min-depth",
    "newer",
    "older",
    "owner",
    "path-separator",
    "search-path",
    "size",
    "threads",
    "type",
];

/// Options that pick out some entries by a property.
const NARROWING: &[&str] = &[
    "and",
    "S",
    "size",
    "e",
    "extension",
    "o",
    "owner",
    "changed-within",
    "change-newer-than",
    "newer",
    "changed-after",
    "changed-before",
    "change-older-than",
    "older",
    "max-results",
    "1",
];

/// One `fd` search.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Search {
    /// Where it starts.
    pub starts: Vec<String>,
    /// No pattern or option leaves out most of the tree. Skipping hidden
    /// and ignored files, which is the default, does not count.
    pub whole_tree: bool,
    /// The command of `-x` / `-X`, with the `{}` that `fd` adds at the end
    /// when there is no placeholder.
    pub command: Vec<String>,
}

pub(crate) fn search(argv: &Argv) -> Option<Search> {
    if !FD_HEADS.contains(&head_basename(&argv.head)) {
        return None;
    }
    let mut operands: Vec<&str> = Vec::new();
    let mut paths: Vec<&str> = Vec::new();
    let mut types: Vec<&str> = Vec::new();
    let mut base = None;
    let mut command = Vec::new();
    let mut narrowed = false;
    let mut fixed = false;
    let mut words = argv.args.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if word == "--" {
            operands.extend(words.by_ref());
            break;
        }
        for (name, attached) in options(word) {
            let takes_value =
                LONG_VALUES.contains(&name) || (name.len() == 1 && SHORT_VALUES.contains(name));
            let value = attached.or_else(|| takes_value.then(|| words.next()).flatten());
            match name {
                "x" | "X" | "exec" | "exec-batch" => {
                    command = value
                        .into_iter()
                        .chain(words.by_ref().take_while(|w| *w != ";"))
                        .map(str::to_owned)
                        .collect();
                },
                "search-path" => paths.extend(value),
                "C" | "base-directory" => base = value,
                "t" | "type" => types.extend(value),
                "F" | "fixed-strings" => fixed = true,
                _ => narrowed |= NARROWING.contains(&name),
            }
        }
        if !is_option(word) {
            operands.push(word);
        }
    }
    let mut operands = operands.into_iter();
    let pattern = operands.next().unwrap_or("");
    paths.extend(operands);
    if paths.is_empty() {
        paths.push(".");
    }
    narrowed |= !types.is_empty()
        && !types.iter().any(|t| {
            matches!(
                *t,
                "f" | "file" | "d" | "dir" | "directory" | "l" | "symlink"
            )
        });
    // `.`, `.*`, `^.+$`, or `*` with `--glob`.
    let matches_all =
        pattern.is_empty() || (!fixed && pattern.chars().all(|c| ".*+?^$".contains(c)));
    if !command.is_empty() && !command.iter().any(|w| has_placeholder(w)) {
        command.push("{}".to_owned());
    }
    Some(Search {
        starts: paths
            .into_iter()
            .map(|path| match base {
                Some(base) if !path.starts_with(['/', '~', '$']) => format!("{base}/{path}"),
                _ => path.to_owned(),
            })
            .collect(),
        whole_tree: matches_all && !narrowed,
        command,
    })
}

fn has_placeholder(word: &str) -> bool {
    ["{}", "{/}", "{//}", "{.}", "{/.}"]
        .iter()
        .any(|p| word.contains(p))
}

fn is_option(word: &str) -> bool {
    word.len() > 1 && word.starts_with('-')
}

/// The options in `word`, each with the value attached to it. In a cluster,
/// the letters in [`SHORT_VALUES`] and `-x` / `-X` take the rest.
fn options(word: &str) -> Vec<(&str, Option<&str>)> {
    if let Some(long) = word.strip_prefix("--") {
        return vec![
            long.split_once('=')
                .map_or((long, None), |(name, value)| (name, Some(value))),
        ];
    }
    let mut out = Vec::new();
    let mut cluster = word.strip_prefix('-').unwrap_or("");
    while let Some(c) = cluster.chars().next() {
        let (letter, rest) = cluster.split_at(c.len_utf8());
        cluster = rest;
        if SHORT_VALUES.contains(c) || matches!(c, 'x' | 'X') {
            let value = rest.strip_prefix('=').unwrap_or(rest);
            out.push((letter, Some(value).filter(|v| !v.is_empty())));
            break;
        }
        out.push((letter, None));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(cmd: &str) -> Search {
        let bash = crate::facts::shell::parse(cmd);
        search(&bash.segments[0].commands[0]).expect("an fd command")
    }

    #[test]
    fn reads_where_the_search_starts() {
        for (cmd, starts) in [
            ("fd", &["."][..]),
            ("fd x", &["."]),
            ("fd x a b", &["a", "b"]),
            ("fdfind . a/ -t f", &["a/"]),
            ("fd -t f -E c -j4 . a", &["a"]),
            ("fd --exclude c . a", &["a"]),
            ("fd --exclude=c . a", &["a"]),
            ("fd --search-path a x", &["a"]),
            ("fd -H -- -x a", &["a"]),
            ("fd -x rm \\; . a", &["a"]),
            ("fd -C / . usr", &["//usr"]),
            ("fd --base-directory /usr", &["/usr/."]),
            ("fd -C /usr . ~ /etc $X", &["~", "/etc", "$X"]),
        ] {
            assert_eq!(read(cmd).starts, starts, "{cmd}");
        }
        assert_eq!(
            search(&crate::facts::shell::parse("ls .").segments[0].commands[0]),
            None
        );
    }

    #[test]
    fn tells_a_whole_tree_from_a_selection() {
        for cmd in [
            "fd",
            "fd . a",
            "fd '' a",
            "fd '^.*$' a",
            "fd -g '*' a",
            "fd -tf . a",
            "fd -t x -t d . a",
            "fd -uE c . a",
            "fd -d 1 . a",
        ] {
            assert!(read(cmd).whole_tree, "{cmd}");
        }
        for cmd in [
            "fd x a",
            "fd -F . a",
            "fd --fixed-strings . a",
            "fd -e log . a",
            "fd -ulog -elog . a",
            "fd -S +1M . a",
            "fd -t x . a",
            "fd --type=empty . a",
            "fd --changed-before 2w . a",
            "fd --and x . a",
            "fd -1 . a",
        ] {
            assert!(!read(cmd).whole_tree, "{cmd}");
        }
    }

    #[test]
    fn reads_the_command_run_on_each_entry() {
        for (cmd, command) in [
            ("fd . a", &[][..]),
            ("fd . a -x rm", &["rm", "{}"]),
            ("fd . a -uxrm -f", &["rm", "-f", "{}"]),
            ("fd . a --exec=rm", &["rm", "{}"]),
            ("fd . a --exec-batch rm {}", &["rm", "{}"]),
            ("fd -X mv {} b \\; . a", &["mv", "{}", "b"]),
            ("fd -x echo {/.}", &["echo", "{/.}"]),
        ] {
            assert_eq!(read(cmd).command, command, "{cmd}");
        }
    }
}
