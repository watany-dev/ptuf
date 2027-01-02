//! What an `fd` command line searches, and what it runs on each entry.

use regex::Regex;

use super::shell::{Argv, head_basename};
use crate::self_paths::wildcard_matches;

pub(crate) const FD_HEADS: &[&str] = &["fd", "fdfind"];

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

/// Options that pick out some entries by a property, whatever their value.
const NARROWING: &[&str] = &[
    "and",
    "e",
    "extension",
    "o",
    "owner",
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
    /// What the name of an entry has to match.
    pub patterns: Vec<String>,
    pub extensions: Vec<String>,
    /// The command of each `-x` / `-X`, with the `{}` that `fd` adds at the
    /// end when there is no placeholder.
    pub commands: Vec<Vec<String>>,
}

pub(crate) fn search(argv: &Argv) -> Option<Search> {
    if !FD_HEADS.contains(&&*head_basename(&argv.head)) {
        return None;
    }
    let mut operands: Vec<&str> = Vec::new();
    let mut paths: Vec<&str> = Vec::new();
    let mut types: Vec<&str> = Vec::new();
    let mut patterns: Vec<&str> = Vec::new();
    let mut extensions: Vec<String> = Vec::new();
    let mut base = None;
    let mut commands = Vec::new();
    let mut narrowed = false;
    let mut syntax = Syntax::Regex;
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
                    let mut command: Vec<String> = value
                        .into_iter()
                        .chain(words.by_ref().take_while(|w| *w != ";"))
                        .map(str::to_owned)
                        .collect();
                    if !command.iter().any(|w| has_placeholder(w)) {
                        command.push("{}".to_owned());
                    }
                    commands.push(command);
                },
                "search-path" => paths.extend(value),
                "C" | "base-directory" => base = value,
                "t" | "type" => types.extend(value),
                "F" | "fixed-strings" => syntax = Syntax::Fixed,
                "g" | "glob" => syntax = Syntax::Glob,
                "S" | "size" => narrowed |= !value.is_some_and(is_any_size),
                "changed-within" | "change-newer-than" | "newer" | "changed-after" => {
                    narrowed |= !value.is_some_and(is_decades_ago);
                },
                _ => {
                    narrowed |= NARROWING.contains(&name);
                    match name {
                        "and" => patterns.extend(value),
                        "e" | "extension" => extensions.extend(value.map(str::to_owned)),
                        _ => {},
                    }
                },
            }
        }
        if !is_option(word) {
            operands.push(word);
        }
    }
    let mut operands = operands.into_iter();
    let pattern = operands.next().unwrap_or("");
    patterns.push(pattern);
    patterns.retain(|pattern| !pattern.is_empty());
    paths.extend(operands);
    if paths.is_empty() {
        paths.push(".");
    }
    narrowed |= !types.is_empty() && !covers_most_types(&types);
    Some(Search {
        starts: paths
            .into_iter()
            .map(|path| match base {
                Some(base) if !path.starts_with(['/', '~', '$']) => format!("{base}/{path}"),
                _ => path.to_owned(),
            })
            .collect(),
        whole_tree: !narrowed && matches_every_name(pattern, syntax),
        patterns: patterns.into_iter().map(str::to_owned).collect(),
        extensions,
        commands,
    })
}

/// `e` and `x` restrict the other types instead of adding to them, `x` only
/// for files.
fn covers_most_types(types: &[&str]) -> bool {
    let has = |names: &[&str]| types.iter().any(|t| names.contains(t));
    let others = has(&["d", "dir", "directory", "l", "symlink"]);
    !has(&["e", "empty"]) && (others || (has(&["f", "file"]) && !has(&["x", "executable"])))
}

#[derive(Clone, Copy)]
enum Syntax {
    Regex,
    Glob,
    Fixed,
}

/// Whether `pattern` matches names that have little in common. One that
/// cannot be read counts as matching.
fn matches_every_name(pattern: &str, syntax: Syntax) -> bool {
    const NAMES: [&str; 4] = ["ab", "q7", "_.x", "Zip-K"];
    match syntax {
        _ if pattern.is_empty() => true,
        Syntax::Fixed => false,
        Syntax::Glob => NAMES.iter().all(|name| wildcard_matches(pattern, name)),
        Syntax::Regex => {
            Regex::new(pattern).map_or(true, |re| NAMES.iter().all(|name| re.is_match(name)))
        },
    }
}

/// `+0`, `+0b`, `+0k`: no file is smaller.
fn is_any_size(size: &str) -> bool {
    size.strip_prefix('+').is_some_and(|size| {
        size.trim_end_matches(char::is_alphabetic)
            .trim_matches('0')
            .is_empty()
    })
}

/// A duration of 20 years or more (`100years`), or a date before 2000.
fn is_decades_ago(when: &str) -> bool {
    let digits = when.len() - when.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let (number, unit) = when.split_at(digits);
    let Ok(number) = number.parse::<u64>() else {
        return digits > 0;
    };
    let unit = unit.trim_start();
    if unit.is_empty() || unit.starts_with('-') {
        return digits == 4 && number < 2000;
    }
    let days = match unit {
        "M" => 30,
        _ if unit.starts_with('y') => 365,
        _ if unit.starts_with("mon") => 30,
        _ if unit.starts_with('w') => 7,
        _ if unit.starts_with('d') => 1,
        _ => return false,
    };
    number.saturating_mul(days) >= 20 * 365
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
            ("fd . - a", &["-", "a"]),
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
            "fd -t l -t x . a",
            "fd '(.*)' a",
            "fd '.*|x' a",
            "fd '[a-z]' a",
            "fd '(' a",
            "fd -F '' a",
            "fd -g '' a",
            "fd --changed-within 99999999999999999999y . a",
            "fd -S +0b . a",
            "fd -S +0 . a",
            "fd --changed-within 100years . a",
            "fd --changed-within 7300d . a",
            "fd --changed-within 1043w . a",
            "fd --changed-within 244M . a",
            "fd --changed-within 244months . a",
            "fd --newer 1999-12-31 . a",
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
            "fd -S +10b . a",
            "fd -S -0b . a",
            "fd -g '*.pyc' a",
            "fd '\\.pyc$' a",
            "fd -t e -t f . a",
            "fd -t f -t x . a",
            "fd --changed-within 7299d . a",
            "fd --changed-within 1042w . a",
            "fd --changed-within 243M . a",
            "fd --changed-within 243months . a",
            "fd --changed-within 9999h . a",
            "fd --changed-within '2 weeks' . a",
            "fd --newer 2000-01-01 . a",
            "fd --newer yesterday . a",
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
            ("fd . a -x rm", &["rm", "{}"][..]),
            ("fd . a -uxrm -f", &["rm", "-f", "{}"]),
            ("fd . a --exec=rm", &["rm", "{}"]),
            ("fd . a --exec-batch rm {}", &["rm", "{}"]),
            ("fd -X mv {} b \\; . a", &["mv", "{}", "b"]),
            ("fd -x echo {/.}", &["echo", "{/.}"]),
        ] {
            assert_eq!(read(cmd).commands, [command], "{cmd}");
        }
        assert_eq!(read("fd . a").commands, Vec::<Vec<String>>::new());
        let two = read("fd -C b -x rm {} \\; -x ls");
        assert_eq!(two.commands, [["rm", "{}"], ["ls", "{}"]]);
    }
}
