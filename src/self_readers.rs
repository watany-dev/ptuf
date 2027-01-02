//! Which words of a command may name a file it writes, for commands the
//! [`crate::self_paths`] has no write model for.
//!
//! No list of writing commands can be complete, so the list is of the
//! ones known only to read: anything else that names a protected file
//! makes `core.self_protection.unclassified-command` ask.

use crate::facts::git::subcommand;
use crate::facts::shell::{Argv, is_flag, unwrap_all_prefix_wrappers};

use crate::facts::path::MAX_PATH_BYTES;
use crate::self_paths::{COPY_HEADS, GIT_PATH_WRITERS, WRITER_HEADS, is_abbreviation};

/// Commands that never write a file their arguments name, whatever the
/// options. `mkdir` and `rmdir` leave existing files alone.
const READERS: &[&str] = &[
    ".",
    ":",
    "[",
    "[[",
    "ack",
    "ag",
    "alias",
    "b2sum",
    "base32",
    "basename",
    "bat",
    "batcat",
    "cat",
    "cd",
    "cksum",
    "cmp",
    "column",
    "comm",
    "cut",
    "declare",
    "df",
    "diff",
    "dir",
    "dirname",
    "du",
    "echo",
    "egrep",
    "exit",
    "expand",
    "export",
    "expr",
    "eza",
    "false",
    "fgrep",
    "file",
    "fmt",
    "fold",
    // `for f in FILE`: the body is judged on its own.
    "for",
    "getfacl",
    "grep",
    "head",
    "hexdump",
    "jq",
    "local",
    "ls",
    "md5",
    "md5sum",
    "mkdir",
    "more",
    "nl",
    "od",
    "paste",
    "popd",
    "pr",
    "printf",
    "pushd",
    "readlink",
    "readonly",
    "realpath",
    "return",
    "rev",
    "rmdir",
    "set",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "shasum",
    "shellcheck",
    "source",
    "stat",
    "strings",
    "sum",
    "tac",
    "tail",
    "test",
    "tr",
    "true",
    "type",
    "typeset",
    "unexpand",
    "unset",
    "wc",
    "whereis",
    "which",
    "zcat",
    "zgrep",
    // Their command is judged on its own.
    "watch",
    "xargs",
];

/// PowerShell cmdlets that only read and have no POSIX counterpart to be
/// translated into. Their names ignore case.
const CMDLET_READERS: &[&str] = &[
    "compare-object",
    "convertfrom-json",
    "gci",
    "get-acl",
    "get-childitem",
    "get-filehash",
    "get-item",
    "get-itemproperty",
    "gi",
    "join-path",
    "measure-object",
    "resolve-path",
    "split-path",
    "test-path",
    "write-host",
    "write-output",
];

/// Commands that only read unless given one of these options: the letters
/// of a short cluster, and the long names.
const READERS_UNLESS: &[(&str, &str, &[&str])] = &[
    (
        "yq",
        "is",
        &["--inplace", "--in-place", "--split-exp", "--split-exp-file"],
    ),
    ("less", "oO", &["--log-file", "--LOG-FILE"]),
    ("tree", "o", &[]),
    // Runs a command on each file.
    ("rg", "", &["--pre"]),
    // macOS
    ("base64", "o", &["--output"]),
];

/// `git` subcommands that take paths or messages and leave the working
/// tree as it is, unless given `--output` or a pager to open the files in
/// (`git grep -O`).
const GIT_READERS: &[&str] = &[
    "add",
    "blame",
    "cat-file",
    "check-attr",
    "check-ignore",
    "commit",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "grep",
    "hash-object",
    "log",
    "ls-files",
    "ls-tree",
    "reset",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "stage",
    "status",
    "tag",
    "update-index",
    "whatchanged",
];

/// Commands whose arguments may hold code that names files to write
/// (`sed 's/a/b/w FILE'`, `awk '{print > "FILE"}'`, `vim -c 'w FILE'`).
const CODE_HEADS: &[&str] = &[
    "awk", "gawk", "mawk", "nawk", "sed", "gsed", "ed", "ex", "vi", "vim", "nvim", "view", "emacs",
    "sqlite3",
];

/// Interpreters whose first operand is a script they read.
const SCRIPT_HEADS: &[&str] = &[
    "bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "ruby", "perl", "php",
];

/// The words of `argv` that may name a file it writes, as paths. Empty for
/// a command known only to read, and for one `self_paths` models.
/// Collection stops soon after `limit` of them. `unwrapped` is `argv`
/// without its prefix wrappers, whose own options count as well
/// (`time -o FILE ls`).
pub(crate) fn suspect_paths(argv: &Argv, unwrapped: &Argv, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    for word in wrapper_words(argv, unwrapped) {
        push_paths(word, &mut out);
    }
    let code = CODE_HEADS.contains(&unwrapped.head_basename());
    for word in suspect_words(unwrapped, &argv.inner_argv).unwrap_or_default() {
        if out.len() > limit {
            break;
        }
        if code {
            out.extend(code_words(word).take(limit).map(str::to_owned));
        }
        push_paths(word, &mut out);
    }
    out
}

/// Whether a hook running `argv` may run or obey the files it is given: a
/// script, a module, a `jq` program.
pub(crate) fn loads_arguments(argv: &Argv) -> bool {
    matches!(argv.head_basename(), "." | "source")
        || (argv.head_basename() == "jq" && has_option(argv, "f", &["--from-file"]))
        || suspect_words(argv, &argv.inner_argv).is_some()
}

/// The words between the outermost prefix wrapper and the command it runs,
/// without the environment assignments.
fn wrapper_words<'a>(argv: &'a Argv, unwrapped: &Argv) -> impl Iterator<Item = &'a str> {
    let own = argv.args.len().saturating_sub(unwrapped.args.len() + 1);
    argv.args[..own]
        .iter()
        .map(String::as_str)
        .filter(|word| is_flag(word) || !word.contains('='))
}

/// The arguments of `argv` that may name a file it writes, or `None` when it
/// writes none besides those `self_paths` models. `inner` holds the commands
/// `argv` runs, which its unwrapped form lacks.
fn suspect_words<'a>(argv: &'a Argv, inner: &[Argv]) -> Option<Vec<&'a str>> {
    let head = argv.head_basename();
    let words = argv.args.iter().map(String::as_str);
    if head.is_empty()
        || READERS.contains(&head)
        || CMDLET_READERS.iter().any(|c| c.eq_ignore_ascii_case(head))
        || is_modelled(head)
    {
        return None;
    }
    if let Some((_, letters, longs)) = READERS_UNLESS.iter().find(|(h, ..)| *h == head) {
        return has_option(argv, letters, longs).then(|| words.collect());
    }
    match head {
        "git" => {
            let (index, sub) = subcommand(argv)?;
            let reads = GIT_PATH_WRITERS.contains(&sub)
                || sub == "mv"
                || (GIT_READERS.contains(&sub)
                    && !has_option(argv, "O", &["--output", "--open-files-in-pager"]));
            (!reads).then(|| words.skip(index + 1).collect())
        },
        "find" if find_only_reads(argv, inner) => None,
        "awk" | "gawk" | "mawk" | "nawk" if awk_only_reads(argv) => None,
        "ptuf" if matches!(argv.positional().next(), Some("check" | "hook" | "plugin")) => None,
        _ if SCRIPT_HEADS.contains(&head) => {
            let script = argv.positional().next();
            Some(
                words
                    .filter(|w| !script.is_some_and(|s| std::ptr::eq(s, *w)))
                    .collect(),
            )
        },
        _ => Some(words.collect()),
    }
}

/// Whether `self_paths` reads every file this command writes.
fn is_modelled(head: &str) -> bool {
    // A `sed` script can write files of its own.
    (WRITER_HEADS.contains(&head) && head != "sed")
        || COPY_HEADS.iter().any(|(h, ..)| *h == head)
        || matches!(
            head,
            "dd" | "sort" | "sponge" | "tar" | "gtar" | "bsdtar" | "unzip"
        )
}

/// Whether the output of a command stands where `word` is, so that it may
/// turn out to be an option or a program.
fn is_substituted(word: &str) -> bool {
    word.starts_with("$(") || word.starts_with('`')
}

/// Whether `argv` has, or may have, one of the short `letters` or `longs`,
/// which may be abbreviated.
fn has_option(argv: &Argv, letters: &str, longs: &[&str]) -> bool {
    argv.args.iter().any(|word| {
        if is_substituted(word) {
            return true;
        }
        let name = word.split_once('=').map_or(word.as_str(), |(n, _)| n);
        if name.starts_with("--") {
            longs.iter().any(|long| is_abbreviation(name, long))
        } else {
            name.strip_prefix('-')
                .is_some_and(|cluster| cluster.contains(|c| letters.contains(c)))
        }
    })
}

fn find_only_reads(argv: &Argv, inner: &[Argv]) -> bool {
    !argv
        .args
        .iter()
        .any(|a| is_substituted(a) || a == "-delete" || a == "-fls" || a.starts_with("-fprint"))
        && inner.iter().all(only_reads)
}

/// Whether `argv` may be handed any file: it is known to read, and not
/// merely because `self_paths` checks the files it names.
fn only_reads(argv: &Argv) -> bool {
    let unwrapped = unwrap_all_prefix_wrappers(argv);
    !is_modelled(unwrapped.head_basename()) && suspect_words(&unwrapped, &argv.inner_argv).is_none()
}

/// Whether an `awk` program neither prints to a file or pipe nor runs a
/// command. A program read from a file is unknown.
fn awk_only_reads(argv: &Argv) -> bool {
    let mut words = argv.args.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            "-F" | "-v" => {
                words.next();
            },
            _ if word.starts_with("-F") || word.starts_with("-v") => {},
            _ if is_flag(word) => return false,
            "--" => {},
            program => {
                return !(is_substituted(program)
                    || program.contains("system")
                    || program.replace("||", "").contains('|')
                    || (program.contains("print") && program.contains('>')));
            },
        }
    }
    true
}

/// The words of a code argument that may be file names: what is left
/// between blanks, quotes, and operators, and what follows a `w` command
/// written without a blank (`s/a/b/w.ptuf.yaml`).
fn code_words(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| c.is_whitespace() || "'\"`;(){}<>|&!,".contains(c))
        .filter(|word| !word.is_empty())
        .flat_map(|word| {
            let attached = word
                .match_indices(['w', 'W'])
                .map(|(at, w)| &word[at + w.len()..])
                .filter(|rest| {
                    rest.len() < MAX_PATH_BYTES && rest.starts_with(['.', '/', '~', '$'])
                });
            std::iter::once(word).chain(attached)
        })
}

/// The paths `word` may stand for: itself, the value of an option
/// (`--output=FILE`, `-oFILE`), and the parts of a compound value
/// (`.text=FILE`, `DIR:/mnt:ro`). Text with blanks is a message far more
/// often than a compound value, so it is not taken apart.
fn push_paths(word: &str, out: &mut Vec<String>) {
    let mut push = |path: &str| {
        if !path.is_empty() {
            out.push(path.to_owned());
        }
    };
    let value = if is_flag(word) {
        if !word.starts_with("--") {
            let cluster = &word[1..];
            if let Some(first) = cluster.chars().next() {
                push(&cluster[first.len_utf8()..]);
            }
            // `-xoFILE`
            if let Some(at) = cluster.find(['.', '/', '~', '$']) {
                push(&cluster[at..]);
            }
        }
        word.split_once('=').map(|(_, value)| value)
    } else {
        Some(word)
    };
    let Some(value) = value else {
        return;
    };
    push(value);
    if value.contains(['=', ':', ',']) && !value.contains(char::is_whitespace) {
        value.split(['=', ':', ',']).for_each(push);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::shell::parse;

    fn suspects(line: &str) -> Vec<String> {
        let bash = parse(line);
        let argv = &bash.segments[0].commands[0];
        suspect_paths(argv, &unwrap_all_prefix_wrappers(argv), 64)
    }

    #[track_caller]
    fn assert_suspect(lines: &[&str]) {
        for line in lines {
            assert!(
                suspects(line).iter().any(|p| p == "F"),
                "{line}: {:?}",
                suspects(line)
            );
        }
    }

    #[track_caller]
    fn assert_reads(lines: &[&str]) {
        for line in lines {
            assert_eq!(suspects(line), Vec::<String>::new(), "{line}");
        }
    }

    #[test]
    fn unknown_commands_may_write_every_file_they_name() {
        assert_suspect(&[
            "gzip F",
            "openssl enc -in x -out F",
            "gcc -oF x.c",
            "shuf --output=F x",
            "objcopy --dump-section .text=F x",
            "docker run -v F:/mnt:ro img",
            "foo a,F",
        ]);
        assert!(suspects("foo -xo./F").contains(&"./F".to_owned()));
        assert_reads(&["foo --opt"]);
    }

    #[test]
    fn readers_and_modelled_commands_have_no_suspects() {
        assert_reads(&[
            "cat F",
            "Test-Path F",
            "sudo cat F",
            "rm F",
            "cp F x",
            "dd if=F of=x",
            "tar -cf x F",
            "xargs cat F",
            "watch cat F",
        ]);
        assert_suspect(&["sed -n F x"]);
    }

    #[test]
    fn some_options_turn_a_reader_into_a_writer() {
        assert_reads(&[
            "yq .a F",
            "yq -P --indent 2 .a F",
            "less F",
            "tree F",
            "rg --pretty x F",
        ]);
        assert_suspect(&[
            "yq -i .a F",
            "yq -Pi .a F",
            "yq --inplace=true .a F",
            "yq --inpl .a F",
            "yq $(echo -i) .a F",
            "yq `echo -i` .a F",
            "less -o F",
            "tree -o F",
            "rg --pre rm x F",
        ]);
    }

    #[test]
    fn git_is_judged_by_subcommand() {
        assert_reads(&[
            "git add F",
            "git diff --output-indicator-new=x F",
            "git checkout F",
            "git mv F x",
            "git --version",
            "git -C F status",
        ]);
        assert_suspect(&[
            "git diff --output=F",
            "git clone x F",
            "git archive -o F HEAD",
            "git grep -Orm x F",
        ]);
        assert_eq!(suspects("git clone"), Vec::<String>::new());
        assert!(!suspects("git clone x F").contains(&"clone".to_owned()));
    }

    #[test]
    fn find_is_judged_by_its_actions() {
        assert_reads(&[
            "find F -name x",
            "find F -exec cat {} +",
            "find F -exec sudo wc {} +",
        ]);
        assert_suspect(&[
            "find F -delete",
            "find F -fls x",
            "find F $(echo -delete)",
            "find . -fprint F",
            "find F -exec gzip {} +",
            "sudo find F -exec gzip {} +",
            "find F -exec cp {} x +",
            "find F -exec cat {} \\; -exec gzip {} +",
        ]);
    }

    #[test]
    fn awk_is_judged_by_its_program() {
        assert_reads(&[
            "awk '{print $1}' F",
            "awk -F : -v a=1 -F: -vb=2 -- '$1 > 2 || $2' F",
            "awk",
        ]);
        assert_suspect(&[
            "awk '{print > FILENAME}' F",
            "awk -F : '{print > FILENAME}' F",
            "awk -- '{print > FILENAME}' F",
            "awk '{print | \"sh\"}' F",
            "awk 'BEGIN{system(\"x\")}' F",
            "awk -f prog F",
            "awk \"$(cat prog)\" F",
            "awk 'BEGIN{print \"x\" > \"F\"}'",
        ]);
    }

    #[test]
    fn an_interpreter_reads_its_script() {
        assert_reads(&["bash F"]);
        assert!(!suspects("python3 -u F").contains(&"F".to_owned()));
        assert_suspect(&["python3 x.py F", "node x F"]);
    }

    #[test]
    fn ptuf_checks_do_not_write() {
        assert_reads(&["ptuf check --tool Bash F", "ptuf plugin check F"]);
        assert_suspect(&["ptuf init cursor --hooks F"]);
    }

    #[test]
    fn wrapper_options_count_but_assignments_do_not() {
        assert_suspect(&[
            "time -o F ls",
            "sudo strace -o F cat x",
            "strace --output=F ls",
        ]);
        assert_reads(&["env A=F cat x", "env A=F F"]);
    }

    #[test]
    fn code_arguments_are_searched_for_file_names() {
        assert_suspect(&["sed 's/a/b/w F' x", "vim -c 'w! F' x", "ed 'w F' x"]);
        assert!(suspects("sed 's/a/b/w./F' x").contains(&"./F".to_owned()));
        assert!(suspects("sed 's/a/b/W/F' x").contains(&"/F".to_owned()));
        // Elsewhere a blank makes it a message.
        assert!(!suspects("gh pr create -t 'fix F'").contains(&"F".to_owned()));
        assert!(!suspects("gh pr create -t 'fix: F,F b'").contains(&"F".to_owned()));
    }

    #[test]
    fn names_the_kernel_rejects_are_left_out() {
        let count = |len: usize| code_words(&format!("w{}", "/".repeat(len))).count();
        assert_eq!(count(MAX_PATH_BYTES - 1), 2);
        assert_eq!(count(MAX_PATH_BYTES), 1);
    }

    #[test]
    fn collection_is_bounded() {
        let line = format!("foo {}", "a ".repeat(1000));
        assert_eq!(suspects(&line).len(), 65);
        let line = format!("sed '{}' x", "w.a".repeat(50_000));
        let total: usize = suspects(&line).iter().map(String::len).sum();
        assert!(total < 1_000_000, "{total}");
        // A cut-off script still goes over the limit, so it is not trusted.
        assert!(suspects(&format!("sed '{}'", "a ".repeat(100))).len() > 64);
    }
}
