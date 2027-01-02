//! Which commands may show the content of a credentials file they name.
//!
//! No list of readers can be complete, so this is the list of the others:
//! commands known not to show a file's content. Anything else that names a
//! credentials file makes `core.secrets.sensitive-bash-read` ask.

use crate::facts::git::subcommand;
use crate::facts::shell::{Argv, is_flag, short_flag_cluster_contains};

use super::patterns::matches_sensitive_path;
use super::sensitive_glob::can_expand_to_secret;
use super::sensitive_net::{STDIN_SINK_HEADS, invokes_network_sink};

/// Commands that never print what is in a file they name. Names are
/// compared without case because of the PowerShell cmdlets.
const SILENT_HEADS: &[&str] = &[
    // Shell syntax and builtins.
    ":",
    "[",
    "[[",
    "alias",
    "case",
    "cd",
    "declare",
    "echo",
    "exec",
    "exit",
    "export",
    "false",
    "for",
    "hash",
    "local",
    "mapfile",
    "popd",
    "print",
    "printf",
    "pushd",
    "read",
    "readarray",
    "readonly",
    "return",
    "select",
    "set",
    "shift",
    "test",
    "trap",
    "true",
    "type",
    "typeset",
    "unalias",
    "unset",
    // Names, metadata, digests.
    "b2sum",
    "basename",
    "cksum",
    "command",
    "df",
    "dir",
    "dirname",
    "du",
    "exa",
    "eza",
    "fd",
    "getfacl",
    "ls",
    "lsattr",
    "lsd",
    "md5",
    "md5sum",
    "readlink",
    "realpath",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "shasum",
    "stat",
    "sum",
    "tree",
    "whereis",
    "which",
    // Create, delete, write, change permissions.
    "chattr",
    "chflags",
    "chgrp",
    "chmod",
    "chown",
    "mkdir",
    "rm",
    "rmdir",
    "setfacl",
    "shred",
    "tee",
    "touch",
    "trash",
    "truncate",
    "unlink",
    // Judged by `sensitive-link`.
    "cp",
    "install",
    "link",
    "ln",
    "mv",
    // The commands they run are judged on their own.
    "eval",
    "find",
    "parallel",
    "watch",
    "xargs",
    // Keys are used to log in, and only public ones are printed.
    "autossh",
    "mosh",
    "ssh-add",
    "ssh-agent",
    "ssh-copy-id",
    "ssh-keygen",
    // Open a window for the user, or only take note of the file.
    "code",
    "cursor",
    "direnv",
    "open",
    "ptuf",
    "subl",
    "xdg-open",
    // PowerShell
    "clear-content",
    "gci",
    "get-acl",
    "get-childitem",
    "get-filehash",
    "get-item",
    "gi",
    "icacls",
    "invoke-item",
    "join-path",
    "resolve-path",
    "set-acl",
    "split-path",
    "test-path",
    "write-host",
    "write-output",
];

/// `git` subcommands that print names at most.
const SILENT_GIT: &[&str] = &[
    "add",
    "branch",
    "check-attr",
    "check-ignore",
    "checkout",
    "clean",
    "clone",
    "commit",
    "fetch",
    "filter-branch",
    "filter-repo",
    "init",
    "lfs",
    "ls-files",
    "ls-tree",
    "merge",
    "pull",
    "push",
    "rebase",
    "remote",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "rm",
    "sparse-checkout",
    "stage",
    "status",
    "submodule",
    "switch",
    "tag",
    "update-index",
    "worktree",
];

/// `git log` options that add no patch. Any other one may (`-p`, `-L`).
const SILENT_LOG_OPTIONS: &[&str] = &[
    "--",
    "--abbrev-commit",
    "--all",
    "--author",
    "--date",
    "--decorate",
    "--diff-filter",
    "--first-parent",
    "--follow",
    "--format",
    "--graph",
    "--max-count",
    "--name-only",
    "--name-status",
    "--no-merges",
    "--no-pager",
    "--oneline",
    "--pretty",
    "--reverse",
    "--since",
    "--stat",
    "--until",
    "-n",
];

/// Subcommands of `openssl` that print certificates and digests, or make a
/// new key, but never print an existing one.
const SILENT_OPENSSL: &[&str] = &[
    "crl", "dgst", "genpkey", "genrsa", "req", "s_client", "verify", "x509",
];

/// Options that hand the file to the program as its own settings.
const SETTINGS_OPTIONS: &[(&str, &[&str])] = &[
    (
        "--env-file",
        &[
            "docker",
            "docker-compose",
            "node",
            "podman",
            "podman-compose",
        ],
    ),
    (
        "--kubeconfig",
        &["helm", "k9s", "kubectl", "kustomize", "oc"],
    ),
    (
        "--private-key",
        &["ansible", "ansible-console", "ansible-playbook"],
    ),
];

/// Words that print those settings again (`docker compose config`,
/// `docker run --env-file .env alpine env`).
const SETTINGS_PRINTERS: &[&str] = &["config", "convert", "env", "printenv"];

/// Searchers whose first operand is a pattern.
const SEARCH_HEADS: &[&str] = &["ack", "ag", "rg", "ripgrep"];

/// Whether `argv`, unwrapped and not one of the known readers, may show the
/// content of a credentials file among its arguments.
pub(super) fn may_show_secret_file(argv: &Argv) -> bool {
    !is_silent(argv)
        && file_args(argv)
            .into_iter()
            .any(|word| names_secret_file(word) || (!is_flag(word) && can_expand_to_secret(word)))
}

/// Whether no argument of `argv` can make it show a credentials file.
pub(super) fn is_silent(argv: &Argv) -> bool {
    let head = argv.head_basename();
    let has = |name: &str| argv.args.iter().any(|a| a == name);
    match head {
        "" => true,
        "git" => git_is_silent(argv),
        "openssl" => argv
            .args
            .first()
            .is_some_and(|sub| SILENT_OPENSSL.contains(&sub.as_str())),
        // `xargs -a FILE echo`
        "xargs" | "parallel" => !argv
            .flags()
            .any(|f| f.starts_with("--a") || short_flag_cluster_contains(f, 'a')),
        "docker" | "podman" if has("context") => false,
        _ => {
            SILENT_HEADS.iter().any(|s| s.eq_ignore_ascii_case(head))
                || STDIN_SINK_HEADS.contains(&head)
                || invokes_network_sink(argv)
        },
    }
}

fn git_is_silent(argv: &Argv) -> bool {
    let Some((at, sub)) = subcommand(argv) else {
        return true;
    };
    let rest = &argv.args[at + 1..];
    match sub {
        "log" => rest.iter().filter(|a| a.starts_with('-')).all(|a| {
            let name = a.split_once('=').map_or(a.as_str(), |(name, _)| name);
            SILENT_LOG_OPTIONS.contains(&name)
                || a[1..]
                    .trim_start_matches('n')
                    .bytes()
                    .all(|b| b.is_ascii_digit())
        }),
        "stash" => !rest.iter().any(|a| a == "show" || shows_or_reads_file(a)),
        // Both show the staged changes with `-v`.
        "commit" | "status"
            if rest
                .iter()
                .any(|a| a == "--verbose" || short_flag_cluster_contains(a, 'v')) =>
        {
            false
        },
        _ => SILENT_GIT.contains(&sub) && !rest.iter().any(|a| shows_or_reads_file(a)),
    }
}

/// `git add -p` shows the changes, `git commit -F FILE` takes the message
/// from a file, and `--pathspec-from-file` prints the lines it cannot use.
fn shows_or_reads_file(arg: &str) -> bool {
    arg.starts_with("--pat")
        || arg.starts_with("--fil")
        || arg.starts_with("--i")
        || (!arg.starts_with("--")
            && ['p', 'i', 'F']
                .iter()
                .any(|flag| short_flag_cluster_contains(arg, *flag)))
}

/// The arguments of `argv` that may be files, leaving out search patterns,
/// settings files and the directory an archive is unpacked into.
pub(super) fn file_args(argv: &Argv) -> Vec<&str> {
    let head = argv.head_basename();
    let words: Vec<&str> = argv.args.iter().map(String::as_str).collect();
    if SEARCH_HEADS.contains(&head) || head.ends_with("grep") {
        return without_pattern(&words);
    }
    match head {
        "git" => match subcommand(argv) {
            Some((at, "grep")) => without_pattern(&words[at + 1..]),
            Some((at, _)) => words[at + 1..].to_vec(),
            None => Vec::new(),
        },
        "tar" | "gtar" | "bsdtar" if unpacks(&words) => {
            without_option(&words, &["-C", "--directory"])
        },
        _ => {
            let option = SETTINGS_OPTIONS
                .iter()
                .find(|(_, heads)| heads.contains(&head))
                .filter(|_| !words.iter().any(|w| SETTINGS_PRINTERS.contains(w)));
            match option {
                Some((option, _)) => without_option(&words, &[option]),
                None => words,
            }
        },
    }
}

fn unpacks(words: &[&str]) -> bool {
    words.first().is_some_and(|mode| {
        matches!(*mode, "--extract" | "--get") || (!mode.starts_with("--") && mode.contains('x'))
    })
}

fn without_option<'a>(words: &[&'a str], names: &[&str]) -> Vec<&'a str> {
    let mut is_value = false;
    words
        .iter()
        .copied()
        .filter(|word| {
            let skip = std::mem::take(&mut is_value);
            is_value = !skip && names.contains(word);
            !skip
                && !word
                    .split_once('=')
                    .is_some_and(|(name, _)| names.contains(&name))
        })
        .collect()
}

/// Drop the pattern of a search, if it is certain which word that is: the
/// first one after options that take no value. With `-e` or `-f` anywhere,
/// every operand is a file.
fn without_pattern<'a>(words: &[&'a str]) -> Vec<&'a str> {
    let is_switch = |word: &str| {
        matches!(
            word,
            "--" | "--hidden" | "--no-ignore" | "--no-heading" | "--ignore-case" | "--line-number"
        ) || word.strip_prefix('-').is_some_and(|c| {
            !c.is_empty() && c.bytes().all(|b| b"clinoqrsvwEFHILPSUh".contains(&b))
        })
    };
    let mut words = words.to_vec();
    let Some(first) = words.iter().position(|w| !is_switch(w)) else {
        return words;
    };
    let gives_pattern = |word: &&str| {
        word.starts_with("--r")
            || word.starts_with("--f")
            || (is_flag(word) && !word.starts_with("--") && word.contains(['e', 'f']))
    };
    if !is_flag(words[first]) && !words.iter().any(gives_pattern) {
        words.remove(first);
    }
    words
}

/// Whether `word` names a credentials file, by itself or in a compound
/// value (`--in=FILE`, `HEAD:FILE`, `DIR:/mnt:ro`). Text with blanks is a
/// message far more often than a file, unless it starts like a path.
pub(super) fn names_secret_file(word: &str) -> bool {
    if word.starts_with("http://") || word.starts_with("https://") {
        return false;
    }
    let value = match word.split_once('=') {
        Some(("--exclude", _)) => return false,
        Some((name, value)) if !name.contains('/') => value,
        _ => word,
    };
    if value.contains(char::is_whitespace) && !value.starts_with(['/', '~', '.', '$']) {
        return false;
    }
    // `-o jsonpath='{.data.key}'`
    if value.contains("{.") && !value.contains(',') {
        return false;
    }
    std::iter::once(value)
        .chain(value.split([':', '=', ',', '@']))
        // `-in.env`, `-T.env`: nothing marks where the value starts.
        .chain(attached_value(word))
        .any(is_secret_file)
}

fn attached_value(word: &str) -> Option<&str> {
    let cluster = word.strip_prefix('-')?;
    cluster
        .find(['.', '/', '~', '$'])
        .map(|start| &cluster[start..])
}

/// A credentials path that is not just a sample such as `.env.example`.
pub(super) fn is_secret_file(path: &str) -> bool {
    matches_sensitive_path(path) && !is_sample(path)
}

fn is_sample(path: &str) -> bool {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    name.starts_with(".env.")
        && [".example", ".sample", ".template", ".dist"]
            .iter()
            .any(|end| name.ends_with(end))
        && !name.contains(['*', '?', '[', ',', ':', '{'])
        && !matches_sensitive_path(&format!("{dir}/"))
}
