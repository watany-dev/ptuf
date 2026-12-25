//! Git configuration facts shared by the shell parser and the
//! `core.git` rules: which `key = value` pairs an invocation sets (via
//! `git -c` / `--config` / `--config-env` or a persistent `git config`
//! write), and which of those values git will run as a shell command.

use crate::facts::shell::{Argv, long_flag_matches, unwrap_all_prefix_wrappers};

/// Global `git` options that take the next token as their value.
/// `--shallow-file` is undocumented; `--super-prefix` was removed in
/// git 2.40 but older releases still accept it.
const GLOBAL_VALUE_FLAGS: &[&str] = &[
    "-c",
    "--config",
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--exec-path",
    "--super-prefix",
    "--config-env",
    "--attr-source",
    "--shallow-file",
];

/// Global `git` options that take no value.
const GLOBAL_BARE_FLAGS: &[&str] = &[
    "--html-path",
    "--man-path",
    "--info-path",
    "-p",
    "--paginate",
    "-P",
    "--no-pager",
    "--no-lazy-fetch",
    "--no-replace-objects",
    "--no-optional-locks",
    "--no-advice",
    "--bare",
    "--literal-pathspecs",
    "--no-literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];

/// `git config` options that take the next token as their value.
const CONFIG_VALUE_FLAGS: &[&str] = &[
    "-f",
    "--file",
    "--blob",
    "-t",
    "--type",
    "--default",
    "--comment",
    "--value",
];

/// `git config` modes that read or remove rather than set. Matched
/// exactly: an abbreviated `--unse` is judged as a write.
const CONFIG_READ_FLAGS: &[&str] = &[
    "--get",
    "--get-all",
    "--get-regexp",
    "--get-urlmatch",
    "--get-color",
    "--get-colorbool",
    "-l",
    "--list",
    "--unset",
    "--unset-all",
    "--remove-section",
    "--rename-section",
    "-e",
    "--edit",
];

/// `git config <subcommand>` (git 2.46+) verbs other than `set`.
const CONFIG_READ_VERBS: &[&str] = &[
    "get",
    "list",
    "unset",
    "rename-section",
    "remove-section",
    "edit",
];

/// Config keys whose value git runs through the shell (`*` stands for
/// one subsection, which may itself contain dots). `alias.*` only runs
/// a shell when the value starts with `!`.
const EXEC_KEYS: &[&str] = &[
    "core.sshcommand",
    "core.pager",
    "core.editor",
    "core.fsmonitor",
    "core.askpass",
    "credential.helper",
    "credential.*.helper",
    "diff.external",
    "diff.*.textconv",
    "diff.*.command",
    "merge.*.driver",
    "filter.*.clean",
    "filter.*.smudge",
    "filter.*.process",
    "gpg.program",
    "gpg.*.program",
    "sequence.editor",
    "pager.*",
    "difftool.*.cmd",
    "mergetool.*.cmd",
    "man.*.cmd",
    "browser.*.cmd",
    "remote.*.uploadpack",
    "remote.*.receivepack",
    "uploadpack.packobjectshook",
    "sendemail.sendmailcmd",
];

/// The global options of a git argv as `(option, separate value)`, and the
/// index of the subcommand in `args`. Every caller must share this walk: a
/// value may itself be spelled like an option or a subcommand.
fn split_globals(argv: &Argv) -> (Vec<(&str, Option<&str>)>, Option<usize>) {
    let mut options = Vec::new();
    if argv.head_basename() != "git" {
        return (options, None);
    }
    let mut iter = argv.args.iter().map(String::as_str).enumerate();
    while let Some((i, a)) = iter.next() {
        // An unquoted empty variable is no word in bash.
        if a.is_empty() {
            continue;
        }
        if !a.starts_with('-') {
            return (options, Some(i));
        }
        let value = if GLOBAL_VALUE_FLAGS.contains(&a) {
            iter.next().map(|(_, v)| v)
        } else {
            None
        };
        options.push((a, value));
    }
    (options, None)
}

/// `(index of the subcommand in args, subcommand)` for a git argv.
/// `None` when there is none (`git --version`) or the head is not git.
pub(crate) fn subcommand(argv: &Argv) -> Option<(usize, &str)> {
    let i = split_globals(argv).1?;
    Some((i, argv.args[i].as_str()))
}

/// Whether a global option git does not document precedes the subcommand.
/// Such an option may take the next word as its value, in which case
/// [`subcommand`] names the wrong word. `--opt=value` is self-contained
/// and cannot shift the subcommand.
pub(crate) fn has_unknown_global_option(argv: &Argv) -> bool {
    split_globals(argv)
        .0
        .iter()
        .map(|(option, _)| *option)
        // git hands everything after these to `git help` / `git version`.
        .take_while(|o| !["-h", "--help", "-v", "--version"].contains(o))
        .any(|o| {
            !o.contains('=') && !GLOBAL_VALUE_FLAGS.contains(&o) && !GLOBAL_BARE_FLAGS.contains(&o)
        })
}

/// Every `(key, value)` this git invocation sets: `-c key=value`,
/// `--config key=value`, `--config=key=value`, `--config-env key=VAR`
/// (value `None`: it lives in the environment), and a persistent
/// `git config [scope] key value` / `git config set key value`.
pub(crate) fn config_assignments(argv: &Argv) -> Vec<(String, Option<String>)> {
    // Every parsed command passes through here; skip the wrapper-unwrap
    // clone unless `git` can be the head (`git …`, `sudo git …`,
    // `env -S 'git …'`).
    if argv.head_basename() != "git" && !argv.args.iter().any(|a| a.contains("git")) {
        return Vec::new();
    }
    let argv = unwrap_all_prefix_wrappers(argv);
    if argv.head_basename() != "git" {
        return Vec::new();
    }
    let mut out = Vec::new();
    let (options, sub) = split_globals(&argv);
    for (option, value) in options {
        let (flag, value) = match value {
            Some(v) => (option, v),
            None => option.split_once('=').unwrap_or((option, "")),
        };
        // git splits `--config-env` at the last `=`: a key may contain
        // one, a variable name may not.
        let assignment = match flag {
            "-c" | "--config" => value.split_once('=').map(|(k, v)| (k, Some(v))),
            "--config-env" => value.rsplit_once('=').map(|(k, _)| (k, None)),
            _ => None,
        };
        if let Some((k, v)) = assignment {
            out.push((k.trim().to_owned(), v.map(str::to_owned)));
        }
    }
    if let Some(i) = sub.filter(|i| argv.args[*i] == "config") {
        out.extend(persistent_assignment(&argv.args[i + 1..]));
    }
    out
}

fn persistent_assignment(args: &[String]) -> Option<(String, Option<String>)> {
    let mut positional = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        let a = a.as_str();
        if CONFIG_READ_FLAGS.contains(&a) {
            return None;
        }
        let takes_value = CONFIG_VALUE_FLAGS.iter().any(|flag| {
            flag.strip_prefix("--").map_or(a == *flag, |name| {
                !a.contains('=') && long_flag_matches(a, name)
            })
        });
        if takes_value {
            iter.next();
            continue;
        }
        // An empty key is invalid, so a leading empty word is the value of
        // an option not listed above; an empty *value* still counts.
        if a.starts_with('-') || (a.is_empty() && positional.is_empty()) {
            continue;
        }
        positional.push(a);
    }
    if let Some(verb) = positional.first() {
        if CONFIG_READ_VERBS.contains(verb) {
            return None;
        }
        if *verb == "set" {
            positional.remove(0);
        }
    }
    match positional.as_slice() {
        [key, value, ..] => Some(((*key).to_owned(), Some((*value).to_owned()))),
        _ => None,
    }
}

/// Whether git runs `value` of `key` as a shell command. An unknown
/// value (`None`) is assumed to be a shell alias when `key` is an alias.
pub(crate) fn is_exec_assignment(key: &str, value: Option<&str>) -> bool {
    exec_payload(key, value.unwrap_or("!")).is_some()
}

/// The shell code git runs for `key = value`, if any: the value itself
/// for exec keys, or an alias body with its leading `!` stripped.
fn exec_payload<'v>(key: &str, value: &'v str) -> Option<&'v str> {
    let key = key.to_ascii_lowercase();
    if key.starts_with("alias.") {
        let body = value.trim_start();
        return body.starts_with('!').then(|| body.trim_start_matches('!'));
    }
    EXEC_KEYS
        .iter()
        .any(|p| key_matches(p, &key))
        .then_some(value)
}

fn key_matches(pattern: &str, key: &str) -> bool {
    match pattern.split_once(".*") {
        None => pattern == key,
        Some((section, tail)) => key
            .strip_prefix(section)
            .and_then(|r| r.strip_prefix('.'))
            .is_some_and(|rest| match tail {
                "" => !rest.is_empty(),
                tail => rest.strip_suffix(tail).is_some_and(|sub| !sub.is_empty()),
            }),
    }
}

/// Shell code this git invocation hands to `sh -c` through its config:
/// the values of exec keys, with an alias's leading `!` stripped.
pub(crate) fn exec_payloads(argv: &Argv) -> Vec<String> {
    config_assignments(argv)
        .iter()
        .filter_map(|(k, v)| exec_payload(k, v.as_deref()?).map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::shell::parse;

    fn first(cmd: &str) -> Argv {
        parse(cmd).segments[0].commands[0].clone()
    }

    #[test]
    fn collects_overrides_and_persistent_writes() {
        assert_eq!(
            config_assignments(&first(
                "git -c core.hooksPath=/dev/null --config=a.b=c commit"
            )),
            [
                ("core.hooksPath".into(), Some("/dev/null".into())),
                ("a.b".into(), Some("c".into()))
            ]
        );
        assert_eq!(
            config_assignments(&first(
                "git --config-env a.x=y.b=V --config-env=c.d=W fetch"
            )),
            [("a.x=y.b".into(), None), ("c.d".into(), None)]
        );
        for cmd in [
            "git config core.hooksPath /dev/null",
            "git config --global core.hooksPath /dev/null",
            "git config --file x.cfg core.hooksPath /dev/null",
            "git config set core.hooksPath /dev/null",
            "sudo git config --add core.hooksPath /dev/null",
            "git config --fil x.cfg core.hooksPath /dev/null",
            "git config --fil=x.cfg core.hooksPath /dev/null",
            "git config --typ path core.hooksPath /dev/null",
            "git config -t path core.hooksPath /dev/null",
        ] {
            assert_eq!(
                config_assignments(&first(cmd)),
                [("core.hooksPath".to_string(), Some("/dev/null".to_string()))],
                "{cmd}"
            );
        }
        for cmd in [
            "git config --unset core.hooksPath",
            "git config --get core.hooksPath",
            "git config get core.hooksPath",
            "git config core.hooksPath",
            "git config -l",
            "git status",
        ] {
            assert!(config_assignments(&first(cmd)).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn exec_keys_and_aliases() {
        for (k, v) in [
            ("core.sshCommand", "x"),
            ("core.pager", "x"),
            ("alias.x", "!rm -rf /"),
            ("diff.foo.textconv", "x"),
            ("filter.a.b.smudge", "x"),
            ("credential.https://x.helper", "x"),
            ("pager.log", "x"),
        ] {
            assert!(is_exec_assignment(k, Some(v)), "{k}");
        }
        for (k, v) in [
            ("alias.st", "status"),
            ("diff.textconv", "x"),
            ("pager", "x"),
            ("user.name", "x"),
        ] {
            assert!(!is_exec_assignment(k, Some(v)), "{k}");
        }
        assert_eq!(
            exec_payloads(&first("git -c alias.x='!rm -rf /' x")),
            ["rm -rf /"]
        );
    }
}
