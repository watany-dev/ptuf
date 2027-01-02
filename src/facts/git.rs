//! Git configuration facts shared by the shell parser and the
//! `core.git` rules: the subcommand, which `key = value` pairs an
//! invocation sets (via `git -c` / `--config` / `--config-env`, the
//! `GIT_CONFIG_KEY_<n>` environment, or a persistent `git config`
//! write), the shell commands git itself will run (values of those pairs,
//! of subcommand options and operands, and of the environment), and the git
//! commands an alias or a `git-push` style program name stands for.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::facts::parallel::quote;
use crate::facts::shell::{
    Argv, EnvAssignment, head_basename, long_flag_matches, unwrap_all_prefix_wrappers,
};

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
/// one subsection, which may itself contain dots).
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
    "sendemail.*.sendmailcmd",
    "sendemail.tocmd",
    "sendemail.*.tocmd",
    "sendemail.cccmd",
    "sendemail.*.cccmd",
    "sendemail.headercmd",
    "sendemail.*.headercmd",
    "difftool.*.path",
    "mergetool.*.path",
    "man.*.path",
    "browser.*.path",
    "guitool.*.cmd",
    "interactive.difffilter",
    "tar.*.command",
    "trailer.*.command",
    "trailer.*.cmd",
    "gpg.ssh.defaultkeycommand",
    "core.alternaterefscommand",
    "core.gitproxy",
    "gc.recentobjectshook",
    "imap.tunnel",
    "instaweb.httpd",
    "hook.*.command",
];

/// Config keys whose value git runs only when it starts with the given
/// marker. Any other value is data: `alias.st=status`, a mail host name.
const MARKED_EXEC_KEYS: &[(&str, char)] = &[
    ("alias.*", '!'),
    ("submodule.*.update", '!'),
    ("sendemail.smtpserver", '/'),
    ("sendemail.*.smtpserver", '/'),
];

/// Config keys that make git run code their value does not spell out: a
/// directory of hooks or modules, a transport helper's name, or leave to
/// run `ext::` URLs.
const UNREAD_EXEC_KEYS: &[&str] = &[
    "core.hookspath",
    "init.templatedir",
    "instaweb.modulepath",
    "remote.*.vcs",
    "protocol.allow",
    "protocol.ext.allow",
];

struct ExecOption {
    subcommands: &'static [&'static str],
    /// Long names without `--`; git accepts unique prefixes.
    long: &'static [&'static str],
    short: Option<char>,
    /// Short options that own the rest of their cluster, so the letters
    /// after them are not flags (`grep -eTODO`).
    value_shorts: &'static [char],
    /// The value must sit in the same word (`grep -Oless`).
    attached_only: bool,
    /// git appends the repository path to the value.
    takes_repository: bool,
}

impl ExecOption {
    const fn long(subcommands: &'static [&'static str], long: &'static [&'static str]) -> Self {
        Self {
            subcommands,
            long,
            short: None,
            value_shorts: &[],
            attached_only: false,
            takes_repository: false,
        }
    }

    const fn transport(
        subcommands: &'static [&'static str],
        long: &'static [&'static str],
    ) -> Self {
        Self {
            takes_repository: true,
            ..Self::long(subcommands, long)
        }
    }

    /// The value `word` gives this option, where `next` is the word after it.
    fn value<'a>(&self, word: &'a str, next: Option<&'a str>) -> Option<&'a str> {
        // `send-email --to` / `--cc` are addresses, not short for `--to-cmd`.
        if ["--to", "--cc"].contains(&word.split('=').next()?) {
            return None;
        }
        let next = next.filter(|_| !self.attached_only);
        if self.long.iter().any(|name| long_flag_matches(word, name)) {
            return word.split_once('=').map(|(_, value)| value).or(next);
        }
        let cluster = word.strip_prefix('-').filter(|c| !c.starts_with('-'))?;
        let at = cluster.find(|c| Some(c) == self.short || self.value_shorts.contains(&c))?;
        let rest = cluster[at..].strip_prefix(self.short?)?;
        if rest.is_empty() { next } else { Some(rest) }
    }
}

const EXEC_OPTIONS: &[ExecOption] = &[
    ExecOption {
        short: Some('x'),
        value_shorts: &['s', 'X', 'C', 'S'],
        ..ExecOption::long(&["rebase"], &["exec"])
    },
    ExecOption {
        short: Some('x'),
        value_shorts: &['t', 'S', 'G', 'O', 'U', 'l'],
        ..ExecOption::long(&["difftool"], &["extcmd"])
    },
    ExecOption {
        short: Some('O'),
        value_shorts: &['e', 'f', 'A', 'B', 'C', 'm'],
        attached_only: true,
        ..ExecOption::long(&["grep"], &["open-files-in-pager"])
    },
    ExecOption {
        short: Some('u'),
        value_shorts: &['b', 'c', 'j', 'o'],
        ..ExecOption::transport(&["clone"], &["upload-pack"])
    },
    ExecOption::transport(
        &["fetch", "pull", "ls-remote", "fetch-pack"],
        &["upload-pack", "exec"],
    ),
    ExecOption::transport(&["push", "send-pack"], &["receive-pack", "exec"]),
    ExecOption::transport(&["archive"], &["exec"]),
    ExecOption {
        short: Some('d'),
        value_shorts: &['p', 'b', 'm'],
        ..ExecOption::long(&["instaweb"], &["httpd"])
    },
    ExecOption::long(
        &["filter-branch"],
        &[
            "setup",
            "env-filter",
            "tree-filter",
            "index-filter",
            "parent-filter",
            "msg-filter",
            "commit-filter",
            "tag-name-filter",
        ],
    ),
    ExecOption::long(
        &["send-email"],
        &["sendmail-cmd", "to-cmd", "cc-cmd", "header-cmd"],
    ),
];

const EXEC_ENV: &[&str] = &[
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "VISUAL",
    "EDITOR",
    "GIT_PAGER",
    "PAGER",
    "GIT_EXTERNAL_DIFF",
    "GIT_PROXY_COMMAND",
    "GIT_SSH_COMMAND",
];

const URL_SUBCOMMANDS: &[&str] = &[
    "clone",
    "fetch",
    "pull",
    "push",
    "ls-remote",
    "remote",
    "submodule",
    "archive",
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

/// The directories git runs from: every `-C DIR`, each relative to the one
/// before it, and the last `option` (`--work-tree` or `--git-dir`), relative
/// to where those lead. An empty `-C` stays in place.
pub(crate) fn directory_options<'a>(
    argv: &'a Argv,
    option: &str,
) -> (Vec<&'a str>, Option<&'a str>) {
    let mut changes = Vec::new();
    let mut last = None;
    for (given, value) in split_globals(argv).0 {
        match value {
            Some(dir) if given == "-C" && !dir.is_empty() => changes.push(dir),
            Some(dir) if given == option => last = Some(dir),
            _ => {
                let attached = given
                    .strip_prefix(option)
                    .and_then(|rest| rest.strip_prefix('='));
                last = attached.or(last);
            },
        }
    }
    (changes, last)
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

/// Variables outside `GIT_*` that git or a hook manager it starts reads,
/// besides [`EXEC_ENV`].
const OTHER_VARIABLES: &[&str] = &[
    "SSH_ASKPASS",
    "HUSKY",
    "LEFTHOOK",
    "PRE_COMMIT_ALLOW_NO_CONFIG",
    "SKIP",
    "CORE_HOOKSPATH",
];

/// Whether `argv`, without prefix wrappers, runs git or a `git-push` style
/// program.
pub(crate) fn is_git(argv: &Argv) -> bool {
    argv.head_basename() == "git" || dashed_subcommand(&argv.head).is_some()
}

/// Whether a git rule may judge a command by the environment variable
/// `name`. Only such variables are carried over from an earlier `export`.
/// Ignores case because Windows does.
pub(crate) fn reads_variable(name: &str) -> bool {
    name.get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("GIT_"))
        || OTHER_VARIABLES
            .iter()
            .chain(EXEC_ENV)
            .any(|v| name.eq_ignore_ascii_case(v))
}

const CONFIG_KEY_ENV: &str = "GIT_CONFIG_KEY_";

/// Known environment as git sees it: the last assignment of a name
/// wins. Names are case-sensitive, so `v=true` does not replace `V=false`.
fn env_map(argv: &Argv) -> HashMap<&str, &str> {
    argv.env_assignments
        .iter()
        .map(|e| (e.key.as_str(), e.value.as_str()))
        .collect()
}

/// The `<n>` of a `GIT_CONFIG_KEY_<n>` variable name. Ignores case
/// because Windows does.
fn config_key_index(name: &str) -> Option<&str> {
    let (prefix, index) = name.split_at_checked(CONFIG_KEY_ENV.len())?;
    prefix.eq_ignore_ascii_case(CONFIG_KEY_ENV).then_some(index)
}

/// Whether the shell will still rewrite part of `word`, so its final
/// text is not known here.
pub(crate) fn is_unexpanded(word: &str) -> bool {
    word.contains(['$', '`'])
}

/// Whether the inline environment injects config whose keys the command
/// line does not show: `GIT_CONFIG_PARAMETERS` (git's internal quoting,
/// not decoded here), or a `GIT_CONFIG_COUNT` that is not a number or
/// covers a `GIT_CONFIG_KEY_<n>` with no readable inline assignment.
pub(crate) fn injects_unreadable_config(argv: &Argv) -> bool {
    let readable_keys: HashSet<&str> = argv
        .env_assignments
        .iter()
        .filter(|e| !e.value.trim().is_empty() && !is_unexpanded(&e.value))
        .filter_map(|e| config_key_index(&e.key))
        .collect();
    argv.env_assignments.iter().any(|e| {
        let value = e.value.trim();
        if value.is_empty() {
            return false;
        }
        if e.key.eq_ignore_ascii_case("GIT_CONFIG_PARAMETERS") {
            return true;
        }
        if config_key_index(&e.key).is_some() {
            return is_unexpanded(value);
        }
        // `any` stops at the first gap, so a huge count is cheap.
        e.key.eq_ignore_ascii_case("GIT_CONFIG_COUNT")
            && value.parse::<u64>().map_or(true, |n| {
                (0..n).any(|i| !readable_keys.contains(i.to_string().as_str()))
            })
    })
}

fn git_argv(argv: &Argv) -> Option<Cow<'_, Argv>> {
    // Every parsed command passes through here; skip the wrapper-unwrap
    // clone unless `git` can be the head (`git …`, `sudo git …`,
    // `env -S 'git …'`).
    if argv.head_basename() != "git" && !argv.args.iter().any(|a| a.contains("git")) {
        return None;
    }
    let argv = unwrap_all_prefix_wrappers(argv);
    (argv.head_basename() == "git").then_some(argv)
}

/// Every `(key, value)` this git invocation sets: `-c key=value`,
/// `--config key=value`, `--config=key=value`, `--config-env key=VAR`,
/// inline `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>`, and the
/// [`persisted_assignments`]. A bare `-c key` means `true`.
///
/// The value is `None` when it lives in an environment variable the
/// command line does not assign.
pub(crate) fn config_assignments(argv: &Argv) -> Vec<(String, Option<String>)> {
    let Some(argv) = git_argv(argv) else {
        return Vec::new();
    };
    let env = env_map(&argv);
    let env_value = |name: &str| env.get(name).copied();
    // A `GIT_CONFIG_KEY_<n>` counts without an inline `GIT_CONFIG_COUNT`,
    // which may already be exported.
    let mut out: Vec<(String, Option<String>)> = argv
        .env_assignments
        .iter()
        .filter_map(|e| {
            let index = config_key_index(&e.key)?;
            let value = env_value(&format!("GIT_CONFIG_VALUE_{index}"));
            Some((e.value.trim().to_owned(), value.map(str::to_owned)))
        })
        .collect();
    let (options, sub) = split_globals(&argv);
    for (option, value) in options {
        let (flag, value) = match value {
            Some(v) => (option, v),
            None => option.split_once('=').unwrap_or((option, "")),
        };
        // git splits `--config-env` at the last `=`: a key may contain
        // one, a variable name may not.
        let assignment = match flag {
            "-c" | "--config" => config_option(value).map(|(k, v)| (k, Some(v))),
            "--config-env" => value.rsplit_once('=').map(|(k, var)| (k, env_value(var))),
            _ => None,
        };
        if let Some((k, v)) = assignment {
            out.push((k.trim().to_owned(), v.map(str::to_owned)));
        }
    }
    if let Some(i) = sub {
        out.extend(persisted_by(&argv.args[i], &argv.args[i + 1..]));
    }
    out
}

/// `key=value`, or `key` alone, which git reads as `key=true`.
fn config_option(word: &str) -> Option<(&str, &str)> {
    word.split_once('=')
        .or_else(|| (!word.is_empty()).then_some((word, "true")))
}

/// The assignments that outlive this (unwrapped) invocation: `git config key
/// value`, and `git clone -c key=value`, which writes to the new repository.
pub(crate) fn persisted_assignments(argv: &Argv) -> Vec<(String, Option<String>)> {
    subcommand(argv).map_or_else(Vec::new, |(i, sub)| persisted_by(sub, &argv.args[i + 1..]))
}

fn persisted_by(sub: &str, args: &[String]) -> Vec<(String, Option<String>)> {
    match sub {
        "config" => persistent_assignment(args).into_iter().collect(),
        "clone" => clone_assignments(args),
        _ => Vec::new(),
    }
}

/// `git clone` short options that take a value.
const CLONE_VALUE_SHORTS: &[char] = &['c', 'o', 'b', 'u', 'j'];

/// Every word that could be a `-c` counts, even where it may be another
/// option's value or an operand: which long options take one is not known
/// here, and a missed `-c` hides the setting.
fn clone_assignments(args: &[String]) -> Vec<(String, Option<String>)> {
    args.iter()
        .enumerate()
        .filter_map(|(i, a)| {
            let attached = if long_flag_matches(a, "config") {
                a.split_once('=').map(|(_, value)| value)
            } else {
                let cluster = a.strip_prefix('-').filter(|c| !c.starts_with('-'))?;
                let flag = cluster.find(CLONE_VALUE_SHORTS)?;
                let value = cluster[flag..].strip_prefix('c')?;
                (!value.is_empty()).then_some(value)
            };
            let (key, value) =
                config_option(attached.or_else(|| args.get(i + 1).map(String::as_str))?)?;
            Some((key.trim().to_owned(), Some(value.to_owned())))
        })
        .collect()
}

fn persistent_assignment(args: &[String]) -> Option<(String, Option<String>)> {
    let mut positional = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        let a = a.as_str();
        // git stops reading options at the key, so the value may look like one.
        if !matches!(positional.as_slice(), [] | ["set"]) {
            positional.push(a);
            continue;
        }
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

/// Whether setting `key` to `value` makes git run a command. An unknown
/// value is assumed to be one wherever the key allows it.
pub(crate) fn is_exec_assignment(key: &str, value: Option<&str>) -> bool {
    // `alias.x=$V` may expand to a `!shell` body, `~/x` to an absolute path.
    let value = value.filter(|v| !v.trim_start().starts_with(['$', '`', '~']));
    let lower = key.to_ascii_lowercase();
    if UNREAD_EXEC_KEYS.iter().any(|p| key_matches(p, &lower)) {
        // An empty template directory copies nothing.
        let off = if lower.starts_with("protocol.") {
            "never"
        } else {
            ""
        };
        return value.is_none_or(|v| v.trim() != off);
    }
    value.map_or_else(
        || exec_marker(&lower).is_some(),
        |v| exec_payload(key, v).is_some(),
    )
}

/// How git decides to run the value of `key`, already lower-cased:
/// `Some(None)` always, `Some(Some(c))` when the value starts with `c`.
fn exec_marker(key: &str) -> Option<Option<char>> {
    if EXEC_KEYS.iter().any(|p| key_matches(p, key)) {
        return Some(None);
    }
    MARKED_EXEC_KEYS
        .iter()
        .find(|(p, _)| key_matches(p, key))
        .map(|(_, marker)| Some(*marker))
}

/// The shell code git runs for `key = value`, if any: the value without
/// the leading `!` of an alias or a credential helper, or the command of an
/// `ext::` URL.
fn exec_payload(key: &str, value: &str) -> Option<String> {
    let value = value.trim_start();
    if let Some(marker) = exec_marker(&key.to_ascii_lowercase()) {
        return marker
            .is_none_or(|c| value.starts_with(c))
            .then(|| value.trim_start_matches('!').to_owned());
    }
    ext_url_command(value)
}

/// The command of an `ext::COMMAND` URL as shell code. git splits it at
/// spaces, and `% ` stands for a space inside a word.
fn ext_url_command(url: &str) -> Option<String> {
    url.strip_prefix("ext::")
        .map(|command| command.replace("% ", "\\ "))
}

/// Whether the lower-case `key` is `pattern`, where `.*` stands for one
/// subsection.
pub(crate) fn key_matches(pattern: &str, key: &str) -> bool {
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

/// Shell code this git invocation runs: config values, option values,
/// operands, and the environment variables naming an editor, pager, etc.
pub(crate) fn exec_payloads(argv: &Argv) -> Vec<String> {
    let Some(argv) = git_argv(argv) else {
        return Vec::new();
    };
    let mut out: Vec<String> = config_assignments(&argv)
        .iter()
        .filter_map(|(k, v)| exec_payload(k, v.as_deref()?))
        .collect();
    out.extend(
        argv.env_assignments
            .iter()
            .filter(|e| EXEC_ENV.iter().any(|name| e.key.eq_ignore_ascii_case(name)))
            .map(|e| e.value.clone()),
    );
    if let Some((i, sub)) = subcommand(&argv) {
        // An unquoted empty variable is no word in bash.
        let words: Vec<&str> = argv.args[i + 1..]
            .iter()
            .map(String::as_str)
            .filter(|a| !a.is_empty())
            .collect();
        out.extend(option_payloads(sub, &words));
        out.extend(operand_payload(sub, &words));
        if URL_SUBCOMMANDS.contains(&sub) {
            out.extend(words.iter().filter_map(|a| {
                // `archive --remote=ext::…`
                let url = a.strip_prefix("--").and_then(|o| o.split_once('='));
                ext_url_command(url.map_or(a, |(_, url)| url))
            }));
        }
    }
    out.retain(|code| !code.trim().is_empty());
    out
}

/// Values of the [`EXEC_OPTIONS`] of `sub`. Every word is tried, even one
/// that is another option's value, so that none can hide a real option.
fn option_payloads(sub: &str, args: &[&str]) -> Vec<String> {
    // Which operand is the repository depends on the other options, so
    // every one is appended.
    let operands = args
        .iter()
        .map(|a| a.strip_prefix("--remote=").unwrap_or(a))
        .filter(|a| !a.starts_with('-'))
        .fold(String::new(), append_quoted);
    EXEC_OPTIONS
        .iter()
        .filter(|option| option.subcommands.contains(&sub))
        .flat_map(|option| {
            args.iter()
                .enumerate()
                .filter_map(|(i, word)| option.value(word, args.get(i + 1).copied()))
                .map(|code| {
                    let operands = if option.takes_repository {
                        &operands
                    } else {
                        ""
                    };
                    format!("{code}{operands}")
                })
        })
        .collect()
}

/// The subcommand a dashed program name runs: `push` for `git-push` or
/// `/usr/lib/git-core/git-push`.
pub(crate) fn dashed_subcommand(head: &str) -> Option<&str> {
    head_basename(head)
        .strip_prefix("git-")
        .filter(|sub| !sub.is_empty() && !sub.starts_with('-'))
}

/// Alias definitions as (lower-case name, value).
pub(crate) type Aliases = BTreeSet<(String, String)>;

/// Aliases that end up in the config file, for other commands to use.
pub(crate) fn persisted_aliases(argv: &Argv) -> Aliases {
    if !may_run_git(argv) {
        return Aliases::new();
    }
    aliases(persisted_assignments(&unwrap_all_prefix_wrappers(argv)))
}

fn aliases(assignments: Vec<(String, Option<String>)>) -> Aliases {
    assignments
        .into_iter()
        .filter_map(|(key, value)| {
            let key = key.to_ascii_lowercase();
            let name = key.strip_prefix("alias.")?;
            // `alias.NAME.command` is the newer spelling of `alias.NAME`.
            let name = name.strip_suffix(".command").unwrap_or(name);
            Some((name.to_owned(), value?))
        })
        .collect()
}

/// Cheap check that spares every other command the wrapper-unwrap copy.
fn may_run_git(argv: &Argv) -> bool {
    argv.head_basename().starts_with("git") || argv.args.iter().any(|a| a.contains("git"))
}

/// Alias expansions tried for one command; each copies its words.
const ALIAS_EXPANSIONS_MAX: usize = 16;

/// The arguments of a `git` command that another one stands for, or `None`
/// when following its aliases was given up.
pub(crate) type Implied = Option<Vec<String>>;

/// The environment of `argv`, and the `git` commands it stands for:
///
/// - `push …` for `git-push …`;
/// - the command behind an alias, from its own config or from `stored`.
///   Every value of a name is tried, and every step of a chain counts:
///   which definition ran, and whether git prefers a builtin of the same
///   name, is not decided here;
/// - every alias it stores, as if used without arguments: later calls that
///   use it may not be on this command line.
///
/// `!shell` aliases are left to [`exec_payloads`]. `pay` is asked for the bytes
/// of an expansion before it is built.
pub(crate) fn implied_commands(
    argv: &Argv,
    stored: &Aliases,
    pay: &dyn Fn(usize) -> bool,
) -> (Vec<EnvAssignment>, Vec<Implied>) {
    if !may_run_git(argv) {
        return (Vec::new(), Vec::new());
    }
    let argv = unwrap_all_prefix_wrappers(argv);
    let mut out = Vec::new();
    if let Some(sub) = dashed_subcommand(&argv.head) {
        let words = std::iter::once(sub.to_owned()).chain(argv.args.iter().cloned());
        out.push(Some(words.collect()));
    } else if argv.head_basename() == "git" {
        let own = aliases(config_assignments(&argv));
        expand_aliases(argv.args.clone(), [&own, stored], pay, &mut out);
        for (_, value) in persisted_aliases(&argv) {
            if let Some(words) = split_alias(&value) {
                out.push(Some(words.clone()));
                expand_aliases(words, [&own, stored], pay, &mut out);
            }
        }
    }
    (argv.into_owned().env_assignments, out)
}

/// Add every expansion of the aliases that `git ARGS` calls.
fn expand_aliases(
    args: Vec<String>,
    known: [&Aliases; 2],
    pay: &dyn Fn(usize) -> bool,
    out: &mut Vec<Implied>,
) {
    let mut expansions = 0;
    // A command, and the aliases that led to it. git refuses an alias that
    // leads back to itself.
    let mut pending = vec![(bare_git(args), Vec::new())];
    while let Some((current, used)) = pending.pop() {
        let Some((i, sub)) = subcommand(&current) else {
            continue;
        };
        let name = sub.to_ascii_lowercase();
        if used.contains(&name) {
            continue;
        }
        let from = (name.clone(), String::new());
        let values = known.into_iter().flat_map(|aliases| {
            aliases
                .range(from.clone()..)
                .take_while(|(alias, _)| *alias == name)
        });
        let len: usize = current.args.iter().map(String::len).sum();
        for (_, value) in values {
            if expansions == ALIAS_EXPANSIONS_MAX || !pay(len + value.len()) {
                out.push(None);
                return;
            }
            expansions += 1;
            let Some(words) = split_alias(value) else {
                continue;
            };
            let mut expanded = current.args.clone();
            expanded.splice(i..=i, words);
            out.push(Some(expanded.clone()));
            let mut used = used.clone();
            used.push(name.clone());
            pending.push((bare_git(expanded), used));
        }
    }
}

fn bare_git(args: Vec<String>) -> Argv {
    Argv {
        head: "git".to_owned(),
        args,
        ..Argv::default()
    }
}

/// The words of an alias value; `None` for a `!shell` alias.
fn split_alias(value: &str) -> Option<Vec<String>> {
    (!value.trim_start().starts_with('!'))
        .then(|| split_cmdline(value))
        .flatten()
}

/// Split a config value into words as git does for an alias or
/// `branch.*.mergeOptions`. `None` when git rejects it for an open quote.
pub(crate) fn split_cmdline(value: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if quote.is_none() && c.is_ascii_whitespace() {
            words.extend(word.take());
            continue;
        }
        let word = word.get_or_insert_default();
        match c {
            _ if quote == Some(c) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(c),
            '\\' if quote != Some('\'') => word.push(chars.next()?),
            _ => word.push(c),
        }
    }
    words.extend(word);
    quote.is_none().then_some(words)
}

/// The command in `git submodule foreach COMMAND…` / `git bisect run
/// COMMAND…`.
fn operand_payload(sub: &str, args: &[&str]) -> Option<String> {
    let after = |verb: &str| {
        let at = args.iter().position(|a| *a == verb)?;
        Some(&args[at + 1..])
    };
    let (code, words) = match sub {
        "submodule" => {
            let rest = after("foreach")?;
            let start = rest.iter().position(|a| !a.starts_with('-'))?;
            // git runs `sh -c 'FIRST "$@"'`: only the first word is code.
            let (first, words) = rest[start..].split_first()?;
            ((*first).to_owned(), words)
        },
        "bisect" => (String::new(), after("run")?),
        _ => return None,
    };
    Some(words.iter().copied().fold(code, append_quoted))
}

fn append_quoted(code: String, word: &str) -> String {
    code + " " + &quote(word)
}

/// Whether the command line points git at code it does not show: a
/// directory of git programs (`--exec-path=DIR`) or hooks (`--template`),
/// or leave to run `ext::` URLs.
pub(crate) fn runs_unread_code(argv: &Argv) -> bool {
    let env = argv.env_assignments.iter().any(|e| {
        let value = e.value.trim();
        match e.key.to_ascii_uppercase().as_str() {
            "GIT_EXEC_PATH" | "GIT_TEMPLATE_DIR" => !value.is_empty(),
            "GIT_ALLOW_PROTOCOL" => value.split(':').any(|p| p == "ext" || is_unexpanded(p)),
            _ => false,
        }
    });
    let (options, sub) = split_globals(argv);
    // A separate word is not a value: `git --exec-path DIR` prints the path.
    let exec_path = options.iter().any(|(option, _)| {
        option
            .strip_prefix("--exec-path=")
            .is_some_and(|dir| !dir.is_empty())
    });
    let template = sub.is_some_and(|i| {
        ["init", "init-db", "clone"].contains(&argv.args[i].as_str())
            && argv.args[i..]
                .iter()
                .any(|a| long_flag_matches(a, "template") && !a.ends_with('='))
    });
    argv.head_basename() == "git" && (env || exec_path || template)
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
            "git config set --global core.hooksPath /dev/null",
        ] {
            assert_eq!(
                config_assignments(&first(cmd)),
                [("core.hooksPath".to_string(), Some("/dev/null".to_string()))],
                "{cmd}"
            );
        }
        assert_eq!(
            config_assignments(&first("git config a.b --unset")),
            [("a.b".to_string(), Some("--unset".to_string()))]
        );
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
    fn subcommand_skips_global_flags() {
        for flag in GLOBAL_VALUE_FLAGS {
            let cmd = format!("git {flag} a=B push -f");
            assert_eq!(subcommand(&first(&cmd)), Some((2, "push")), "{cmd}");
        }
        for cmd in ["git --config-env=a=B push -f", "git --no-pager push -f"] {
            assert_eq!(subcommand(&first(cmd)), Some((1, "push")), "{cmd}");
        }
        for cmd in ["git --version", "git -c", "ls push"] {
            assert_eq!(subcommand(&first(cmd)), None, "{cmd}");
        }
    }

    #[test]
    fn collects_config_from_environment() {
        type Pairs = &'static [(&'static str, Option<&'static str>)];
        let cases: &[(&str, Pairs)] = &[
            ("git --config-env=a.b=V log", &[("a.b", None)]),
            ("git --config-env a.b=V log", &[("a.b", None)]),
            ("V=1 V=2 git --config-env a.b=V log", &[("a.b", Some("2"))]),
            ("env V=1 git --config-env a.b=V log", &[("a.b", Some("1"))]),
            ("git --config-env=a.x=y.b=V log", &[("a.x=y.b", None)]),
            (
                "git --config-env=a.b=V -c c.d=e log",
                &[("a.b", None), ("c.d", Some("e"))],
            ),
            ("git --config-env=a.b log", &[]),
            (
                "GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=a.b GIT_CONFIG_VALUE_0=c \
                 GIT_CONFIG_KEY_1=d.e GIT_CONFIG_VALUE_1=f git log",
                &[("a.b", Some("c")), ("d.e", Some("f"))],
            ),
            (
                "GIT_CONFIG_KEY_0=a.b sudo -u x env GIT_CONFIG_VALUE_0=c git log",
                &[("a.b", Some("c"))],
            ),
            ("GIT_CONFIG_KEY_3=a.b git log", &[("a.b", None)]),
            (
                "V=false v=true git --config-env=a.b=V log",
                &[("a.b", Some("false"))],
            ),
            ("GIT_CONFIG_KEY_0=a.b ls", &[]),
        ];
        for (cmd, want) in cases {
            let got = config_assignments(&first(cmd));
            let got: Vec<_> = got
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_deref()))
                .collect();
            assert_eq!(&got, want, "{cmd}");
        }
    }

    #[test]
    fn flags_config_environment_it_cannot_read() {
        for cmd in [
            "GIT_CONFIG_PARAMETERS=\"'a.b'='c'\" git log",
            "GIT_CONFIG_COUNT=1 git log",
            "GIT_CONFIG_COUNT=$N GIT_CONFIG_KEY_0=a.b git log",
            "GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=a.b git log",
            "GIT_CONFIG_COUNT=1 git_config_count=0 git log",
            "GIT_CONFIG_PARAMETERS=x git_config_parameters= git log",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=$K git log",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0= git log",
            "GIT_CONFIG_KEY_0=$K git log",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=$(printf a.b) git log",
            "GIT_CONFIG_COUNT=18446744073709551615 GIT_CONFIG_KEY_0=a.b git log",
        ] {
            assert!(injects_unreadable_config(&first(cmd)), "{cmd}");
        }
        for cmd in [
            "GIT_CONFIG_PARAMETERS= git log",
            "GIT_CONFIG_COUNT= git log",
            "GIT_CONFIG_COUNT=0 git log",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=a.b git log",
            "GIT_CONFIG_COUNT=' +1' GIT_CONFIG_KEY_0=a.b git log",
            "git log",
        ] {
            assert!(!injects_unreadable_config(&first(cmd)), "{cmd}");
        }
    }

    #[test]
    fn exec_keys_and_aliases() {
        assert!(is_exec_assignment("alias.x", None));
        assert!(is_exec_assignment("alias.x", Some("$V")));
        assert!(is_exec_assignment("core.pager", None));
        assert!(!is_exec_assignment("user.name", None));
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

    #[test]
    fn splits_a_config_value_into_words() {
        for (value, want) in [
            (r#"a  "b'c" d"#, Some(vec!["a", "b'c", "d"])),
            (r"'a\b' c\ d", Some(vec![r"a\b", "c d"])),
            (r#""a\"b" ''"#, Some(vec!["a\"b", ""])),
            ("a 'b", None),
            ("a\\", None),
        ] {
            let got = split_cmdline(value);
            let want = want.map(|words| words.into_iter().map(str::to_owned).collect::<Vec<_>>());
            assert_eq!(got, want, "{value}");
        }
    }

    #[test]
    fn expanding_an_alias_costs_the_words_it_writes() {
        let aliases = Aliases::from([("a".to_owned(), "log -p".to_owned())]);
        let args = vec!["a".to_owned(), "file".to_owned()];
        let expands = |budget: usize| {
            let mut out = Vec::new();
            let pay = |len| len <= budget;
            expand_aliases(
                args.clone(),
                [&aliases, &Aliases::default()],
                &pay,
                &mut out,
            );
            out
        };
        let words = ["log", "-p", "file"].map(str::to_owned).to_vec();
        assert_eq!(expands("afilelog -p".len()), [Some(words)]);
        assert_eq!(expands("afilelog -p".len() - 1), [None]);
    }

    #[test]
    fn collects_every_command_git_runs() {
        for (cmd, want) in [
            ("git rebase -x 'a b' main", "a b"),
            ("git rebase '-xa b' main", "a b"),
            ("git rebase -ix 'a b' main", "a b"),
            ("git rebase --exec 'a b' main", "a b"),
            ("git rebase --exe='a b' main", "a b"),
            ("git rebase -x '' 'a b'", "a b"),
            ("git push -o --exec --exec 'a b'", "a b 'a b'"),
            ("git fetch --upload-pack='a b' o", "a b 'o'"),
            ("git ls-remote --exec='a b' o", "a b 'o'"),
            ("git clone -qu 'a b' o", "a b 'a b' 'o'"),
            ("git push --receive-pack 'a b' o", "a b 'a b' 'o'"),
            ("git archive --remote=o --exec='a b' HEAD", "a b 'o' 'HEAD'"),
            ("git difftool -yx 'a b'", "a b"),
            ("git grep -nO'a b' x", "a b"),
            ("git grep --open-files-in-pager='a b' x", "a b"),
            ("git filter-branch --tree-filter 'a b' HEAD", "a b"),
            ("git send-email --sendmail-cmd='a b' x", "a b"),
            ("git instaweb -d 'a b'", "a b"),
            ("git send-email --to-cmd='a b' x", "a b"),
            ("git submodule foreach 'a b'", "a b"),
            ("git submodule --quiet foreach --recursive 'a b'", "a b"),
            ("git submodule foreach 'a; b' 'c d'", "a; b 'c d'"),
            ("git bisect run a 'b; c'", " 'a' 'b; c'"),
            ("GIT_EDITOR='a b' git commit", "a b"),
            ("env PAGER='a b' sudo git log", "a b"),
            ("git clone 'ext::a b% c'", "a b\\ c"),
            ("git archive --remote='ext::a b' HEAD", "a b"),
            ("git -c remote.o.url='ext::a b' fetch", "a b"),
            ("git -c credential.helper='!a b' fetch", "a b"),
            ("git -c submodule.s.update='!a b' submodule update", "a b"),
        ] {
            let got = exec_payloads(&first(cmd));
            assert!(got.iter().any(|code| code == want), "{cmd}: {got:?}");
        }
        for cmd in [
            "git rebase -i main",
            "git rebase -Xours main",
            "git grep -O x",
            "git grep -O 'rm -rf /'",
            "git grep -eTODO x",
            // The letter is part of another option's value.
            "git rebase -Xx main",
            "git difftool -tx y",
            "git grep -eO x",
            "git clone -bu o",
            "git instaweb -pd x",
            "git log --exec=a",
            "git send-email --to a --cc=b x",
            "git submodule foreach",
            "git submodule update",
            "git bisect start",
            "git commit -m ext::a",
            "git -c submodule.s.update=rebase submodule update",
            "GIT_PAGER= git log",
            "GIT_EDITOR=a ls",
        ] {
            assert_eq!(exec_payloads(&first(cmd)), [""; 0], "{cmd}");
        }
    }

    #[test]
    fn flags_code_the_command_line_does_not_show() {
        for cmd in [
            "git --exec-path=d push",
            "GIT_EXEC_PATH=d git push",
            "git init --template=d",
            "git clone --templ d url",
            "GIT_TEMPLATE_DIR=d git init",
            "GIT_ALLOW_PROTOCOL=https:ext git fetch",
            "GIT_ALLOW_PROTOCOL=$P git fetch",
        ] {
            assert!(runs_unread_code(&first(cmd)), "{cmd}");
        }
        for cmd in [
            "git --exec-path",
            "git --exec-path=",
            "git init --template=",
            "git init",
            "GIT_TEMPLATE_DIR= git init",
            "git commit --template=msg.txt",
            "GIT_ALLOW_PROTOCOL=https:ssh git fetch",
            "GIT_EXEC_PATH=d ls",
        ] {
            assert!(!runs_unread_code(&first(cmd)), "{cmd}");
        }
    }

    #[test]
    fn keys_that_run_only_some_values() {
        for (k, v) in [
            ("submodule.s.update", "!x"),
            ("sendemail.smtpServer", "/bin/x"),
            ("sendemail.smtpServer", "~/x"),
            ("core.hooksPath", "d"),
            ("init.templateDir", "never"),
            ("protocol.allow", "always"),
            ("protocol.ext.allow", "always"),
            ("remote.o.vcs", "ext"),
            ("remote.o.url", "ext::x"),
            ("mergetool.m.path", "x"),
        ] {
            assert!(is_exec_assignment(k, Some(v)), "{k}");
        }
        for k in [
            "submodule.s.update",
            "sendemail.smtpserver",
            "init.templatedir",
        ] {
            assert!(is_exec_assignment(k, None), "{k}");
        }
        for (k, v) in [
            ("submodule.s.update", "rebase"),
            ("sendemail.smtpServer", "smtp.example.com"),
            ("init.templateDir", ""),
            ("protocol.ext.allow", "never"),
            ("protocol.file.allow", "always"),
            ("remote.o.url", "https://x"),
        ] {
            assert!(!is_exec_assignment(k, Some(v)), "{k}");
        }
    }
}
