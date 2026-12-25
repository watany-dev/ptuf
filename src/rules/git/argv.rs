//! Argv-level helpers shared by every git rule matcher.
//!
//! Each function here works on a single parsed [`Argv`] and answers a
//! question the matchers want to ask (`what is the subcommand?`,
//! `does any env assignment match a watched key?`).
//! Keeping them in one file means the per-subcommand rule files
//! only need to know the matchers they care about.

use crate::facts::git::subcommand;
use crate::facts::shell::Argv;

/// First non-flag argument after `git` — i.e. the subcommand
/// (`push`, `reset`, `remote`, ...). `None` for `git --version`.
pub(super) fn git_subcommand(argv: &Argv) -> Option<&str> {
    subcommand(argv).map(|(_, sub)| sub)
}

/// Words after the subcommand, located by position: a global option's
/// value may be spelled the same (`git -C remote remote set-url …`).
pub(super) fn args_after_subcommand(argv: &Argv) -> Vec<&str> {
    subcommand(argv).map_or_else(Vec::new, |(i, _)| {
        argv.args[i + 1..].iter().map(String::as_str).collect()
    })
}

/// The flag letters of a short-option cluster, up to and including the
/// first flag in `value_flags`; the rest is that flag's attached value
/// (`-amnew` with `m` is `am`). Empty when `arg` is not a cluster; `- fix`
/// is not one either, because git rejects a space as a switch, so such a
/// word can only be another option's value (`-m '- fix'`).
///
/// If anything but a letter or digit precedes the value flag (`-${X}mn`),
/// its position is a guess, so the whole cluster is returned and callers
/// err towards matching.
pub(super) fn short_flags<'a>(arg: &'a str, value_flags: &[char]) -> &'a str {
    let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.starts_with(['-', ' '])) else {
        return "";
    };
    match cluster.find(value_flags) {
        Some(i) if cluster[..i].chars().all(|c| c.is_ascii_alphanumeric()) => &cluster[..=i],
        _ => cluster,
    }
}

#[derive(Clone, Copy)]
pub(super) enum BypassMatch {
    /// Set at all, even to an empty value.
    Set,
    Any,
    Falsy,
    Truthy,
}

fn is_falsy(v: &str) -> bool {
    let v = v.trim();
    // git reads booleans as integers too: `00` is false.
    if v.bytes().all(|b| b == b'0') {
        return true;
    }
    ["false", "no", "off"]
        .iter()
        .any(|t| v.eq_ignore_ascii_case(t))
}

fn is_truthy(v: &str) -> bool {
    let v = v.trim();
    ["true", "yes", "on", "1"]
        .iter()
        .any(|t| v.eq_ignore_ascii_case(t))
}

pub(super) fn bypass_value_matches(mode: BypassMatch, value: &str) -> bool {
    match mode {
        BypassMatch::Set => true,
        BypassMatch::Any => !value.trim().is_empty(),
        BypassMatch::Falsy => is_falsy(value),
        BypassMatch::Truthy => is_truthy(value),
    }
}

/// Shared env-var matcher. `scope = Some(list)` restricts to specific git
/// subcommands; `scope = None` fires on any git subcommand.
pub(super) fn matches_env_keys(
    argv: &Argv,
    scope: Option<&[&str]>,
    keys: &[(&str, BypassMatch)],
) -> bool {
    let Some(sub) = git_subcommand(argv) else {
        return false;
    };
    if let Some(allowed) = scope
        && !allowed.contains(&sub)
    {
        return false;
    }
    argv.env_assignments.iter().any(|ea| {
        keys.iter().any(|(target, mode)| {
            ea.key.eq_ignore_ascii_case(target) && bypass_value_matches(*mode, &ea.value)
        })
    })
}
