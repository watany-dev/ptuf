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

#[derive(Clone, Copy)]
pub(super) enum BypassMatch {
    /// Any value, the empty one included.
    Set,
    /// Any non-blank value.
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
