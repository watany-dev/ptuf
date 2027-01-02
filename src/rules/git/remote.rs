//! `core.git.remote-set-url` — silently re-points push/fetch traffic
//! and can redirect pushes to an attacker-controlled host.

use crate::decision::{DecisionKind, Severity};
use crate::facts::shell::Argv;

use super::argv::{args_after_subcommand, git_subcommand, sets_config};
use super::{GitRule, RuleSpec};

/// Keys whose value, or whose subsection, is the address git connects to.
const REMOTE_ADDRESS_KEYS: &[&str] = &[
    "remote.*.url",
    "remote.*.pushurl",
    "url.*.insteadof",
    "url.*.pushinsteadof",
];

/// Keys that choose which remote a plain `git push` goes to.
const REMOTE_CHOICE_KEYS: &[&str] = &[
    "branch.*.remote",
    "branch.*.pushremote",
    "remote.pushdefault",
];

pub(super) fn matches_remote_set_url(argv: &Argv) -> bool {
    // `origin` is where git pushes anyway, and `.` is this repository.
    if sets_config(argv, REMOTE_ADDRESS_KEYS, |_| true)
        || sets_config(argv, REMOTE_CHOICE_KEYS, |v| !["origin", "."].contains(&v))
    {
        return true;
    }
    if git_subcommand(argv) != Some("remote") {
        return false;
    }
    let rest = args_after_subcommand(argv);
    let mut iter = rest.iter().filter(|a| !a.is_empty() && !a.starts_with('-'));
    iter.next() == Some(&"set-url")
}

const REMOTE_SET_URL: RuleSpec = RuleSpec {
    id: "core.git.remote-set-url",
    severity: Severity::Medium,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: matches_remote_set_url,
    problem: "git remote set-url silently re-points push and fetch traffic, which can redirect \
         pushes to an attacker-controlled host.",
    alternatives: &[
        "Verify the new URL with the user before changing it.",
        "Inspect the change with git remote -v after running it.",
        "Use a separate remote name (git remote add) when the original should stay.",
    ],
};

pub(crate) static REMOTE_SET_URL_RULE: GitRule = GitRule {
    spec: &REMOTE_SET_URL,
};
