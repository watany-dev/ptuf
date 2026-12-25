//! `core.git.branch-delete-force` — `git branch -D` (or `-d` with
//! `-f` / `--force`) force-deletes a branch even if it has unmerged
//! commits.

use crate::decision::{DecisionKind, Severity};
use crate::facts::shell::{Argv, long_flag_matches};

use super::argv::{args_after_subcommand, git_subcommand, short_flags};
use super::{GitRule, RuleSpec};

pub(super) fn matches_branch_delete_force(argv: &Argv) -> bool {
    if git_subcommand(argv) != Some("branch") {
        return false;
    }
    let rest = args_after_subcommand(argv, "branch");
    // `-u<upstream>` carries its value in the same word.
    let has_short = |flag: char| rest.iter().any(|a| short_flags(a, &['u']).contains(flag));
    let has = |long: &str, short: char| {
        rest.iter().any(|a| long_flag_matches(a, long)) || has_short(short)
    };
    // `-D` is shorthand for `--delete --force`; the two halves may also
    // be spelled separately (`-d -f`, `-df`, `--delete --force`).
    let capital_d = has_short('D');
    let delete = has("delete", 'd');
    let force = has("force", 'f');
    capital_d || (delete && force)
}

const BRANCH_DELETE_FORCE: RuleSpec = RuleSpec {
    id: "core.git.branch-delete-force",
    severity: Severity::High,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: matches_branch_delete_force,
    problem: "git branch -D force-deletes a branch even if it has unmerged commits, which can \
         lose work that lives only on that branch.",
    alternatives: &[
        "Verify the branch is fully merged with git branch --merged.",
        "Use git branch -d to refuse deletion when commits would be lost.",
        "Ask the user before removing a branch with unmerged commits.",
    ],
};

pub(crate) static BRANCH_DELETE_FORCE_RULE: GitRule = GitRule {
    spec: &BRANCH_DELETE_FORCE,
};
