//! `core.git.clean-fdx` — `git clean -fdx` removes untracked and
//! ignored files (build artefacts, local secrets, editor state).
//!
//! `-f` is not required to match: without it git refuses to delete, unless
//! `clean.requireForce=false` is set somewhere ptuf cannot see. Nor is `-d`
//! when a pathspec is given, which git follows into directories anyway.

use crate::decision::{DecisionKind, Severity};
use crate::facts::shell::{Argv, long_flag_matches};

use super::argv::{args_after_subcommand, git_subcommand};
use super::{GitRule, RuleSpec};

pub(super) fn matches_clean_fdx(argv: &Argv) -> bool {
    if git_subcommand(argv) != Some("clean") {
        return false;
    }
    let rest = args_after_subcommand(argv);
    let mut recurses = false;
    let mut has_ignored = false;
    let mut has_dry_run = false;

    let mut iter = rest.into_iter();
    while let Some(arg) = iter.next() {
        if matches!(arg, "--" | "--end-of-options") {
            recurses |= iter.any(|a| !a.is_empty());
            break;
        }
        if long_flag_matches(arg, "dry-run") {
            has_dry_run = true;
            continue;
        }
        if long_flag_matches(arg, "no-dry-run") {
            has_dry_run = false;
            continue;
        }
        // The exclude pattern may be spelled `-n`; it is not dry-run.
        if long_flag_matches(arg, "exclude") && !arg.contains('=') {
            iter.next();
            continue;
        }
        if arg.starts_with("--") {
            continue;
        }
        let Some(body) = arg.strip_prefix('-') else {
            recurses |= !arg.is_empty();
            continue;
        };
        let mut flags = body.chars();
        while let Some(flag) = flags.next() {
            if flag == 'e' {
                if flags.as_str().is_empty() {
                    iter.next();
                }
                break;
            }
            recurses |= flag == 'd';
            has_ignored |= flag == 'x' || flag == 'X';
            has_dry_run |= flag == 'n';
        }
    }

    recurses && has_ignored && !has_dry_run
}

const CLEAN_FDX: RuleSpec = RuleSpec {
    id: "core.git.clean-fdx",
    severity: Severity::High,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: matches_clean_fdx,
    problem: "git clean -fdx removes every untracked and ignored file, including local-only \
         secrets, build artefacts, and editor state.",
    alternatives: &[
        "Run git clean -ndx first to preview what would be removed.",
        "Restrict cleaning to a specific path or pattern.",
        "Ask the user before deleting ignored files.",
    ],
};

pub(crate) static CLEAN_FDX_RULE: GitRule = GitRule { spec: &CLEAN_FDX };
