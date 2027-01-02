//! History-destruction rules.
//!
//! - `core.git.update-ref-delete` — `git update-ref -d` / `--stdin` bypasses the
//!   safety checks of `git branch -d` / `git tag -d`.
//! - `core.git.reflog-expire` — `git reflog delete` / `expire --expire=now`
//!   destroys the local recovery log.
//! - `core.git.gc-prune-now` — `git gc --prune=now` / `git prune` removes unreachable
//!   objects immediately, bypassing the grace window.

use crate::decision::{DecisionKind, Severity};
use crate::facts::shell::{Argv, long_flag_matches};

use super::argv::{args_after_subcommand, git_subcommand, sets_config, short_flags};
use super::{GitRule, RuleSpec};

pub(super) fn matches_update_ref_delete(argv: &Argv) -> bool {
    if git_subcommand(argv) != Some("update-ref") {
        return false;
    }
    let rest = args_after_subcommand(argv);
    rest.iter()
        // `--stdin` reads commands ptuf does not see, `delete` among them.
        .any(|a| *a == "-d" || *a == "--delete" || long_flag_matches(a, "stdin"))
}

/// `git reflog delete <ref>` / `drop` (always destructive) or `git reflog expire`
/// with an immediate-expiry flag. `reflog show --all` and similar
/// read-only operations are explicitly excluded.
pub(super) fn matches_reflog_expire(argv: &Argv) -> bool {
    if sets_config(argv, REFLOG_EXPIRE_KEYS, |v| !keeps_recent(v)) {
        return true;
    }
    if git_subcommand(argv) != Some("reflog") {
        return false;
    }
    let rest = args_after_subcommand(argv);
    let sub = rest
        .iter()
        .find(|a| !a.is_empty() && !a.starts_with('-'))
        .copied();
    match sub {
        Some("delete" | "drop") => true,
        Some("expire") => {
            // `--expire` is a prefix of this one.
            expires_immediately(&rest, &["expire-unreachable"])
        },
        _ => false,
    }
}

const REFLOG_EXPIRE_KEYS: &[&str] = &[
    "gc.reflogexpire",
    "gc.reflogexpireunreachable",
    "gc.*.reflogexpire",
    "gc.*.reflogexpireunreachable",
];

/// Whether an expiry date leaves at least the last day alone: `never`,
/// `false`, or `<n>.<days or longer>[.ago]`. git reads almost any other
/// text as a date close to now (`0`, `1.second.ago`), so the rest counts as
/// immediate, and so does an age that reaches past 1970, which wraps around
/// (`100.years.ago`).
fn keeps_recent(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    if value == "never" || value == "false" {
        return true;
    }
    let words: Vec<&str> = value.split(['.', ' ']).filter(|w| !w.is_empty()).collect();
    let ([n, unit] | [n, unit, "ago"]) = words.as_slice() else {
        return false;
    };
    let days: u32 = match unit.strip_suffix('s').unwrap_or(unit) {
        "day" => 1,
        "week" => 7,
        "month" => 31,
        "year" => 366,
        _ => return false,
    };
    n.parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(days))
        .is_some_and(|age| (1..=50 * 366).contains(&age))
}

/// Whether one of the long `options` has an expiry date close to now.
fn expires_immediately(args: &[&str], options: &[&str]) -> bool {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        // `repack --cruft` is an option of its own and takes no value.
        if *a == "--cruft" || !options.iter().any(|name| long_flag_matches(a, name)) {
            continue;
        }
        let value = a
            .split_once('=')
            .map(|(_, value)| value)
            .or_else(|| iter.next().copied());
        if value.is_some_and(|v| !keeps_recent(v)) {
            return true;
        }
    }
    false
}

/// `git gc --prune=now`, `git prune`, `git repack --cruft-expiration=now`, or
/// `gc.pruneExpire=now`. A date that
/// [`keeps_recent`] objects, like the default `2.weeks.ago`, is left alone.
pub(super) fn matches_gc_prune_now(argv: &Argv) -> bool {
    if sets_config(argv, &["gc.pruneexpire"], |v| !keeps_recent(v)) {
        return true;
    }
    let rest = args_after_subcommand(argv);
    match git_subcommand(argv) {
        Some("gc") => rest.iter().any(|a| {
            long_flag_matches(a, "prune")
                && a.split_once('=').is_some_and(|(_, v)| !keeps_recent(v))
        }),
        Some("prune") => prunes_immediately(&rest),
        Some("repack") => expires_immediately(&rest, &["cruft-expiration", "unpack-unreachable"]),
        _ => false,
    }
}

/// `git prune` removes every unreachable object unless `--expire` says
/// otherwise.
fn prunes_immediately(args: &[&str]) -> bool {
    let mut expires = Vec::new();
    let mut dry_run = false;
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if long_flag_matches(a, "expire") {
            let attached = a.split_once('=').map(|(_, value)| value);
            expires.extend(attached.or_else(|| iter.next().copied()));
        } else if long_flag_matches(a, "no-dry-run") {
            dry_run = false;
        } else if long_flag_matches(a, "dry-run") || short_flags(a, &[]).contains('n') {
            dry_run = true;
        }
    }
    !dry_run && (expires.is_empty() || !expires.iter().all(|v| keeps_recent(v)))
}

const UPDATE_REF_DELETE: RuleSpec = RuleSpec {
    id: "core.git.update-ref-delete",
    severity: Severity::High,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: matches_update_ref_delete,
    problem: "git update-ref -d forcibly removes a ref without any of the safety checks \
         that git branch / git tag apply, and bypasses pre-push hooks entirely. With --stdin \
         the refs to delete may not be on the command line.",
    alternatives: &[
        "Use git branch -d / git tag -d for normal deletion with merged-check.",
        "Confirm with the user before removing a low-level ref.",
    ],
};

const REFLOG_EXPIRE: RuleSpec = RuleSpec {
    id: "core.git.reflog-expire",
    severity: Severity::High,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: matches_reflog_expire,
    problem: "git reflog delete / expire --expire=now destroys the local recovery log that \
         lets `git fsck --lost-found` and dated revisions reach orphaned commits.",
    alternatives: &[
        "Leave the reflog alone; entries expire on their own under git's grace window.",
        "If disk is the concern, run git gc without --prune=now so the grace window still applies.",
    ],
};

const GC_PRUNE_NOW: RuleSpec = RuleSpec {
    id: "core.git.gc-prune-now",
    severity: Severity::Medium,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: matches_gc_prune_now,
    problem: "git gc --prune=now (or git prune, or gc.pruneExpire=now) immediately removes unreachable objects \
         without the usual two-week grace window, making orphaned commits unrecoverable.",
    alternatives: &[
        "Run git gc without --prune=now to keep the grace window.",
        "If you really need to reclaim space, confirm with the user and verify nothing is dangling.",
    ],
};

pub(crate) static UPDATE_REF_DELETE_RULE: GitRule = GitRule {
    spec: &UPDATE_REF_DELETE,
};
pub(crate) static REFLOG_EXPIRE_RULE: GitRule = GitRule {
    spec: &REFLOG_EXPIRE,
};
pub(crate) static GC_PRUNE_NOW_RULE: GitRule = GitRule {
    spec: &GC_PRUNE_NOW,
};
