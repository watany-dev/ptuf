//! Commit-signing / hook / config / env bypass rules.
//!
//! - `core.git.no-verify` — skips pre-commit / commit-msg / pre-push hooks.
//! - `core.git.no-gpg-sign` — disables required commit/tag signing.
//! - `core.git.config-override-bypass` — `git -c <key>=<value>` (or
//!   `--config-env`, `GIT_CONFIG_KEY_<n>`, a persistent
//!   `git config <key> <value>`) that turns off hooks / signing / fsck.
//! - `core.git.config-exec-command` — sets a config key whose value git
//!   runs as a shell command (`core.sshCommand`, `core.pager`,
//!   `alias.x='!…'`, …), or points git at a directory of programs or hooks
//!   (`--exec-path=DIR`, `--template=DIR`).
//! - `core.git.unknown-global-option` — an option ptuf does not know sits
//!   before the subcommand, so the subcommand cannot be identified.
//! - `core.git.env-bypass` — inline `HUSKY=0` / `LEFTHOOK=0` / `SKIP=` etc.

use crate::decision::{DecisionKind, Severity};
use crate::facts::git::{config_assignments, is_unexpanded, key_matches, persisted_assignments};
use crate::facts::shell::{Argv, long_flag_matches};

use super::argv::{
    BypassMatch, args_after_subcommand, bypass_value_matches, git_subcommand, matches_env_keys,
    sets_config, sets_merge_option, short_flags,
};
use super::{GitRule, RuleSpec};

const NO_VERIFY_SUBCOMMANDS: &[&str] = &[
    "commit",
    "push",
    "merge",
    "rebase",
    "pull",
    "am",
    "cherry-pick",
    "revert",
    "fetch",
];

/// `git commit` short options whose value may be attached to the flag.
/// `-S` and `-u` take *only* an attached value.
const COMMIT_VALUE_SHORTS: &[char] = &['m', 'C', 'c', 'F', 't', 'S', 'u'];

/// The same for `git am`, where `-m` / `-c` / `-u` take no value.
const AM_VALUE_SHORTS: &[char] = &['C', 'p', 'S'];

const NO_GPG_SIGN_SUBCOMMANDS: &[&str] = &[
    "commit",
    "merge",
    "rebase",
    "cherry-pick",
    "revert",
    "tag",
    "am",
    "pull",
];

const BYPASS_SCOPE_SUBCOMMANDS: &[&str] = &[
    "commit",
    "push",
    "merge",
    "rebase",
    "tag",
    "am",
    "cherry-pick",
    "revert",
    "pull",
];

const CONFIG_BYPASS_KEYS: &[(&str, BypassMatch)] = &[
    // An empty path disables the repository's hooks as well.
    ("core.hookspath", BypassMatch::Set),
    ("commit.gpgsign", BypassMatch::Falsy),
    ("tag.gpgsign", BypassMatch::Falsy),
    ("merge.verifysignatures", BypassMatch::Falsy),
    ("transfer.fsckobjects", BypassMatch::Falsy),
    ("receive.fsckobjects", BypassMatch::Falsy),
    ("fetch.fsckobjects", BypassMatch::Falsy),
    ("fetch.fsck.skiplist", BypassMatch::Any),
    ("receive.fsck.skiplist", BypassMatch::Any),
    ("fetch.fsck.*", BypassMatch::Lenient),
    ("receive.fsck.*", BypassMatch::Lenient),
];

/// Keys that read more config from a file ptuf does not look into. They
/// count for every subcommand, because that file may set any key.
const CONFIG_INCLUDE_KEYS: &[&str] = &["include.path", "includeif.*.path"];

pub(super) const ENV_BYPASS_KEYS: &[(&str, BypassMatch)] = &[
    ("HUSKY", BypassMatch::Falsy),
    ("LEFTHOOK", BypassMatch::Falsy),
    ("PRE_COMMIT_ALLOW_NO_CONFIG", BypassMatch::Truthy),
    ("SKIP", BypassMatch::Any),
    ("GIT_HOOK_SKIP", BypassMatch::Any),
    ("CORE_HOOKSPATH", BypassMatch::Any),
];

pub(super) fn matches_no_verify(argv: &Argv) -> bool {
    if sets_merge_option(argv, |a| long_flag_matches(a, "no-verify")) {
        return true;
    }
    let Some(sub) = git_subcommand(argv) else {
        return false;
    };
    if !NO_VERIFY_SUBCOMMANDS.contains(&sub) {
        return false;
    }
    let rest = args_after_subcommand(argv);
    if rest.iter().any(|a| long_flag_matches(a, "no-verify")) {
        return true;
    }
    // Elsewhere `-n` is `--dry-run`, `--no-stat`, `--no-commit` or `--no-tags`.
    let value_flags = match sub {
        "commit" => COMMIT_VALUE_SHORTS,
        "am" => AM_VALUE_SHORTS,
        _ => return false,
    };
    rest.iter()
        .any(|a| short_flags(a, value_flags).contains('n'))
}

pub(super) fn matches_no_gpg_sign(argv: &Argv) -> bool {
    if sets_merge_option(argv, |a| long_flag_matches(a, "no-gpg-sign")) {
        return true;
    }
    let Some(sub) = git_subcommand(argv) else {
        return false;
    };
    if !NO_GPG_SIGN_SUBCOMMANDS.contains(&sub) {
        return false;
    }
    let rest = args_after_subcommand(argv);
    rest.iter().any(|a| {
        // `git tag` has no `--no-gpg-sign`; its opt-out is `--no-sign`.
        long_flag_matches(a, "no-gpg-sign") || (sub == "tag" && long_flag_matches(a, "no-sign"))
    })
}

pub(super) fn matches_config_override_bypass(argv: &Argv) -> bool {
    let Some(sub) = git_subcommand(argv) else {
        return false;
    };
    if sets_config(argv, CONFIG_INCLUDE_KEYS, |v| !v.trim().is_empty())
        // `--no-verify` is a prefix of this one but has its own rule.
        || sets_merge_option(argv, |a| {
            long_flag_matches(a, "no-verify-signatures") && !long_flag_matches(a, "no-verify")
        })
    {
        return true;
    }
    // A persisted bypass applies to every later invocation, so it counts
    // regardless of the scope list. So do the fsck keys: many subcommands
    // fetch (`clone`, `remote update`).
    let in_scope = BYPASS_SCOPE_SUBCOMMANDS.contains(&sub);
    let is_bypass = |(key, value): &(String, Option<String>), anywhere: bool| {
        let key = key.to_ascii_lowercase();
        (anywhere || key.contains(".fsck"))
            && CONFIG_BYPASS_KEYS.iter().any(|(target_key, mode)| {
                key_matches(target_key, &key)
                    && value
                        .as_deref()
                        .is_none_or(|v| is_unexpanded(v) || bypass_value_matches(*mode, v))
            })
    };
    config_assignments(argv)
        .iter()
        .any(|a| is_bypass(a, in_scope))
        || persisted_assignments(argv)
            .iter()
            .any(|a| is_bypass(a, true))
}

pub(super) fn matches_config_exec_command(argv: &Argv) -> bool {
    crate::facts::git::config_assignments(argv)
        .iter()
        .any(|(key, value)| crate::facts::git::is_exec_assignment(key, value.as_deref()))
        || crate::facts::git::runs_unread_code(argv)
}

pub(super) fn matches_env_bypass(argv: &Argv) -> bool {
    matches_env_keys(argv, Some(BYPASS_SCOPE_SUBCOMMANDS), ENV_BYPASS_KEYS)
}

const NO_VERIFY: RuleSpec = RuleSpec {
    id: "core.git.no-verify",
    severity: Severity::High,
    decision_kind: DecisionKind::Deny,
    hard_deny: false,
    matcher: matches_no_verify,
    problem: "git --no-verify (or `commit -n` / `am -n`) skips pre-commit, commit-msg, pre-push and \
         pre-rebase hooks, which are usually the project's first line of defence against \
         broken or unsigned commits.",
    alternatives: &[
        "Run the hooks once and fix the failures rather than bypassing them.",
        "If a hook is genuinely broken, fix it in the repo so the team benefits.",
        "If a hot-fix truly needs the bypass, allowlist this rule with an explicit expiresAt.",
    ],
};

const NO_GPG_SIGN: RuleSpec = RuleSpec {
    id: "core.git.no-gpg-sign",
    severity: Severity::Medium,
    decision_kind: DecisionKind::Deny,
    hard_deny: false,
    matcher: matches_no_gpg_sign,
    problem: "git --no-gpg-sign overrides a project- or user-level requirement to sign commits \
         and tags, producing artefacts that downstream verification will reject.",
    alternatives: &[
        "Make sure your signing key is configured (gpg.format / user.signingkey) and re-run.",
        "If signing is intentionally optional in this repo, drop commit.gpgsign from config rather than per-call --no-gpg-sign.",
    ],
};

const CONFIG_OVERRIDE_BYPASS: RuleSpec = RuleSpec {
    id: "core.git.config-override-bypass",
    severity: Severity::High,
    decision_kind: DecisionKind::Deny,
    hard_deny: false,
    matcher: matches_config_override_bypass,
    problem: "git -c <key>=<value> (or --config-env / GIT_CONFIG_KEY_<n>) can disable hooks (core.hooksPath), turn off commit signing \
         (commit.gpgsign=false), relax fsck checks, or pull in a config file ptuf does not read \
         (include.path), which is \
         almost always a bypass rather than a legitimate one-shot override.",
    alternatives: &[
        "Address the underlying check (fix the hook, install the signing key, etc.) instead.",
        "If the override is genuinely needed, set it in repo config explicitly so it is reviewable.",
        "Allowlist this rule with an expiry rather than embedding -c in scripts.",
    ],
};

const CONFIG_EXEC_COMMAND: RuleSpec = RuleSpec {
    id: "core.git.config-exec-command",
    severity: Severity::High,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: matches_config_exec_command,
    problem: "This git invocation sets a config key whose value git runs as a shell command \
         (core.sshCommand, core.pager, core.editor, credential.helper, diff/filter drivers, \
         `alias.x='!…'`, …), or points git at programs or hooks in a directory \
         (`--exec-path=DIR`, `GIT_EXEC_PATH`, `--template=DIR`) or `ext::` URLs. The command runs outside what ptuf can inspect, either now \
         (`git -c`) or on every later git call (`git config`).",
    alternatives: &[
        "Run the intended command directly so it can be checked.",
        "Show the configured command to the user before approving.",
    ],
};

const ENV_BYPASS: RuleSpec = RuleSpec {
    id: "core.git.env-bypass",
    severity: Severity::High,
    decision_kind: DecisionKind::Deny,
    hard_deny: false,
    matcher: matches_env_bypass,
    problem: "Environment variables such as HUSKY=0, LEFTHOOK=0, or SKIP=<hook>, set in front \
         of a git command or exported before it, turn off the project's commit hooks \
         without leaving any trace in repo config.",
    alternatives: &[
        "Run the hooks and resolve the failures.",
        "If a hook is broken on your machine only, fix it locally instead of routinely setting HUSKY=0.",
        "Allowlist this rule with an expiry if a one-off bypass is genuinely warranted.",
    ],
};

const UNKNOWN_GLOBAL_OPTION: RuleSpec = RuleSpec {
    id: "core.git.unknown-global-option",
    severity: Severity::High,
    decision_kind: DecisionKind::Ask,
    hard_deny: false,
    matcher: crate::facts::git::has_unknown_global_option,
    problem: "An option ptuf does not know sits before the git subcommand. If it takes the next \
         word as its value, ptuf reads that value as the subcommand and the other git rules \
         check the wrong command.",
    alternatives: &[
        "Drop the option, or write its value in the same word as `--option=value`.",
        "Show the full command to the user before approving.",
    ],
};

pub(crate) static NO_VERIFY_RULE: GitRule = GitRule { spec: &NO_VERIFY };
pub(crate) static NO_GPG_SIGN_RULE: GitRule = GitRule { spec: &NO_GPG_SIGN };
pub(crate) static CONFIG_OVERRIDE_BYPASS_RULE: GitRule = GitRule {
    spec: &CONFIG_OVERRIDE_BYPASS,
};
pub(crate) static ENV_BYPASS_RULE: GitRule = GitRule { spec: &ENV_BYPASS };
pub(crate) static CONFIG_EXEC_COMMAND_RULE: GitRule = GitRule {
    spec: &CONFIG_EXEC_COMMAND,
};
pub(crate) static UNKNOWN_GLOBAL_OPTION_RULE: GitRule = GitRule {
    spec: &UNKNOWN_GLOBAL_OPTION,
};
