//! Env-var redirection rules for networked / repository-rooted git ops.
//!
//! - `core.git.env-credential-hijack` — `GIT_SSH_COMMAND` / `GIT_SSH` /
//!   `GIT_ASKPASS` / `SSH_ASKPASS` in front of a networked git command
//!   replaces git's transport or credential prompt.
//! - `core.git.env-path-redirect` — `GIT_DIR` / `GIT_COMMON_DIR` / `GIT_WORK_TREE` /
//!   `GIT_OBJECT_DIRECTORY` / `GIT_INDEX_FILE` / `GIT_CONFIG{,_GLOBAL,_SYSTEM}` /
//!   `GIT_ALTERNATE_OBJECT_DIRECTORIES` re-points git at a different
//!   repository, config, or object store for this one invocation. So does
//!   `GIT_CONFIG_PARAMETERS`, or a `GIT_CONFIG_COUNT` whose keys are not
//!   on the command line. A stored `core.worktree` does so for every later
//!   invocation.

use crate::decision::{DecisionKind, Severity};
use crate::facts::shell::Argv;

use super::argv::{BypassMatch, git_subcommand, matches_env_keys};
use super::{GitRule, RuleSpec};

const CREDENTIAL_HIJACK_SUBCOMMANDS: &[&str] = &[
    "push",
    "pull",
    "fetch",
    "clone",
    "ls-remote",
    "remote",
    "submodule",
    "archive",
    "fetch-pack",
    "send-pack",
];

pub(super) const CREDENTIAL_HIJACK_KEYS: &[(&str, BypassMatch)] = &[
    ("GIT_SSH_COMMAND", BypassMatch::Any),
    ("GIT_SSH", BypassMatch::Any),
    ("GIT_ASKPASS", BypassMatch::Any),
    ("SSH_ASKPASS", BypassMatch::Any),
];

pub(super) const PATH_REDIRECT_KEYS: &[(&str, BypassMatch)] = &[
    ("GIT_DIR", BypassMatch::Any),
    ("GIT_COMMON_DIR", BypassMatch::Any),
    ("GIT_WORK_TREE", BypassMatch::Any),
    ("GIT_OBJECT_DIRECTORY", BypassMatch::Any),
    ("GIT_INDEX_FILE", BypassMatch::Any),
    ("GIT_CONFIG", BypassMatch::Any),
    ("GIT_CONFIG_GLOBAL", BypassMatch::Any),
    ("GIT_CONFIG_SYSTEM", BypassMatch::Any),
    ("GIT_ALTERNATE_OBJECT_DIRECTORIES", BypassMatch::Any),
];

pub(super) fn matches_env_credential_hijack(argv: &Argv) -> bool {
    matches_env_keys(
        argv,
        Some(CREDENTIAL_HIJACK_SUBCOMMANDS),
        CREDENTIAL_HIJACK_KEYS,
    )
}

pub(super) fn matches_env_path_redirect(argv: &Argv) -> bool {
    matches_env_keys(argv, None, PATH_REDIRECT_KEYS)
        || (git_subcommand(argv).is_some() && crate::facts::git::injects_unreadable_config(argv))
        // git reads `core.worktree` from the repository's config only, so
        // `git -c core.worktree=…` does nothing.
        || crate::facts::git::persisted_assignments(argv)
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("core.worktree"))
}

const ENV_CREDENTIAL_HIJACK: RuleSpec = RuleSpec {
    id: "core.git.env-credential-hijack",
    severity: Severity::High,
    decision_kind: DecisionKind::Deny,
    hard_deny: false,
    matcher: matches_env_credential_hijack,
    problem: "Setting GIT_SSH_COMMAND / GIT_SSH / GIT_ASKPASS / SSH_ASKPASS for a \
         networked git command, inline or with an earlier `export`, replaces git's \
         transport or credential-prompt program — a well-known vector for \
         exfiltrating credentials or redirecting traffic.",
    alternatives: &[
        "Configure ssh / askpass once in ~/.ssh/config or git config and re-run.",
        "If the override is genuinely needed, set it in repo config so it is reviewable.",
    ],
};

const ENV_PATH_REDIRECT: RuleSpec = RuleSpec {
    id: "core.git.env-path-redirect",
    severity: Severity::High,
    decision_kind: DecisionKind::Deny,
    hard_deny: false,
    matcher: matches_env_path_redirect,
    problem: "Setting GIT_DIR / GIT_COMMON_DIR / GIT_WORK_TREE / GIT_OBJECT_DIRECTORY / \
         GIT_INDEX_FILE / GIT_CONFIG{,_GLOBAL,_SYSTEM,_PARAMETERS} / \
         GIT_ALTERNATE_OBJECT_DIRECTORIES (or a GIT_CONFIG_COUNT without its \
         GIT_CONFIG_KEY_<n>, or a stored core.worktree) re-points \
         git at a different repository, work tree, config, or object store — bypassing \
         every project-local guard, hook, and audit trail.",
    alternatives: &[
        "Run git from inside the intended worktree without redirecting paths.",
        "If you really need an alternate repo, cd into it and run git normally.",
    ],
};

pub(crate) static ENV_CREDENTIAL_HIJACK_RULE: GitRule = GitRule {
    spec: &ENV_CREDENTIAL_HIJACK,
};
pub(crate) static ENV_PATH_REDIRECT_RULE: GitRule = GitRule {
    spec: &ENV_PATH_REDIRECT,
};
