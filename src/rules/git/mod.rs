//! `core.git` pack — guards against destructive git operations.
//!
//! Covers force-push variants, history rewrites, hook / signing / credential
//! bypasses, and env-var redirection. The authoritative rule list lives in
//! `docs/design/policy-packs.md`. Each rule shares the `GitRule` adapter
//! so the [`crate::rules::ConfigRule`] trait is implemented exactly once.

use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::facts::shell::{Argv, Bash};
use crate::hook_input::HookInput;
use crate::reason;

use super::ConfigRule;

mod argv;
mod branch;
mod bypass;
mod clean;
mod env_redirect;
mod history;
mod push;
pub(crate) mod reading;
mod remote;
mod reset;
mod stash;

pub(crate) use branch::BRANCH_DELETE_FORCE_RULE;
pub(crate) use bypass::{
    CONFIG_EXEC_COMMAND_RULE, CONFIG_OVERRIDE_BYPASS_RULE, ENV_BYPASS_RULE, NO_GPG_SIGN_RULE,
    NO_VERIFY_RULE, UNKNOWN_GLOBAL_OPTION_RULE,
};
pub(crate) use clean::CLEAN_FDX_RULE;
pub(crate) use env_redirect::{ENV_CREDENTIAL_HIJACK_RULE, ENV_PATH_REDIRECT_RULE};
pub(crate) use history::{GC_PRUNE_NOW_RULE, REFLOG_EXPIRE_RULE, UPDATE_REF_DELETE_RULE};
pub(crate) use push::{
    FORCE_IF_INCLUDES_RULE, FORCE_PUSH_RULE, FORCE_PUSH_WITH_LEASE_RULE, PUSH_DELETE_REMOTE_RULE,
    PUSH_MIRROR_RULE,
};
pub(crate) use remote::REMOTE_SET_URL_RULE;
pub(crate) use reset::RESET_HARD_RULE;
pub(crate) use stash::STASH_CLEAR_RULE;

/// Per-rule wiring: matcher predicate + decision shape + reason text.
///
/// `matcher` returns `true` when the supplied git invocation triggers
/// the rule. [`reading::fires`] feeds it every command of the line.
pub(super) struct RuleSpec {
    pub(super) id: &'static str,
    pub(super) severity: Severity,
    pub(super) decision_kind: DecisionKind,
    pub(super) hard_deny: bool,
    pub(super) matcher: fn(&Argv) -> bool,
    pub(super) problem: &'static str,
    pub(super) alternatives: &'static [&'static str],
}

pub(crate) struct GitRule {
    pub(super) spec: &'static RuleSpec,
}

impl ConfigRule for GitRule {
    fn id(&self) -> &str {
        self.spec.id
    }

    fn severity(&self) -> Severity {
        self.spec.severity
    }

    fn default_decision(&self) -> DecisionKind {
        self.spec.decision_kind
    }

    fn hard_deny(&self) -> bool {
        self.spec.hard_deny
    }

    fn evaluate(&self, facts: &Facts, input: &HookInput) -> Option<Decision> {
        let bash = facts.bash.as_ref()?;
        if !reading::fires(bash, input, self.spec.matcher) {
            return None;
        }

        let reason = reason::build(self.spec.id, self.spec.problem, self.spec.alternatives);
        match self.spec.decision_kind {
            DecisionKind::Deny => Some(Decision::Deny {
                rule_id: self.spec.id.into(),
                reason,
            }),
            DecisionKind::Ask => Some(Decision::Ask {
                rule_id: self.spec.id.into(),
                reason,
            }),
            DecisionKind::Monitor => Some(Decision::Monitor {
                rule_id: self.spec.id.into(),
            }),
            DecisionKind::Allow => None,
        }
    }
}

/// Whether any command of `bash` is one a rule here can fire on: no matcher
/// fires on anything but git.
pub(super) fn any_git(bash: &Bash) -> bool {
    bash.commands()
        .into_iter()
        .any(|cmd| crate::facts::shell::unwrap_all_prefix_wrappers(cmd).head_basename() == "git")
}

/// True when `argv` is a git invocation that `core.project_hygiene`
/// escalates to deny on a protected branch. Nested prefix wrappers
/// (`sudo env git …`) are peeled here so callers do not unwrap twice.
///
/// Goes by the words present; [`destroys_on_protected_branch`] also reads
/// what they mean.
pub(crate) fn is_protected_branch_destructive(argv: &Argv) -> bool {
    let argv = crate::facts::shell::unwrap_all_prefix_wrappers(argv);
    reset::matches_reset_hard(&argv)
        || clean::matches_clean_fdx(&argv)
        || branch::matches_branch_delete_force(&argv)
        || stash::matches_stash_clear(&argv)
}

pub(crate) fn destroys_on_protected_branch(bash: &Bash, input: &HookInput) -> bool {
    reading::fires(bash, input, is_protected_branch_destructive)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::facts::shell::unwrap_prefix_wrapper;
    use crate::hook_input::HookInput;

    fn bash(cmd: &str) -> HookInput {
        HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        }
    }

    fn assert_decision(rule: &GitRule, cmd: &str, want: DecisionKind) {
        let input = bash(cmd);
        let facts = crate::facts::extract(&input);
        let decision = rule.evaluate(&facts, &input);
        match (want, decision) {
            (DecisionKind::Deny, Some(Decision::Deny { rule_id, .. })) => {
                assert_eq!(rule_id, rule.spec.id, "wrong rule_id for {cmd:?}")
            },
            (DecisionKind::Ask, Some(Decision::Ask { rule_id, .. })) => {
                assert_eq!(rule_id, rule.spec.id, "wrong rule_id for {cmd:?}")
            },
            (DecisionKind::Allow, None) => {},
            (other, got) => panic!("for {cmd:?} expected {other:?}, got {got:?}"),
        }
    }

    fn assert_allow(rule: &GitRule, cmd: &str) {
        assert_decision(rule, cmd, DecisionKind::Allow);
    }

    #[test]
    fn harmless_words_do_not_fire() {
        for (rule, cmd) in [
            (&FORCE_PUSH_RULE, "git push --force --no-force origin main"),
            (&FORCE_PUSH_RULE, "git push -o --force origin main"),
            (&FORCE_PUSH_RULE, "git push --dry-run --force origin main"),
            (&FORCE_PUSH_RULE, "git push --help --force"),
            (&NO_VERIFY_RULE, "git commit -m --no-verify"),
            (&NO_VERIFY_RULE, "git commit --no-verify --verify -m x"),
            (&NO_VERIFY_RULE, "git commit -m x -- --no-verify"),
            (&NO_GPG_SIGN_RULE, "git commit -m --no-gpg-sign"),
            (&NO_GPG_SIGN_RULE, "git commit --no-gpg-sign -S -m x"),
            (
                &FORCE_PUSH_WITH_LEASE_RULE,
                "git push --force-with-lease --no-force-with-lease",
            ),
            (&RESET_HARD_RULE, "git reset -- --hard"),
            (&STASH_CLEAR_RULE, "git stash push -m clear"),
            (
                &REFLOG_EXPIRE_RULE,
                "git reflog expire --expire=now --dry-run --all",
            ),
        ] {
            assert_allow(rule, cmd);
        }
    }

    #[test]
    fn words_that_only_look_harmless_still_fire() {
        for (rule, cmd) in [
            (&NO_VERIFY_RULE, "git commit -m '' --no-verify"),
            (&NO_VERIFY_RULE, "git commit -m -m --no-verify"),
            (
                &NO_VERIFY_RULE,
                "for f in -m --no-verify; do git commit $f; done",
            ),
            (&NO_VERIFY_RULE, "git commit -F $EMPTY -m --no-verify"),
            (&NO_VERIFY_RULE, "git commit -S --no-verify"),
            (&NO_VERIFY_RULE, "git commit --verify --no-verify -m x"),
            (&NO_VERIFY_RULE, "git commit --no-verify -- --verify"),
            (&NO_VERIFY_RULE, "git push --dry-run --no-verify"),
            (&NO_GPG_SIGN_RULE, "git commit -S --no-gpg-sign -m x"),
            (&FORCE_PUSH_RULE, "git push --no-force --force"),
            (&FORCE_PUSH_RULE, "git push --force -- --no-force"),
            (&FORCE_PUSH_RULE, "git push --force --dry-run --no-dry-run"),
            (&FORCE_PUSH_RULE, "git push --force -o --dry-run"),
            (&FORCE_PUSH_RULE, "git push --force origin --help"),
            (&FORCE_PUSH_RULE, "git push -- origin +main"),
        ] {
            assert_decision(rule, cmd, DecisionKind::Deny);
        }
        for (rule, cmd) in [
            (&RESET_HARD_RULE, "git reset --hard -- f"),
            (&STASH_CLEAR_RULE, "git stash clear push"),
            (
                &REFLOG_EXPIRE_RULE,
                "git reflog expire --expire=now --all -- --dry-run",
            ),
        ] {
            assert_decision(rule, cmd, DecisionKind::Ask);
        }
    }

    // --- force-push -----------------------------------------------------

    #[test]
    fn force_push_denies_via_sudo() {
        assert_decision(
            &FORCE_PUSH_RULE,
            "sudo git push --force origin main",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn force_push_denies_via_sudo_user_option() {
        for cmd in [
            "sudo -u root git push --force origin main",
            "sudo -uroot git push --force origin main",
            "sudo --user root git push --force origin main",
            "sudo --user=root git push --force origin main",
            "sudo -E -u root -- git push --force origin main",
        ] {
            assert_decision(&FORCE_PUSH_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn force_push_denies_via_nested_and_other_wrappers() {
        for cmd in [
            "doas git push --force origin main",
            "pkexec git push --force origin main",
            "run0 git push --force origin main",
            // nested prefix wrappers are peeled one layer at a time
            "sudo doas git push --force origin main",
            // `su -c` surfaces the inner git command via inner_argv
            "su -c 'git push --force origin main'",
        ] {
            assert_decision(&FORCE_PUSH_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn push_short_flags_are_not_read_from_long_options_or_other_heads() {
        for flag in ["-f", "-uf"] {
            let cmd = format!("git push {flag} origin main");
            assert_decision(&FORCE_PUSH_RULE, &cmd, DecisionKind::Deny);
        }
        assert_allow(&FORCE_PUSH_RULE, "git push --follow-tags origin main");
        assert_allow(&FORCE_PUSH_RULE, "hg push -f");
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "git push -d origin old",
            DecisionKind::Ask,
        );
        assert_allow(&PUSH_DELETE_REMOTE_RULE, "git push --dry-run origin main");
        assert_allow(&PUSH_DELETE_REMOTE_RULE, "git push -u origin main");
        assert_allow(&PUSH_DELETE_REMOTE_RULE, "git push origin old");
        // A bare `:` pushes the matching branches and deletes nothing.
        assert_allow(&PUSH_DELETE_REMOTE_RULE, "git push origin :");
    }

    #[test]
    fn truthy_mode_rejects_other_values() {
        use super::argv::{BypassMatch, bypass_value_matches};
        for (value, want) in [
            ("1", true),
            (" YES ", true),
            ("0", false),
            ("", false),
            ("x", false),
        ] {
            assert_eq!(
                bypass_value_matches(BypassMatch::Truthy, value),
                want,
                "{value:?}"
            );
        }
    }

    #[test]
    fn no_verify_ignores_long_options_and_operands() {
        assert_decision(&NO_VERIFY_RULE, "git commit -n", DecisionKind::Deny);
        assert_allow(&NO_VERIFY_RULE, "git commit --amend --no-edit");
        assert_allow(&NO_VERIFY_RULE, "git commit main.rs");
    }

    #[test]
    fn clean_needs_directories_and_ignored_together() {
        for cmd in [
            "git clean -fx",
            "git clean -fd",
            "git clean -x",
            "git clean -f .",
            "git clean -fx ''",
            "git clean -fx --",
            "git clean -fx -e keep",
        ] {
            assert_allow(&CLEAN_FDX_RULE, cmd);
        }
        for cmd in [
            // A pathspec reaches into directories without -d.
            "git clean -fx .",
            "git clean -fX -- build/",
            // Only `clean.requireForce=false` lets these delete.
            "git clean -dx",
            "git -c clean.requireForce=false clean -dx",
        ] {
            assert_decision(&CLEAN_FDX_RULE, cmd, DecisionKind::Ask);
        }
        assert_allow(&CLEAN_FDX_RULE, "git clean -dx --dry-run");
        assert_allow(&CLEAN_FDX_RULE, "git clean -fdx --dry-run");
        assert_allow(&CLEAN_FDX_RULE, "git clean -n -fdx");
    }

    #[test]
    fn force_push_does_not_fire_for_lease_variant() {
        assert_allow(&FORCE_PUSH_RULE, "git push --force-with-lease origin main");
    }

    #[test]
    fn push_rules_read_short_cluster_up_to_push_option() {
        for rule in [&FORCE_PUSH_RULE, &PUSH_DELETE_REMOTE_RULE] {
            assert_allow(rule, "git push -omerge_request.draft origin x");
        }
        assert_decision(
            &FORCE_PUSH_RULE,
            "git push -ufoci.skip origin x",
            DecisionKind::Deny,
        );
        assert_decision(
            &FORCE_PUSH_RULE,
            "git push -foforce-with-lease origin x",
            DecisionKind::Deny,
        );
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "git push -qdoci.skip origin x",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn force_push_allows_safe_push_and_other_subcommands() {
        assert_allow(&FORCE_PUSH_RULE, "git push origin main");
        assert_allow(&FORCE_PUSH_RULE, "git fetch --force origin");
    }

    // --- force-push-with-lease -----------------------------------------

    #[test]
    fn lease_asks_long_flag() {
        assert_decision(
            &FORCE_PUSH_WITH_LEASE_RULE,
            "git push --force-with-lease",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn lease_asks_with_value_form() {
        assert_decision(
            &FORCE_PUSH_WITH_LEASE_RULE,
            "git push --force-with-lease=origin/main:abc123 origin main",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn lease_asks_via_sudo() {
        assert_decision(
            &FORCE_PUSH_WITH_LEASE_RULE,
            "sudo git push --force-with-lease",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn lease_allows_plain_push() {
        assert_allow(&FORCE_PUSH_WITH_LEASE_RULE, "git push origin main");
    }

    #[test]
    fn lease_allows_force_only() {
        assert_allow(&FORCE_PUSH_WITH_LEASE_RULE, "git push --force");
    }

    // --- reset --hard ---------------------------------------------------

    #[test]
    fn reset_hard_asks_long_flag() {
        assert_decision(
            &RESET_HARD_RULE,
            "git reset --hard HEAD~3",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn reset_hard_asks_with_no_target() {
        assert_decision(&RESET_HARD_RULE, "git reset --hard", DecisionKind::Ask);
    }

    #[test]
    fn reset_hard_asks_via_sudo() {
        assert_decision(
            &RESET_HARD_RULE,
            "sudo git reset --hard HEAD",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn reset_hard_allows_soft_and_keep() {
        assert_allow(&RESET_HARD_RULE, "git reset --soft HEAD~1");
        assert_allow(&RESET_HARD_RULE, "git reset --keep HEAD~1");
        assert_allow(&RESET_HARD_RULE, "git reset HEAD~1");
    }

    #[test]
    fn reset_hard_allows_other_subcommand() {
        assert_allow(&RESET_HARD_RULE, "git checkout --hard"); // not a real flag, but not reset
    }

    // --- clean -fdx -----------------------------------------------------

    #[test]
    fn clean_asks_fdx_flag_variants() {
        for cmd in [
            "git clean -fdx",
            "git clean -fdX",
            "git clean -xfd",
            "git clean -f -d -x",
            "git clean -f -d -X",
            "git clean --force -d -x",
            "git clean -fdx -enode_modules",
            "git clean -fdx -e node_modules",
            "git clean -fdxn --no-dry-run",
            "git clean -n --no-dry -fdx",
            "git clean -fdx -e -n",
            "git clean -fdxe -n",
            "git clean -fdx --exclude -n",
            "git clean -fdx --excl -n",
            "git clean -fdx -- . -n",
            "git clean -fdx --end-of-options . -n",
        ] {
            assert_decision(&CLEAN_FDX_RULE, cmd, DecisionKind::Ask);
        }
    }

    #[test]
    fn clean_asks_via_sudo() {
        assert_decision(&CLEAN_FDX_RULE, "sudo git clean -fdx", DecisionKind::Ask);
    }

    #[test]
    fn clean_allows_dry_run() {
        assert_allow(&CLEAN_FDX_RULE, "git clean -ndx");
        assert_allow(&CLEAN_FDX_RULE, "git clean -nd");
        assert_allow(&CLEAN_FDX_RULE, "git clean -n -d -x");
        for cmd in [
            "git clean -fdx -n",
            "git clean -fdx --no-dry-run -n",
            "git clean -fdx -efoo -n",
            "git clean -fdx -e foo -n",
            "git clean -fdx --exclude=foo -n",
        ] {
            assert_allow(&CLEAN_FDX_RULE, cmd);
        }
    }

    #[test]
    fn clean_allows_partial_flags() {
        assert_allow(&CLEAN_FDX_RULE, "git clean -fd");
        assert_allow(&CLEAN_FDX_RULE, "git clean -f");
    }

    #[test]
    fn clean_allows_other_subcommand() {
        assert_allow(&CLEAN_FDX_RULE, "git status");
    }

    // --- branch -D ------------------------------------------------------

    #[test]
    fn branch_delete_asks_short_capital_d() {
        assert_decision(
            &BRANCH_DELETE_FORCE_RULE,
            "git branch -D feature",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn branch_delete_asks_in_cluster() {
        assert_decision(
            &BRANCH_DELETE_FORCE_RULE,
            "git branch -rD feature",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn branch_delete_asks_via_sudo() {
        assert_decision(
            &BRANCH_DELETE_FORCE_RULE,
            "sudo git branch -D feature",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn branch_delete_asks_for_separate_delete_and_force() {
        for cmd in [
            "git branch -d -f feature",
            "git branch -df feature",
            "git branch -fd feature",
            "git branch --delete --force feature",
            "git branch -d --force feature",
        ] {
            assert_decision(&BRANCH_DELETE_FORCE_RULE, cmd, DecisionKind::Ask);
        }
    }

    #[test]
    fn branch_delete_allows_flag_letters_inside_upstream_value() {
        assert_allow(&BRANCH_DELETE_FORCE_RULE, "git branch -uorigin/dev-fix");
        assert_allow(&BRANCH_DELETE_FORCE_RULE, "git branch -uorigin/DEV");
    }

    #[test]
    fn branch_delete_allows_lowercase_d() {
        assert_allow(&BRANCH_DELETE_FORCE_RULE, "git branch -d feature");
        assert_allow(&BRANCH_DELETE_FORCE_RULE, "git branch -f feature main");
        assert_allow(&BRANCH_DELETE_FORCE_RULE, "git branch --delete=force");
    }

    #[test]
    fn branch_delete_allows_other_subcommand() {
        assert_allow(&BRANCH_DELETE_FORCE_RULE, "git branch -a");
        assert_allow(&BRANCH_DELETE_FORCE_RULE, "git status");
    }

    // --- stash clear ----------------------------------------------------

    #[test]
    fn stash_clear_asks() {
        assert_decision(&STASH_CLEAR_RULE, "git stash clear", DecisionKind::Ask);
    }

    #[test]
    fn stash_clear_asks_via_sudo() {
        assert_decision(&STASH_CLEAR_RULE, "sudo git stash clear", DecisionKind::Ask);
    }

    #[test]
    fn stash_clear_allows_other_stash_subcommands() {
        assert_allow(&STASH_CLEAR_RULE, "git stash list");
        assert_allow(&STASH_CLEAR_RULE, "git stash pop");
    }

    #[test]
    fn stash_clear_allows_other_subcommand() {
        assert_allow(&STASH_CLEAR_RULE, "git status");
    }

    #[test]
    fn stash_clear_allows_word_clear_in_other_arg() {
        assert_allow(&STASH_CLEAR_RULE, "git commit -m 'clear cache'");
    }

    // --- remote set-url -------------------------------------------------

    #[test]
    fn remote_set_url_asks() {
        assert_decision(
            &REMOTE_SET_URL_RULE,
            "git remote set-url origin git@evil:repo.git",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn remote_set_url_asks_via_sudo() {
        assert_decision(
            &REMOTE_SET_URL_RULE,
            "sudo git remote set-url origin git@evil:repo.git",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn remote_set_url_allows_other_remote_subcommands() {
        assert_allow(&REMOTE_SET_URL_RULE, "git remote -v");
        assert_allow(
            &REMOTE_SET_URL_RULE,
            "git remote add upstream https://example.com/x.git",
        );
    }

    #[test]
    fn remote_set_url_allows_other_subcommand() {
        assert_allow(&REMOTE_SET_URL_RULE, "git status");
    }

    #[test]
    fn remote_set_url_allows_word_in_other_command() {
        assert_allow(&REMOTE_SET_URL_RULE, "echo set-url");
    }

    // --- no-verify ------------------------------------------------------

    #[test]
    fn no_verify_denies_long_flag_on_commit() {
        assert_decision(
            &NO_VERIFY_RULE,
            "git commit --no-verify -m fix",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_verify_denies_short_n_on_commit() {
        assert_decision(&NO_VERIFY_RULE, "git commit -n -m fix", DecisionKind::Deny);
    }

    #[test]
    fn no_verify_denies_short_cluster_with_n_on_commit() {
        for cmd in [
            "git commit -nm 'x'",
            "git commit -an",
            "git commit -anmfix",
            "git commit -mfix -n",
        ] {
            assert_decision(&NO_VERIFY_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn no_verify_allows_n_inside_attached_value() {
        for cmd in [
            "git commit -mfix-name",
            "git commit --amend -mnew",
            "git commit -m\"generate docs\"",
            "git commit -amnew",
            "git commit -Cnew-branch",
            "git commit -cnew-branch",
            "git commit -Fnotes.txt",
            "git commit -tnotes.txt",
            "git commit -Snamed-key",
            "git commit -unormal",
        ] {
            assert_allow(&NO_VERIFY_RULE, cmd);
        }
    }

    #[test]
    fn no_verify_denies_unreadable_cluster_with_n() {
        for cmd in ["git commit \"-${X}mn\"", "git commit \"-${X}m\" -n"] {
            assert_decision(&NO_VERIFY_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn short_flags_after_backtick_substitution_still_match() {
        for (rule, cmd, kind) in [
            (
                &NO_VERIFY_RULE,
                "git commit -a`echo`n -m x",
                DecisionKind::Deny,
            ),
            (&NO_VERIFY_RULE, "git commit -` `n", DecisionKind::Deny),
            (
                &NO_VERIFY_RULE,
                "X=`echo`; git commit -a${X}n",
                DecisionKind::Deny,
            ),
            (
                &FORCE_PUSH_RULE,
                "git push -`echo`f origin x",
                DecisionKind::Deny,
            ),
            (
                &PUSH_DELETE_REMOTE_RULE,
                "git push -`echo`d origin x",
                DecisionKind::Ask,
            ),
            (
                &BRANCH_DELETE_FORCE_RULE,
                "git branch -`true`D x",
                DecisionKind::Ask,
            ),
        ] {
            assert_decision(rule, cmd, kind);
        }
    }

    #[test]
    fn no_verify_reads_am_short_flags() {
        for cmd in ["git am -n 1.patch", "git am -3mn 1.patch"] {
            assert_decision(&NO_VERIFY_RULE, cmd, DecisionKind::Deny);
        }
        for cmd in ["git am -3 1.patch", "git am -Snamed-key 1.patch"] {
            assert_allow(&NO_VERIFY_RULE, cmd);
        }
    }

    #[test]
    fn no_verify_allows_bullet_message() {
        for cmd in [
            "git commit -m '- fix lint'",
            "git commit -am '- fix lint'",
            "git commit --message '- fix lint'",
        ] {
            assert_allow(&NO_VERIFY_RULE, cmd);
        }
    }

    #[test]
    fn no_verify_denies_n_after_separate_value() {
        for cmd in [
            "git commit -m '- fix lint' -n",
            "git commit -m '' -n",
            "git commit -m \"$(cat msg)\" -n",
            "git commit -mfix -n",
            "git commit --message=fix -n",
            // `-S` / `-u` never take the next word.
            "git commit -S -n",
            "git commit -u -n",
        ] {
            assert_decision(&NO_VERIFY_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn no_verify_denies_amend_with_long_flag() {
        assert_decision(
            &NO_VERIFY_RULE,
            "git commit --amend --no-verify",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_verify_denies_on_push_long_flag() {
        assert_decision(
            &NO_VERIFY_RULE,
            "git push --no-verify origin main",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_verify_denies_on_merge_and_rebase() {
        assert_decision(
            &NO_VERIFY_RULE,
            "git merge --no-verify branch",
            DecisionKind::Deny,
        );
        assert_decision(
            &NO_VERIFY_RULE,
            "git rebase --no-verify main",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_verify_denies_via_sudo() {
        assert_decision(
            &NO_VERIFY_RULE,
            "sudo git commit --no-verify",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_verify_allows_push_dry_run_short_n() {
        assert_allow(&NO_VERIFY_RULE, "git push -n origin main");
    }

    #[test]
    fn no_verify_allows_tag_with_n_count() {
        assert_allow(&NO_VERIFY_RULE, "git tag -n10");
    }

    #[test]
    fn no_verify_allows_message_containing_phrase() {
        assert_allow(&NO_VERIFY_RULE, "git commit -m 'no-verify is great'");
    }

    #[test]
    fn no_verify_allows_safe_commit() {
        assert_allow(&NO_VERIFY_RULE, "git commit -m 'fix bug'");
    }

    #[test]
    fn no_verify_resolves_subcommand_after_global_dash_c() {
        // `-c key=val` must not be mistaken for the subcommand.
        assert_decision(
            &NO_VERIFY_RULE,
            "git -c color.ui=false commit --no-verify -m x",
            DecisionKind::Deny,
        );
    }

    // --- no-gpg-sign ----------------------------------------------------

    #[test]
    fn no_gpg_sign_denies_on_commit() {
        assert_decision(
            &NO_GPG_SIGN_RULE,
            "git commit --no-gpg-sign -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_gpg_sign_denies_on_tag() {
        assert_decision(
            &NO_GPG_SIGN_RULE,
            "git tag --no-gpg-sign v1.0",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_gpg_sign_denies_no_sign_only_on_tag() {
        for cmd in ["git tag --no-sign v1.0.0", "git tag --no-sig v1.0.0"] {
            assert_decision(&NO_GPG_SIGN_RULE, cmd, DecisionKind::Deny);
        }
        assert_allow(&NO_GPG_SIGN_RULE, "git tag --sign v1.0.0");
        assert_allow(&NO_GPG_SIGN_RULE, "git commit --no-sig -m x");
    }

    #[test]
    fn no_gpg_sign_denies_via_sudo() {
        assert_decision(
            &NO_GPG_SIGN_RULE,
            "sudo git commit --no-gpg-sign -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn no_gpg_sign_allows_safe_commit() {
        assert_allow(&NO_GPG_SIGN_RULE, "git commit -m x");
    }

    #[test]
    fn no_gpg_sign_allows_unrelated_subcommand() {
        assert_allow(&NO_GPG_SIGN_RULE, "git status");
    }

    // --- global option skipping -----------------------------------------

    #[test]
    fn force_push_denies_after_any_global_option() {
        for opts in [
            "-c a=b",
            "--config a=b",
            "-C dir",
            "--git-dir d",
            "--work-tree d",
            "--namespace n",
            "--exec-path p",
            "--super-prefix p",
            "--config-env a=B",
            "--attr-source HEAD",
            "--shallow-file f",
            "--config=a=b",
            "--git-dir=d",
            "--config-env=a=B",
            "--attr-source=HEAD",
            "--no-pager",
            "-p",
            "--no-pager --attr-source HEAD -c a=b",
        ] {
            assert_decision(
                &FORCE_PUSH_RULE,
                &format!("git {opts} push -f"),
                DecisionKind::Deny,
            );
        }
    }

    #[test]
    fn global_option_value_equal_to_the_subcommand_is_not_the_subcommand() {
        for (rule, cmd) in [
            (
                &REMOTE_SET_URL_RULE,
                "git -C remote remote set-url origin u",
            ),
            (&REFLOG_EXPIRE_RULE, "git -C reflog reflog delete x"),
        ] {
            assert_decision(rule, cmd, DecisionKind::Ask);
        }
        assert_allow(&STASH_CLEAR_RULE, "git -C stash stash list");
    }

    #[test]
    fn unknown_global_option_asks() {
        for cmd in [
            "git --future x push -f",
            "git -Z x push -f",
            "git --no-pager --future x status",
            "git -c a=b --future x status",
            "git --future",
            "sudo git --future x push -f",
        ] {
            assert_decision(&UNKNOWN_GLOBAL_OPTION_RULE, cmd, DecisionKind::Ask);
        }
    }

    #[test]
    fn unknown_global_option_allows_known_and_self_contained_options() {
        for cmd in [
            "git status --future",
            "git --version",
            "git --version --build-options",
            "git --no-pager --help --all",
            "X=; git $X status",
            "git --no-pager log",
            "git -P --no-optional-locks --literal-pathspecs diff",
            "git --attr-source --future status",
            // `=` keeps the value in the same word, so nothing is misread.
            "git --future=x status",
            "ls --future x",
        ] {
            assert_allow(&UNKNOWN_GLOBAL_OPTION_RULE, cmd);
        }
    }

    #[test]
    fn reflog_expire_asks_for_separate_value_and_all() {
        for cmd in [
            "git reflog expire --expire now --all",
            "git reflog expire --expire-unreachable 0 --all",
            "git reflog expire --expire=all --all",
        ] {
            assert_decision(&REFLOG_EXPIRE_RULE, cmd, DecisionKind::Ask);
        }
        assert_allow(
            &REFLOG_EXPIRE_RULE,
            "git reflog expire --expire 90.days.ago --all",
        );
    }

    #[test]
    fn config_override_denies_fsck_off_on_fetch() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c fetch.fsckObjects=false fetch",
            DecisionKind::Deny,
        );
    }

    // --- config-override-bypass -----------------------------------------

    #[test]
    fn config_override_denies_hookspath() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c core.hooksPath=/dev/null commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn config_override_denies_hookspath_via_long_form() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git --config=core.hooksPath=/dev/null commit -m x",
            DecisionKind::Deny,
        );
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git --config core.hooksPath=/dev/null commit",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn config_override_denies_commit_gpgsign_false() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c commit.gpgsign=false commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn config_override_denies_tag_gpgsign_zero() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c tag.gpgsign=0 tag v1",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn config_override_denies_quoted_with_spaces() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c 'core.hooksPath = /dev/null' commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn config_override_denies_uppercase_key() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c CORE.HOOKSPATH=/x commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn config_override_denies_via_sudo() {
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "sudo git -c core.hooksPath=/dev/null commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn config_override_denies_config_env() {
        for cmd in [
            "git --config-env core.hooksPath=HP commit -m x",
            "git --config-env=core.hooksPath=HP commit -m x",
            // The variable's value is unknown, so assume it turns signing off.
            "git --config-env=commit.gpgsign=X commit -m x",
            // An option spelled as another option's value is not an option.
            "git --namespace --config-env -c core.hooksPath=/dev/null commit",
            "git --attr-source -c -c core.hooksPath=/dev/null commit",
        ] {
            assert_decision(&CONFIG_OVERRIDE_BYPASS_RULE, cmd, DecisionKind::Deny);
        }
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git --config-env=user.name=N commit -m x",
        );
    }

    #[test]
    fn config_override_reads_config_env_values() {
        for cmd in [
            "HP=/dev/null git --config-env=core.hooksPath=HP commit -m x",
            "git --config-env core.hooksPath=HP commit -m x",
            "git --config-env=commit.gpgsign=V commit -m x",
            "V=false git --config-env=commit.gpgsign=V commit -m x",
            "V=$F git --config-env=commit.gpgsign=V commit -m x",
            "git -c commit.gpgsign=$F commit -m x",
            "git -c commit.gpgsign=00 commit -m x",
        ] {
            assert_decision(&CONFIG_OVERRIDE_BYPASS_RULE, cmd, DecisionKind::Deny);
        }
        for cmd in [
            "V=true git --config-env=commit.gpgsign=V commit -m x",
            "git --config-env=http.extraHeader=AUTH push",
        ] {
            assert_allow(&CONFIG_OVERRIDE_BYPASS_RULE, cmd);
        }
    }

    #[test]
    fn config_override_denies_environment_config() {
        const VARS: &str =
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null";
        for prefix in ["", "env ", "sudo ", "env -i "] {
            let cmd = format!("{prefix}{VARS} git commit -m x");
            assert_decision(&CONFIG_OVERRIDE_BYPASS_RULE, &cmd, DecisionKind::Deny);
        }
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=a git commit -m x",
        );
    }

    #[test]
    fn config_override_denies_empty_hookspath() {
        for cmd in [
            "git -c core.hooksPath= commit -m x",
            "HP= git --config-env=core.hooksPath=HP commit -m x",
        ] {
            assert_decision(&CONFIG_OVERRIDE_BYPASS_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn config_exec_command_asks_for_config_env() {
        for cmd in [
            "git --config-env core.sshCommand=X fetch",
            "git --config-env=core.pager=X log",
            "git --config-env=alias.x=X x",
        ] {
            assert_decision(&CONFIG_EXEC_COMMAND_RULE, cmd, DecisionKind::Ask);
        }
        assert_allow(
            &CONFIG_EXEC_COMMAND_RULE,
            "git --config-env=user.name=N fetch",
        );
    }

    #[test]
    fn config_override_allows_harmless_keys() {
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c user.name=foo -c user.email=bar@example.com commit -m x",
        );
    }

    #[test]
    fn config_override_allows_truthy_gpgsign() {
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c commit.gpgsign=true commit -m x",
        );
    }

    #[test]
    fn config_override_allows_status_subcommand() {
        // scope-restricted: `status` has no hooks/signing impact.
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git -c core.hooksPath=/dev/null status",
        );
    }

    #[test]
    fn git_rules_see_past_config_env() {
        for cmd in [
            "git --config-env x=HOME push --force origin main",
            "git --config-env=x=HOME push --force origin main",
        ] {
            assert_decision(&FORCE_PUSH_RULE, cmd, DecisionKind::Deny);
        }
    }

    // --- env-bypass -----------------------------------------------------

    #[test]
    fn env_bypass_denies_husky_zero() {
        assert_decision(
            &ENV_BYPASS_RULE,
            "HUSKY=0 git commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_bypass_denies_lefthook_zero_on_push() {
        assert_decision(&ENV_BYPASS_RULE, "LEFTHOOK=0 git push", DecisionKind::Deny);
    }

    #[test]
    fn env_bypass_denies_pre_commit_allow_no_config() {
        assert_decision(
            &ENV_BYPASS_RULE,
            "PRE_COMMIT_ALLOW_NO_CONFIG=1 git commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_bypass_denies_skip_listed() {
        assert_decision(
            &ENV_BYPASS_RULE,
            "SKIP=eslint git commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_bypass_denies_multiple_envs() {
        assert_decision(
            &ENV_BYPASS_RULE,
            "HUSKY=0 LEFTHOOK=0 git commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_bypass_allows_husky_truthy() {
        assert_allow(&ENV_BYPASS_RULE, "HUSKY=1 git commit -m x");
    }

    #[test]
    fn env_bypass_allows_unrelated_env() {
        assert_allow(&ENV_BYPASS_RULE, "PATH=/usr/bin git commit -m x");
        assert_allow(&ENV_BYPASS_RULE, "GIT_AUTHOR_NAME=foo git commit -m x");
    }

    #[test]
    fn env_bypass_allows_status_subcommand() {
        assert_allow(&ENV_BYPASS_RULE, "HUSKY=0 git status");
    }

    // --- generic invariants --------------------------------------------

    #[test]
    fn rules_ignore_non_bash_tools() {
        let input = HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({ "command": "git push --force" }),
        };
        let facts = crate::facts::extract(&input);
        assert!(FORCE_PUSH_RULE.evaluate(&facts, &input).is_none());
    }

    #[test]
    fn rules_fire_inside_compound_commands() {
        assert_decision(
            &FORCE_PUSH_RULE,
            "echo go && git push --force origin main",
            DecisionKind::Deny,
        );
        assert_decision(
            &RESET_HARD_RULE,
            "true; git reset --hard HEAD",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn metadata_matches_design_table() {
        assert!(FORCE_PUSH_RULE.hard_deny());
        assert_eq!(FORCE_PUSH_RULE.severity(), Severity::Critical);
        assert_eq!(FORCE_PUSH_RULE.default_decision(), DecisionKind::Deny);

        for rule in [
            &FORCE_PUSH_WITH_LEASE_RULE,
            &RESET_HARD_RULE,
            &CLEAN_FDX_RULE,
            &BRANCH_DELETE_FORCE_RULE,
            &PUSH_MIRROR_RULE,
            &PUSH_DELETE_REMOTE_RULE,
            &FORCE_IF_INCLUDES_RULE,
            &UPDATE_REF_DELETE_RULE,
            &REFLOG_EXPIRE_RULE,
            &CONFIG_EXEC_COMMAND_RULE,
            &UNKNOWN_GLOBAL_OPTION_RULE,
        ] {
            assert!(!rule.hard_deny());
            assert_eq!(rule.severity(), Severity::High);
            assert_eq!(rule.default_decision(), DecisionKind::Ask);
        }

        for rule in [&STASH_CLEAR_RULE, &REMOTE_SET_URL_RULE, &GC_PRUNE_NOW_RULE] {
            assert!(!rule.hard_deny());
            assert_eq!(rule.severity(), Severity::Medium);
            assert_eq!(rule.default_decision(), DecisionKind::Ask);
        }

        for rule in [
            &NO_VERIFY_RULE,
            &CONFIG_OVERRIDE_BYPASS_RULE,
            &ENV_BYPASS_RULE,
            &ENV_CREDENTIAL_HIJACK_RULE,
            &ENV_PATH_REDIRECT_RULE,
        ] {
            assert!(!rule.hard_deny());
            assert_eq!(rule.severity(), Severity::High);
            assert_eq!(rule.default_decision(), DecisionKind::Deny);
        }

        assert!(!NO_GPG_SIGN_RULE.hard_deny());
        assert_eq!(NO_GPG_SIGN_RULE.severity(), Severity::Medium);
        assert_eq!(NO_GPG_SIGN_RULE.default_decision(), DecisionKind::Deny);
    }

    #[test]
    fn unwrap_prefix_wrapper_with_only_flags_returns_none() {
        let argv = Argv {
            env_assignments: Vec::new(),
            head: "sudo".into(),
            args: vec!["-u".into(), "alice".into()],
            inner_argv: Vec::new(),
            inner_code: Vec::new(),
            inner_redirects: Vec::new(),
            subst_argv: Vec::new(),
        };
        assert_eq!(unwrap_prefix_wrapper(&argv.head, &argv.args), None);
    }

    #[test]
    fn rules_handle_full_path_to_git() {
        // Any invocation path must match on basename, not only the
        // hand-enumerated system installs.
        for cmd in [
            "/usr/bin/git push --force origin main",
            "/opt/homebrew/bin/git push --force origin main",
            "./git push --force origin main",
        ] {
            let input = bash(cmd);
            let facts = crate::facts::extract(&input);
            assert!(
                matches!(
                    FORCE_PUSH_RULE.evaluate(&facts, &input),
                    Some(Decision::Deny { .. })
                ),
                "expected deny for {cmd:?}",
            );
        }
    }

    #[test]
    fn reset_hard_matches_inside_bash_dash_c() {
        let input = bash("bash -c 'git reset --hard HEAD~1'");
        let facts = crate::facts::extract(&input);
        assert!(matches!(
            RESET_HARD_RULE.evaluate(&facts, &input),
            Some(Decision::Ask { .. })
        ));
    }

    use crate::testing::proptest::{arbitrary_command, bash_command, non_bash_hook_input};
    use proptest::prelude::*;

    fn all_git_rules() -> [&'static GitRule; 21] {
        [
            &FORCE_PUSH_RULE,
            &FORCE_PUSH_WITH_LEASE_RULE,
            &RESET_HARD_RULE,
            &CLEAN_FDX_RULE,
            &BRANCH_DELETE_FORCE_RULE,
            &STASH_CLEAR_RULE,
            &REMOTE_SET_URL_RULE,
            &NO_VERIFY_RULE,
            &NO_GPG_SIGN_RULE,
            &CONFIG_OVERRIDE_BYPASS_RULE,
            &CONFIG_EXEC_COMMAND_RULE,
            &ENV_BYPASS_RULE,
            &PUSH_MIRROR_RULE,
            &PUSH_DELETE_REMOTE_RULE,
            &FORCE_IF_INCLUDES_RULE,
            &UPDATE_REF_DELETE_RULE,
            &REFLOG_EXPIRE_RULE,
            &GC_PRUNE_NOW_RULE,
            &ENV_CREDENTIAL_HIJACK_RULE,
            &ENV_PATH_REDIRECT_RULE,
            &UNKNOWN_GLOBAL_OPTION_RULE,
        ]
    }

    proptest! {
        // None of the git rules ever fire on non-Bash tools, even when
        // the non-Bash payload sneakily carries a git-shaped command.
        #[test]
        fn pbt_git_rules_ignore_non_bash(input in non_bash_hook_input()) {
            let facts = crate::facts::extract(&input);
            for rule in all_git_rules() {
                prop_assert!(rule.evaluate(&facts, &input).is_none());
            }
        }

        // Adversarial: arbitrary bash strings must not panic any of the
        // matchers. The bash-facts layer already feeds
        // `unwrap_prefix_wrapper`.
        #[test]
        fn pbt_git_rules_never_panic_on_arbitrary_bash(cmd in arbitrary_command()) {
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            for rule in all_git_rules() {
                let _ = rule.evaluate(&facts, &input);
            }
        }

        // When a rule fires on a structured bash command, the resulting
        // decision's rule_id must exactly equal the static spec id, and
        // the decision shape must match `default_decision()`.
        #[test]
        fn pbt_git_rule_decision_shape_matches_spec(cmd in bash_command()) {
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            for rule in all_git_rules() {
                if let Some(d) = rule.evaluate(&facts, &input) {
                    prop_assert_eq!(d.rule_id(), Some(rule.spec.id));
                    let kind_matches = matches!(
                        (&d, rule.spec.decision_kind),
                        (Decision::Deny { .. }, DecisionKind::Deny)
                            | (Decision::Ask { .. }, DecisionKind::Ask)
                            | (Decision::Monitor { .. }, DecisionKind::Monitor)
                    );
                    prop_assert!(kind_matches, "decision shape mismatch: {d:?}");
                }
            }
        }

        // A bash command that has no `git` head anywhere can never fire
        // any of the git rules.
        #[test]
        fn pbt_no_git_head_no_fire(
            head in "[a-z][a-z0-9]{0,5}",
            args in proptest::collection::vec("[a-zA-Z0-9_./-]{1,8}", 0..3),
        ) {
            prop_assume!(head != "git" && head != "sudo");
            let cmd = if args.is_empty() {
                head
            } else {
                format!("{} {}", head, args.join(" "))
            };
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            for rule in all_git_rules() {
                prop_assert!(rule.evaluate(&facts, &input).is_none());
            }
        }

        // Force-push fires when `--force` appears, regardless of any
        // non-flag positional ref-spec arguments after it.
        #[test]
        fn pbt_force_push_fires_for_bare_force(
            extra in proptest::collection::vec("[a-zA-Z0-9_./]{1,8}", 0..3),
        ) {
            let cmd = format!("git push --force {}", extra.join(" "));
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            let force = FORCE_PUSH_RULE.evaluate(&facts, &input);
            let lease = FORCE_PUSH_WITH_LEASE_RULE.evaluate(&facts, &input);
            prop_assert!(force.is_some());
            prop_assert!(lease.is_none());
        }

        // Lease alone ⇒ lease fires, FORCE_PUSH does not — provided the
        // remaining arguments are non-flag positionals (a short-flag
        // cluster containing `f`, e.g. `-af`, legitimately counts as
        // `-f`/force).
        #[test]
        fn pbt_lease_alone_only_lease_fires(
            extra in proptest::collection::vec("[a-zA-Z0-9_./]{1,8}", 0..3),
        ) {
            let cmd = format!("git push --force-with-lease {}", extra.join(" "));
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            let force = FORCE_PUSH_RULE.evaluate(&facts, &input);
            let lease = FORCE_PUSH_WITH_LEASE_RULE.evaluate(&facts, &input);
            prop_assert!(force.is_none());
            prop_assert!(lease.is_some());
        }

        // `git push -n` is `--dry-run`, NOT `--no-verify`. The no-verify
        // rule must not fire as long as the rest of the args carry no
        // `--no-verify` literal (and no extra flag cluster contains `n`
        // accidentally — we only generate non-flag positionals to keep
        // this invariant tight).
        #[test]
        fn pbt_push_dry_run_never_fires_no_verify(
            extra in proptest::collection::vec("[a-zA-Z0-9_./]{1,8}", 0..3),
        ) {
            let cmd = format!("git push -n {}", extra.join(" "));
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            prop_assert!(NO_VERIFY_RULE.evaluate(&facts, &input).is_none());
        }

        // Random harmless `-c key=val` overrides (user.name / user.email
        // / color.ui …) must never trigger the config-override-bypass
        // rule, regardless of the count or order of the overrides.
        #[test]
        fn pbt_safe_config_keys_never_fire(
            keys in proptest::collection::vec(
                proptest::sample::select(
                    vec!["user.name", "user.email", "color.ui", "core.editor", "rerere.enabled"],
                ),
                0..4,
            ),
            value in "[a-zA-Z0-9._@/-]{1,12}",
        ) {
            let mut parts = vec!["git".to_string()];
            for k in &keys {
                parts.push("-c".to_string());
                parts.push(format!("{k}={value}"));
            }
            parts.push("commit".to_string());
            parts.push("-m".to_string());
            parts.push("ok".to_string());
            let cmd = parts.join(" ");
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            prop_assert!(CONFIG_OVERRIDE_BYPASS_RULE.evaluate(&facts, &input).is_none());
        }
    }

    // The static rule slice only uses Deny / Ask, so the Monitor and
    // Allow arms in `evaluate()` are otherwise unreachable. Synthetic specs
    // exercise them without affecting any production behavior.
    static MONITOR_FORCE_PUSH_SPEC: RuleSpec = RuleSpec {
        id: "test.git.monitor",
        severity: Severity::Low,
        decision_kind: DecisionKind::Monitor,
        hard_deny: false,
        matcher: super::push::matches_force_push,
        problem: "synthetic monitor spec",
        alternatives: &[],
    };
    static ALLOW_FORCE_PUSH_SPEC: RuleSpec = RuleSpec {
        id: "test.git.allow",
        severity: Severity::Low,
        decision_kind: DecisionKind::Allow,
        hard_deny: false,
        matcher: super::push::matches_force_push,
        problem: "synthetic allow spec",
        alternatives: &[],
    };

    #[test]
    fn evaluate_emits_monitor_when_decision_kind_is_monitor() {
        let rule = GitRule {
            spec: &MONITOR_FORCE_PUSH_SPEC,
        };
        let input = bash("git push --force origin main");
        let facts = crate::facts::extract(&input);
        match rule.evaluate(&facts, &input) {
            Some(Decision::Monitor { rule_id }) => assert_eq!(rule_id, "test.git.monitor"),
            other => panic!("expected Monitor, got {other:?}"),
        }
    }

    #[test]
    fn evaluate_returns_none_when_decision_kind_is_allow() {
        let rule = GitRule {
            spec: &ALLOW_FORCE_PUSH_SPEC,
        };
        let input = bash("git push --force origin main");
        let facts = crate::facts::extract(&input);
        assert!(rule.evaluate(&facts, &input).is_none());
    }

    #[test]
    fn empty_words_after_the_subcommand() {
        // The value of `-e` is empty; `-x` still counts.
        assert_decision(&CLEAN_FDX_RULE, "git clean -fd -e '' -x", DecisionKind::Ask);
        // An unquoted empty variable is no word in bash.
        for (rule, cmd) in [
            (&REMOTE_SET_URL_RULE, "X=; git remote $X set-url origin u"),
            (&REFLOG_EXPIRE_RULE, "X=; git reflog $X delete HEAD@{1}"),
        ] {
            assert_decision(rule, cmd, DecisionKind::Ask);
        }
    }

    #[test]
    fn config_override_bypass_catches_persistent_git_config() {
        for cmd in [
            "git config core.hooksPath /dev/null",
            "git config --global core.hooksPath .nohooks",
            "git config core.hooksPath ''",
            "git config --default '' core.hooksPath .nohooks",
            "git config '' core.hooksPath .nohooks",
            "git config set core.hooksPath /dev/null",
            "git config commit.gpgsign false",
        ] {
            assert_decision(&CONFIG_OVERRIDE_BYPASS_RULE, cmd, DecisionKind::Deny);
        }
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git config --unset core.hooksPath",
        );
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git config commit.gpgsign true",
        );
        assert_allow(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "git config --get core.hooksPath",
        );
    }

    #[test]
    fn config_exec_command_asks_for_shell_running_keys() {
        for cmd in [
            "git -c core.sshCommand='ssh -i k' fetch",
            "git -c core.pager=less log",
            "git -c alias.x='!echo hi' x",
            "git config alias.x '!echo hi'",
            "git config core.sshCommand 'ssh -v'",
            "git config --global credential.helper store",
            "git --config-env=core.sshCommand=CMD fetch",
            "git --config-env=alias.x=CMD x",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=less git log",
        ] {
            assert_decision(&CONFIG_EXEC_COMMAND_RULE, cmd, DecisionKind::Ask);
        }
        assert_allow(&CONFIG_EXEC_COMMAND_RULE, "git config alias.st status");
        assert_allow(&CONFIG_EXEC_COMMAND_RULE, "git config user.name x");
        assert_allow(&CONFIG_EXEC_COMMAND_RULE, "git log");
    }

    #[test]
    fn config_overrides_skip_dangling_dash_c_with_no_value() {
        // `git -c` with no following value would normally be rejected
        // by git itself, but the override iterator's loop must still
        // terminate cleanly when `iter.next()` returns None.
        let input = bash("git -c commit");
        let facts = crate::facts::extract(&input);
        // CONFIG_OVERRIDE_BYPASS_RULE inspects the override list; just
        // confirming evaluate doesn't panic exercises the dangling `-c`
        // arm of `facts::git::config_assignments`.
        let _ = CONFIG_OVERRIDE_BYPASS_RULE.evaluate(&facts, &input);
    }

    // --- force-push +refspec extension ----------------------------------

    #[test]
    fn force_push_denies_plus_refspec() {
        for cmd in [
            "git push origin +main:main",
            "git push origin +main",
            "git push origin +refs/heads/foo:refs/heads/foo",
            "git push o +a:b +c:d",
        ] {
            assert_decision(&FORCE_PUSH_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn force_push_plus_refspec_via_sudo() {
        assert_decision(
            &FORCE_PUSH_RULE,
            "sudo git push origin +main:main",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn force_push_does_not_fire_on_bare_plus() {
        // A bare `+` is not a refspec; only `+name` matters.
        assert_allow(&FORCE_PUSH_RULE, "git push origin +");
    }

    // --- push-mirror ----------------------------------------------------

    #[test]
    fn push_mirror_asks_long_flag() {
        assert_decision(&PUSH_MIRROR_RULE, "git push --mirror", DecisionKind::Ask);
        assert_decision(
            &PUSH_MIRROR_RULE,
            "git push --mirror origin",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn push_mirror_allows_safe_push() {
        assert_allow(&PUSH_MIRROR_RULE, "git push origin main");
        assert_allow(&PUSH_MIRROR_RULE, "git push --tags origin");
    }

    #[test]
    fn push_mirror_via_sudo() {
        assert_decision(
            &PUSH_MIRROR_RULE,
            "sudo git push --mirror origin",
            DecisionKind::Ask,
        );
    }

    // --- push-delete-remote ---------------------------------------------

    #[test]
    fn push_delete_asks_long_flag() {
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "git push --delete origin foo",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn push_delete_asks_prune() {
        for cmd in [
            "git push --prune origin",
            "git push origin --prune",
            "git push --prune origin 'refs/heads/*:refs/heads/*'",
        ] {
            assert_decision(&PUSH_DELETE_REMOTE_RULE, cmd, DecisionKind::Ask);
        }
        assert_allow(&PUSH_DELETE_REMOTE_RULE, "git fetch --prune");
    }

    #[test]
    fn push_delete_asks_short_flag() {
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "git push -d origin foo",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn push_delete_asks_colon_refspec() {
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "git push origin :foo",
            DecisionKind::Ask,
        );
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "git push origin :refs/heads/foo",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn push_delete_allows_normal_push() {
        assert_allow(&PUSH_DELETE_REMOTE_RULE, "git push origin main");
        assert_allow(&PUSH_DELETE_REMOTE_RULE, "git push origin main:main");
    }

    // --- force-if-includes ----------------------------------------------

    #[test]
    fn force_if_includes_asks_long_flag() {
        assert_decision(
            &FORCE_IF_INCLUDES_RULE,
            "git push --force-if-includes",
            DecisionKind::Ask,
        );
        assert_decision(
            &FORCE_IF_INCLUDES_RULE,
            "git push --force-if-includes origin main",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn force_if_includes_does_not_fire_for_lease_or_force() {
        assert_allow(
            &FORCE_IF_INCLUDES_RULE,
            "git push --force-with-lease origin main",
        );
        assert_allow(&FORCE_IF_INCLUDES_RULE, "git push --force origin main");
        assert_allow(&FORCE_IF_INCLUDES_RULE, "git push origin main");
    }

    // --- update-ref-delete ----------------------------------------------

    #[test]
    fn update_ref_delete_asks_dash_d() {
        assert_decision(
            &UPDATE_REF_DELETE_RULE,
            "git update-ref -d refs/heads/foo",
            DecisionKind::Ask,
        );
        assert_decision(
            &UPDATE_REF_DELETE_RULE,
            "git update-ref --delete refs/heads/foo",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn update_ref_delete_allows_create_or_update() {
        assert_allow(
            &UPDATE_REF_DELETE_RULE,
            "git update-ref refs/heads/foo HEAD",
        );
    }

    // --- reflog-expire --------------------------------------------------

    #[test]
    fn reflog_expire_asks_expire_now() {
        for cmd in [
            "git reflog expire --expire=now --all",
            "git reflog expire --expire=0 --all",
            "git reflog expire --expire-unreachable=now --all",
            "git reflog expire --expire=all --all",
            "git reflog expire --expire now --all",
            "git reflog expire --expire=NOW --all",
            "git reflog expire --all --expire-unreachable 0",
            "git reflog expire --expire never --expire-unreachable all",
        ] {
            assert_decision(&REFLOG_EXPIRE_RULE, cmd, DecisionKind::Ask);
        }
    }

    #[test]
    fn reflog_expire_asks_delete_subcommand() {
        assert_decision(
            &REFLOG_EXPIRE_RULE,
            "git reflog delete HEAD@{0}",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn reflog_expire_allows_read_only_ops() {
        assert_allow(&REFLOG_EXPIRE_RULE, "git reflog show --all");
        assert_allow(&REFLOG_EXPIRE_RULE, "git reflog");
        assert_allow(
            &REFLOG_EXPIRE_RULE,
            "git reflog expire --expire=2.weeks.ago",
        );
        assert_allow(&REFLOG_EXPIRE_RULE, "git reflog expire --expire never now");
        assert_allow(&REFLOG_EXPIRE_RULE, "git reflog expire --expire");
    }

    // --- gc-prune-now ---------------------------------------------------

    #[test]
    fn gc_prune_now_asks() {
        assert_decision(&GC_PRUNE_NOW_RULE, "git gc --prune=now", DecisionKind::Ask);
        assert_decision(&GC_PRUNE_NOW_RULE, "git gc --prune=all", DecisionKind::Ask);
        assert_decision(&GC_PRUNE_NOW_RULE, "git gc --prune=NOW", DecisionKind::Ask);
        assert_decision(
            &GC_PRUNE_NOW_RULE,
            "git gc --aggressive --prune=now",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn gc_prune_now_allows_safe_gc() {
        assert_allow(&GC_PRUNE_NOW_RULE, "git gc");
        assert_allow(&GC_PRUNE_NOW_RULE, "git gc --auto");
        assert_allow(&GC_PRUNE_NOW_RULE, "git gc --prune=2.weeks.ago");
    }

    // --- abbreviated long options ----------------------------------------

    #[test]
    fn abbreviated_long_options_match_the_full_name() {
        for (rule, cmd, want) in [
            (
                &NO_VERIFY_RULE,
                "git commit --no-veri -m x",
                DecisionKind::Deny,
            ),
            (
                &NO_VERIFY_RULE,
                "git commit --no-verif -m x",
                DecisionKind::Deny,
            ),
            (
                &NO_VERIFY_RULE,
                "git rebase --no-veri main",
                DecisionKind::Deny,
            ),
            (
                &NO_VERIFY_RULE,
                "git push --no-veri origin main",
                DecisionKind::Deny,
            ),
            (
                &NO_GPG_SIGN_RULE,
                "git commit --no-gpg-sig -m x",
                DecisionKind::Deny,
            ),
            (
                &FORCE_PUSH_RULE,
                "git push --forc origin main",
                DecisionKind::Deny,
            ),
            (
                &FORCE_PUSH_WITH_LEASE_RULE,
                "git push --force-w",
                DecisionKind::Ask,
            ),
            (
                &FORCE_PUSH_WITH_LEASE_RULE,
                "git push --force-with-leas=main:abc",
                DecisionKind::Ask,
            ),
            (
                &FORCE_IF_INCLUDES_RULE,
                "git push --force-i",
                DecisionKind::Ask,
            ),
            (&PUSH_MIRROR_RULE, "git push --mirro", DecisionKind::Ask),
            (
                &PUSH_DELETE_REMOTE_RULE,
                "git push --delet origin main",
                DecisionKind::Ask,
            ),
            (
                &PUSH_DELETE_REMOTE_RULE,
                "git push --prun origin",
                DecisionKind::Ask,
            ),
            (
                &RESET_HARD_RULE,
                "git reset --har HEAD~3",
                DecisionKind::Ask,
            ),
            (&CLEAN_FDX_RULE, "git clean --forc -dx", DecisionKind::Ask),
            (
                &BRANCH_DELETE_FORCE_RULE,
                "git branch --delet --forc x",
                DecisionKind::Ask,
            ),
            (
                &REFLOG_EXPIRE_RULE,
                "git reflog expire --expir=now --all",
                DecisionKind::Ask,
            ),
            (
                &REFLOG_EXPIRE_RULE,
                "git reflog expire --expire-un=now --all",
                DecisionKind::Ask,
            ),
            (&GC_PRUNE_NOW_RULE, "git gc --prun=now", DecisionKind::Ask),
        ] {
            assert_decision(rule, cmd, want);
        }
    }

    #[test]
    fn abbreviation_matching_leaves_other_options_alone() {
        for (rule, cmd) in [
            (&NO_VERIFY_RULE, "git merge --no-verify-signatures topic"),
            (&NO_VERIFY_RULE, "git commit --no-verbose -m x"),
            (&NO_VERIFY_RULE, "git commit --verify -m x"),
            (&NO_VERIFY_RULE, "git commit -m x -- file"),
            (&NO_GPG_SIGN_RULE, "git commit --gpg-sign -m x"),
            (&FORCE_PUSH_RULE, "git push --no-force origin main"),
            (&FORCE_PUSH_RULE, "git push --follow-tags origin main"),
            (&FORCE_PUSH_RULE, "git push -- origin main"),
            (&FORCE_PUSH_RULE, "git push --force-w origin main"),
            (
                &FORCE_PUSH_WITH_LEASE_RULE,
                "git push --no-force-with-lease",
            ),
            (&PUSH_DELETE_REMOTE_RULE, "git push --dry-run origin main"),
            (&PUSH_DELETE_REMOTE_RULE, "git push --progress origin main"),
            (&RESET_HARD_RULE, "git reset -- file"),
            (&GC_PRUNE_NOW_RULE, "git gc --no-prune"),
        ] {
            assert_allow(rule, cmd);
        }
    }

    // --- env-credential-hijack ------------------------------------------

    #[test]
    fn env_credential_hijack_denies_ssh_command_on_push() {
        assert_decision(
            &ENV_CREDENTIAL_HIJACK_RULE,
            "GIT_SSH_COMMAND='ssh -i /tmp/k' git push origin main",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_credential_hijack_denies_askpass_on_fetch() {
        assert_decision(
            &ENV_CREDENTIAL_HIJACK_RULE,
            "GIT_ASKPASS=/tmp/x git fetch origin",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_credential_hijack_denies_on_clone_and_ls_remote() {
        assert_decision(
            &ENV_CREDENTIAL_HIJACK_RULE,
            "GIT_SSH_COMMAND=x git clone git@example.com:foo/bar.git",
            DecisionKind::Deny,
        );
        assert_decision(
            &ENV_CREDENTIAL_HIJACK_RULE,
            "GIT_SSH=x git ls-remote origin",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_credential_hijack_silent_outside_network_scope() {
        // `git status` is not a network op; the env var should not fire.
        assert_allow(&ENV_CREDENTIAL_HIJACK_RULE, "GIT_SSH_COMMAND=x git status");
        assert_allow(&ENV_CREDENTIAL_HIJACK_RULE, "git push origin main");
    }

    // --- env-path-redirect ----------------------------------------------

    #[test]
    fn env_path_redirect_denies_git_dir() {
        assert_decision(
            &ENV_PATH_REDIRECT_RULE,
            "GIT_DIR=/tmp/x git log",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_path_redirect_denies_config_overrides() {
        for cmd in [
            "GIT_CONFIG=/tmp/c git commit -m foo",
            "GIT_CONFIG_GLOBAL=/tmp/c git commit -m foo",
            "GIT_CONFIG_SYSTEM=/tmp/c git push",
            "GIT_WORK_TREE=/tmp/w git status",
            "GIT_OBJECT_DIRECTORY=/tmp/o git fsck",
            "GIT_INDEX_FILE=/tmp/i git diff",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES=/tmp/a git log",
        ] {
            assert_decision(&ENV_PATH_REDIRECT_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn env_path_redirect_denies_unreadable_config_injection() {
        for cmd in [
            "GIT_CONFIG_PARAMETERS=\"'core.hooksPath'='/dev/null'\" git commit -m x",
            "GIT_CONFIG_COUNT=1 git commit -m x",
        ] {
            assert_decision(&ENV_PATH_REDIRECT_RULE, cmd, DecisionKind::Deny);
        }
        assert_allow(&ENV_PATH_REDIRECT_RULE, "GIT_CONFIG_COUNT=0 git log");
        assert_allow(&ENV_PATH_REDIRECT_RULE, "GIT_CONFIG_COUNT=1 ls");
    }

    #[test]
    fn env_rules_see_assignments_around_wrappers() {
        for cmd in [
            "env GIT_DIR=/tmp/x git log",
            "sudo GIT_DIR=/tmp/x git log",
            "GIT_DIR=/tmp/x sudo -u root git log",
            "env GIT_DIR=/tmp/x timeout 5 git log",
        ] {
            assert_decision(&ENV_PATH_REDIRECT_RULE, cmd, DecisionKind::Deny);
        }
        assert_decision(
            &ENV_BYPASS_RULE,
            "env HUSKY=0 git commit -m x",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn env_path_redirect_allows_unrelated_env() {
        assert_allow(&ENV_PATH_REDIRECT_RULE, "SOMETHING=1 git log");
        assert_allow(&ENV_PATH_REDIRECT_RULE, "git log");
    }

    #[test]
    fn env_path_redirect_silent_on_non_git_head() {
        // The redirect rule keys off git_subcommand(), so a non-git head
        // (even with the same env var) should not fire.
        assert_allow(&ENV_PATH_REDIRECT_RULE, "GIT_DIR=/tmp/x ls");
    }

    // --- inherited environment (#459) -------------------------------------

    #[test]
    fn exported_variables_reach_git() {
        for cmd in [
            "export HUSKY=0; git commit -m x",
            "HUSKY=0; export HUSKY; git commit -m x",
            "export HUSKY; HUSKY=0; git commit -m x",
            "HUSKY=0 export HUSKY; git commit -m x",
            "export -- HUSKY=0; git commit -m x",
            "command export HUSKY=0 && git commit -m x",
            "declare -x HUSKY=0; git commit -m x",
            "typeset -gx HUSKY=0; git commit -m x",
            "set -a; HUSKY=0; git commit -m x",
            "set -ea; HUSKY=0; git commit -m x",
            "set -o allexport; HUSKY=0; git commit -m x",
            "set -eo pipefail -o allexport; HUSKY=0; git commit -m x",
            "shopt -so allexport; HUSKY=0; git commit -m x",
            "set -a; for HUSKY in 0; do git commit -m x; done",
            "for h in 1 0; do export HUSKY=$h; git commit -m x; done",
            "export HUSKY=0; sudo git commit -m x",
            "export HUSKY=0; git-commit -m x",
            "export HUSKY=0; git -c alias.c=commit c -m x",
            "{ export HUSKY=0; git commit -m x; } | cat",
            // The other names, one of each kind of matcher.
            "export SKIP=lint; git commit -m x",
            "export PRE_COMMIT_ALLOW_NO_CONFIG=1; git commit -m x",
            // Through an enclosing command.
            "export HUSKY=0; bash -c 'git commit -m x'",
            "export HUSKY=0; echo $(git commit -m x)",
            "export HUSKY=0; echo $(git commit -m x | cat)",
            "HUSKY=0 bash -c 'git commit -m x'",
            "env HUSKY=0 xargs git commit -m x",
            "HUSKY=0 bash -c 'sh -c \"git commit -m x\"'",
            "set -a; shopt -qo allexport; HUSKY=0; git commit -m x",
            // An inner shell changes the variable it inherited.
            "export HUSKY=1; bash -c 'HUSKY=0; git commit -m x'",
            "HUSKY=1 bash -c 'HUSKY=0; git commit -m x'",
            "export HUSKY=1; bash -c 'declare HUSKY=0; git commit -m x'",
            "export HUSKY=1; echo $(HUSKY=0; git commit -m x)",
            "export HUSKY=0; echo $(HUSKY=1) $(git commit -m x)",
            "export HUSKY; echo $(HUSKY=0; git commit -m x)",
            "set -a; echo $(HUSKY=0; git commit -m x)",
        ] {
            assert_decision(&ENV_BYPASS_RULE, cmd, DecisionKind::Deny);
        }
    }

    #[test]
    fn variables_that_do_not_reach_git_are_ignored() {
        for cmd in [
            "HUSKY=0; git commit -m x",
            "readonly HUSKY=0; git commit -m x",
            "declare -r HUSKY=0; git commit -m x",
            "export -n HUSKY=0; git commit -m x",
            "export OTHER=1; HUSKY=0; git commit -m x",
            "git commit -m x; export HUSKY=0",
            "HUSKY=0 true; git commit -m x",
            "HUSKY=0 echo $(git commit -m x)",
            "bash -c 'HUSKY=0; git commit -m x'",
            "echo $(HUSKY=0; git commit -m x)",
            "set -a; bash -c 'HUSKY=0; git commit -m x'",
            "export HUSKY; bash -c 'HUSKY=0; git commit -m x'",
            "export HUSKY=1; bash -c 'git commit -m x; HUSKY=0'",
            "set -a; . ./.env; set +a; HUSKY=0; git commit -m x",
            "set -a; set +o allexport; HUSKY=0; git commit -m x",
            "shopt -so allexport; shopt -uo allexport; HUSKY=0; git commit -m x",
            "shopt -s extglob; HUSKY=0; git commit -m x",
            "set x -a; HUSKY=0; git commit -m x",
            "set -o pipefail; HUSKY=0; git commit -m x",
            // The assignment nearest to git wins.
            "export HUSKY=0; export HUSKY=1; git commit -m x",
            "export HUSKY=0; HUSKY=1 git commit -m x",
            "export HUSKY=0; env HUSKY=1 git commit -m x",
            "export HUSKY=0; HUSKY=1 bash -c 'git commit -m x'",
            "export HUSKY=0; bash -c 'export HUSKY=1; git commit -m x'",
        ] {
            assert_allow(&ENV_BYPASS_RULE, cmd);
        }
    }

    #[test]
    fn exported_config_reaches_every_reader() {
        let config = |key: &str, value: &str| {
            format!("export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0={key} GIT_CONFIG_VALUE_0={value}; ")
        };
        let hooks_path = config("core.hooksPath", "/dev/null") + "git commit -m x";
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            &hooks_path,
            DecisionKind::Deny,
        );
        assert_allow(&ENV_PATH_REDIRECT_RULE, &hooks_path);
        let signed = config("commit.gpgsign", "true") + "git commit -m x";
        assert_allow(&CONFIG_OVERRIDE_BYPASS_RULE, &signed);
        assert_decision(
            &CONFIG_EXEC_COMMAND_RULE,
            &(config("core.sshCommand", "evil") + "git fetch"),
            DecisionKind::Ask,
        );
        assert_decision(
            &FORCE_PUSH_RULE,
            &(config("alias.p", "'push -f'") + "git p"),
            DecisionKind::Deny,
        );
        // Which of the two values git sees is not known.
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "for v in false true; do export GIT_CONFIG_KEY_0=commit.gpgsign \
             GIT_CONFIG_VALUE_0=$v; git commit; done",
            DecisionKind::Deny,
        );
        assert_decision(
            &CONFIG_OVERRIDE_BYPASS_RULE,
            "export GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=true; \
             bash -c 'GIT_CONFIG_VALUE_0=false; git commit'",
            DecisionKind::Deny,
        );
        assert_decision(
            &ENV_PATH_REDIRECT_RULE,
            "export GIT_CONFIG_COUNT=1; git log",
            DecisionKind::Deny,
        );
    }

    #[test]
    fn exported_transport_and_paths_reach_git() {
        for sub in [
            "fetch",
            "submodule update",
            "archive --remote=x HEAD",
            "fetch-pack x",
            "send-pack x",
        ] {
            for set in ["GIT_SSH_COMMAND=evil ", "export GIT_SSH_COMMAND=evil; "] {
                let cmd = format!("{set}git {sub}");
                assert_decision(&ENV_CREDENTIAL_HIJACK_RULE, &cmd, DecisionKind::Deny);
            }
        }
        for name in ["GIT_DIR", "GIT_COMMON_DIR"] {
            for set in [format!("{name}=/tmp/x "), format!("export {name}=/tmp/x; ")] {
                let cmd = format!("{set}git log");
                assert_decision(&ENV_PATH_REDIRECT_RULE, &cmd, DecisionKind::Deny);
            }
        }
    }

    #[test]
    fn every_watched_variable_is_inherited() {
        for (name, _) in [
            bypass::ENV_BYPASS_KEYS,
            env_redirect::CREDENTIAL_HIJACK_KEYS,
            env_redirect::PATH_REDIRECT_KEYS,
        ]
        .concat()
        {
            assert!(crate::facts::git::reads_variable(name), "{name}");
        }
    }

    // --- aliases, config keys and lower-level commands (#457) -------------

    #[test]
    fn aliases_are_judged_by_the_command_they_run() {
        for cmd in [
            "git -c alias.p='push --force' p origin main",
            "git -c alias.P='push --force' p",
            "git -c alias.p.command='push --force' p",
            "git -c alias.p=\"'pu'sh \\\"--for\\\"ce\" p",
            "git -c alias.p=push p --force",
            "git -c alias.p='-c a.b=c push -f' p",
            "git -c alias.a=b -c alias.b='push -f' a",
            "git -c alias.p=status -c alias.p='push -f' p",
            "sudo git -c alias.p='push -f' p",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.p GIT_CONFIG_VALUE_0='push -f' git p",
            "F='push -f'; git -c alias.p=\"$F\" p",
            "bash -c \"git -c alias.p='push -f' p\"",
            // Stored aliases, when defined and when used.
            "git config alias.p 'push --force' && git p",
            "git config --global alias.p 'push --force'",
            "git clone -c alias.p='push --force' URL",
            "git config alias.p push && git p --force",
            "git config alias.p push; (git p --force); git config alias.p status",
            "f() { git p --force; }; git config alias.p push; f",
            "git config alias.p push; bash -c 'git p --force'",
            // git prefers the builtin, and ptuf cannot tell which definition
            // is in effect.
            "git -c alias.p='push --force' -c alias.push=status p",
            "git config alias.p push; git config --file /tmp/x alias.p status; git p --force",
            "git-config alias.p push; git p --force",
            "git -c alias.x='config alias.p push' x; git p --force",
        ] {
            assert_decision(&FORCE_PUSH_RULE, cmd, DecisionKind::Deny);
        }
        assert_decision(
            &RESET_HARD_RULE,
            "git -c alias.r='reset --hard' r",
            DecisionKind::Ask,
        );
        assert_decision(
            &NO_VERIFY_RULE,
            "git -c alias.c='commit --no-verify' c -m x",
            DecisionKind::Deny,
        );
        assert_decision(
            &ENV_BYPASS_RULE,
            "HUSKY=0 git -c alias.c=commit c -m x",
            DecisionKind::Deny,
        );
        for cmd in [
            "git -c alias.p='push --force' status",
            "git -c alias.p='push --force \"' p",
            "git -c alias.p='push --force \\' p",
            "git -c alias.a=b -c alias.b=a a",
            "git -c alias.log='log --oneline' log",
            "git config alias.st status && git st",
            "git config --unset alias.p",
            "git p --force",
        ] {
            assert_allow(&FORCE_PUSH_RULE, cmd);
        }
    }

    #[test]
    fn aliases_that_are_not_followed_to_the_end_ask() {
        // `core.engine.dynamic-eval` asks for a command named `$`.
        let asks = |cmd: &str| {
            let bash = crate::facts::shell::parse(cmd);
            bash.commands().iter().any(|argv| argv.head == "$")
        };
        let chain = |n: usize| {
            use std::fmt::Write as _;
            let mut cmd = String::from("git");
            for i in 0..n {
                write!(cmd, " -c alias.a{i}=a{}", i + 1).expect("write");
            }
            cmd + " a0"
        };
        assert!(asks(
            "git config alias.c config; git c alias.d config; git d alias.e config; \
             git e alias.f config; git f alias.p push; git p --force"
        ));
        assert!(!asks(
            "git config alias.c config; git c alias.p push; git p"
        ));
        assert!(!asks(&chain(16)));
        assert!(asks(&chain(17)));
        let long = format!("git config alias.p 'log {}'", "x".repeat(20_000));
        assert!(!asks(&format!("{long}; git p")));
        assert!(asks(&format!("{long}{}", "; git p".repeat(2_000))));
    }

    #[test]
    fn dashed_program_names_are_git_subcommands() {
        for cmd in [
            "git-push --force origin main",
            "/usr/lib/git-core/git-push --force origin main",
            "sudo git-push -f",
            "$(git --exec-path)/git-push -f",
            "git-send-pack --force origin main",
            "git send-pack --force origin main",
            "git send-pack origin +main:main",
            "git http-push --force URL main",
            "bash -c 'bash -c \"git-push -f\"'",
        ] {
            assert_decision(&FORCE_PUSH_RULE, cmd, DecisionKind::Deny);
        }
        for cmd in [
            "git-push origin main",
            "git- push -f",
            "git--x push -f",
            "my-git-push -f",
        ] {
            assert_allow(&FORCE_PUSH_RULE, cmd);
        }
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "echo +main:main | git send-pack --stdin origin",
            DecisionKind::Ask,
        );
        for (cmd, want) in [
            ("git http-push -D URL old", DecisionKind::Ask),
            ("git push -D URL old", DecisionKind::Allow),
            ("git http-push URL main", DecisionKind::Allow),
            ("git send-pack origin main", DecisionKind::Allow),
        ] {
            assert_decision(&PUSH_DELETE_REMOTE_RULE, cmd, want);
        }
        assert_decision(
            &PUSH_MIRROR_RULE,
            "git send-pack --mirror o",
            DecisionKind::Ask,
        );
    }

    #[test]
    fn push_rules_read_remote_config() {
        for cmd in [
            "git -c remote.origin.push=+main:main push origin",
            "git config remote.origin.push +main:main",
            "git config --add remote.a.b.push '+refs/heads/*:refs/heads/*'",
            "git -c remote.origin.push=$SPEC push",
            "git --config-env=remote.origin.push=V push",
        ] {
            assert_decision(&FORCE_PUSH_RULE, cmd, DecisionKind::Deny);
        }
        for cmd in [
            "git config remote.origin.push HEAD:refs/for/main",
            "git config remote.origin.push \"HEAD:refs/for/$BRANCH\"",
            "git config remote.origin.push +",
            "git config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*'",
        ] {
            assert_allow(&FORCE_PUSH_RULE, cmd);
        }
        assert_decision(
            &PUSH_DELETE_REMOTE_RULE,
            "git -c remote.origin.push=:old push origin",
            DecisionKind::Ask,
        );
        for cmd in [
            "git -c remote.origin.mirror=true push origin",
            "git -c remote.origin.mirror push origin",
            "git -c remote.origin.mirror=2 push origin",
            "git config remote.origin.mirror yes",
            "git remote add --mirror=push o URL",
            "git remote add --mirror o URL",
        ] {
            assert_decision(&PUSH_MIRROR_RULE, cmd, DecisionKind::Ask);
        }
        for cmd in [
            "git config remote.origin.mirror false",
            "git remote add --mirror=fetch o URL",
            "git remote add o URL",
            "git clone --mirror URL",
            "git -c remote.origin.mirror=0x0 push",
        ] {
            assert_allow(&PUSH_MIRROR_RULE, cmd);
        }
    }

    #[test]
    fn remote_set_url_reads_config_keys() {
        for cmd in [
            "git config remote.origin.url URL",
            "git -c remote.origin.pushurl=URL push origin",
            "git config url.https://evil/.insteadOf https://github.com/",
            "git -c url.https://evil/.pushInsteadOf=https://github.com/ push",
            "git config branch.main.remote evil",
            "git config branch.main.pushRemote evil",
            "git config remote.pushDefault evil",
        ] {
            assert_decision(&REMOTE_SET_URL_RULE, cmd, DecisionKind::Ask);
        }
        for cmd in [
            "git config remote.origin.url",
            "git config --unset remote.origin.url",
            "git config branch.main.remote origin",
            "git config branch.topic.remote .",
            "git config branch.main.merge refs/heads/main",
        ] {
            assert_allow(&REMOTE_SET_URL_RULE, cmd);
        }
    }

    #[test]
    fn config_bypass_covers_includes_clone_fsck_and_integer_booleans() {
        for cmd in [
            "git -c include.path=FILE commit -m x",
            "git -c include.path=FILE status",
            "git config includeIf.gitdir:~/w/.path FILE",
            "git clone -c core.hooksPath=/dev/null URL",
            "git clone --config core.hooksPath=/dev/null URL",
            "git clone --conf=core.hooksPath=/dev/null URL",
            "git clone -ccore.hooksPath=/dev/null URL",
            "git clone -qc core.hooksPath=/dev/null URL",
            "git clone --template -- -c core.hooksPath=/dev/null URL",
            "git clone --template -o -c core.hooksPath=/dev/null URL",
            "git -c fetch.fsck.missingEmail=ignore remote update",
            "git -c fetch.fsckObjects=false clone URL",
            "git clone --depth 1 -b main -c core.hooksPath=/dev/null URL",
            "git -c commit.gpgsign=0x0 commit",
            "git -c commit.gpgsign=-0 commit",
            "git -c commit.gpgsign=0k commit",
            "git -c commit.gpgsign= commit",
            "git -c fetch.fsck.missingEmail=ignore fetch",
            "git config receive.fsck.missingEmail WARN",
            "git config fetch.fsck.skipList FILE",
            "git config branch.main.mergeOptions --no-verify-signatures",
            "git config branch.main.mergeOptions '--no-verify-signatures --no-verify'",
        ] {
            assert_decision(&CONFIG_OVERRIDE_BYPASS_RULE, cmd, DecisionKind::Deny);
        }
        for cmd in [
            "git -c core.hooksPath=/dev/null clone URL",
            "git clone -b core.hooksPath=/dev/null URL",
            "git clone -c core.autocrlf=input URL",
            "git config include.path",
            "git -c commit.gpgsign=0x1 commit",
            "git -c commit.gpgsign=10 commit",
            "git -c commit.gpgsign=k commit",
            "git -c commit.gpgsign commit",
            "git config fetch.fsck.missingEmail error",
            "git config branch.main.mergeOptions --no-ff",
            "git config branch.main.mergeOptions --no-verify",
        ] {
            assert_allow(&CONFIG_OVERRIDE_BYPASS_RULE, cmd);
        }
    }

    #[test]
    fn merge_options_config_counts_like_the_option() {
        for cmd in [
            "git -c branch.main.mergeOptions='--no-ff --no-verify' merge x",
            "git config branch.main.mergeOptions --no-verify",
            "git config branch.main.mergeOptions '\"--no-verify\"'",
            "git config branch.main.mergeOptions '--no-verify-signatures --no-verify'",
        ] {
            assert_decision(&NO_VERIFY_RULE, cmd, DecisionKind::Deny);
        }
        assert_decision(
            &NO_GPG_SIGN_RULE,
            "git config branch.main.mergeOptions --no-gpg-sign",
            DecisionKind::Deny,
        );
        for rule in [&NO_VERIFY_RULE, &NO_GPG_SIGN_RULE] {
            assert_allow(rule, "git config branch.main.mergeOptions --no-ff");
        }
    }

    #[test]
    fn stored_worktree_redirects_git() {
        assert_decision(
            &ENV_PATH_REDIRECT_RULE,
            "git config core.worktree ../other",
            DecisionKind::Deny,
        );
        assert_allow(
            &ENV_PATH_REDIRECT_RULE,
            "git -c core.worktree=../other status",
        );
        assert_allow(&ENV_PATH_REDIRECT_RULE, "git config core.autocrlf input");
    }

    #[test]
    fn expiry_dates_close_to_now_ask() {
        for date in [
            "0",
            "90",
            "1.second.ago",
            "59.minutes.ago",
            "0.days.ago",
            "100.years.ago",
            "999999999999.days.ago",
            "51.years.ago",
            "1.day.ago.now",
            "ago",
            "tomorrow",
            "ALL",
            "$D",
        ] {
            for (rule, cmd) in [
                (&GC_PRUNE_NOW_RULE, format!("git gc --prune={date}")),
                (&GC_PRUNE_NOW_RULE, format!("git prune --expire={date}")),
                (
                    &GC_PRUNE_NOW_RULE,
                    format!("git -c gc.pruneExpire={date} gc"),
                ),
                (
                    &REFLOG_EXPIRE_RULE,
                    format!("git reflog expire --expire={date} --all"),
                ),
                (
                    &REFLOG_EXPIRE_RULE,
                    format!("git config gc.reflogExpire {date}"),
                ),
            ] {
                assert_decision(rule, &cmd, DecisionKind::Ask);
            }
        }
        for date in [
            "never",
            "false",
            "1.day",
            "1.day.ago",
            "2.Weeks.ago",
            "6.months.ago",
            "50.years.ago",
        ] {
            for (rule, cmd) in [
                (&GC_PRUNE_NOW_RULE, format!("git gc --prune={date}")),
                (&GC_PRUNE_NOW_RULE, format!("git prune --expire {date}")),
                (
                    &GC_PRUNE_NOW_RULE,
                    format!("git config gc.pruneExpire {date}"),
                ),
                (
                    &REFLOG_EXPIRE_RULE,
                    format!("git reflog expire --expire={date} --all"),
                ),
                (
                    &REFLOG_EXPIRE_RULE,
                    format!("git -c gc.reflogExpire={date} gc"),
                ),
            ] {
                assert_allow(rule, &cmd);
            }
        }
        for cmd in [
            "git config gc.reflogExpireUnreachable now",
            "git reflog drop --all",
            "git config gc.refs/stash.reflogExpire now",
            "git config gc.refs/stash.reflogExpireUnreachable now",
        ] {
            assert_decision(&REFLOG_EXPIRE_RULE, cmd, DecisionKind::Ask);
        }
    }

    #[test]
    fn prune_asks_unless_dry_run_or_dated() {
        for cmd in [
            "git prune",
            "git prune -v",
            "git prune --expire now",
            "git prune --expire -n",
            "git prune -n --no-dry-run",
            "git prune --expire=2.weeks.ago --expire=now",
            "git repack -ad --cruft --cruft-expiration=now",
            "git repack -Ad --unpack-unreachable now",
        ] {
            assert_decision(&GC_PRUNE_NOW_RULE, cmd, DecisionKind::Ask);
        }
        for cmd in [
            "git prune -n",
            "git prune -vn",
            "git prune --dry-run",
            "git remote prune origin",
            "git worktree prune",
            "git repack -ad --cruft --cruft-expiration=2.weeks.ago",
            "git gc --prune",
        ] {
            assert_allow(&GC_PRUNE_NOW_RULE, cmd);
        }
    }

    #[test]
    fn update_ref_stdin_asks() {
        assert_decision(
            &UPDATE_REF_DELETE_RULE,
            "echo 'delete refs/heads/x' | git update-ref --stdin",
            DecisionKind::Ask,
        );
    }
}
