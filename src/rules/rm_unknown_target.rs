//! `core.filesystem.rm-unknown-target` — Ask before a recursive deletion
//! whose target is only known at run time and may be a path that
//! `core.filesystem.destructive-rm` protects: the output of a command
//! (`rm -rf "$(cat list)"`, `… | xargs rm -rf`), or a variable that, when
//! unset, leaves the root directory (`rm -rf "$DIR"/*`). Apart from that
//! rule because that one cannot be allowlisted.

use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::facts::output::{NAME, UNKNOWN, readings};
use crate::facts::shell::var_refs;
use crate::hook_input::HookInput;
use crate::reason;

use super::ConfigRule;
use super::destructive_rm::{
    deletes_tree, expansion_candidates, first_segment_has_glob, is_destructive_literal,
    normalize_rm_target,
};

pub(crate) struct RmUnknownTarget;

const RULE_ID: &str = "core.filesystem.rm-unknown-target";

/// Variables a shell always sets.
const ALWAYS_SET: &[&str] = &["HOME", "PWD", "OLDPWD"];

impl ConfigRule for RmUnknownTarget {
    fn id(&self) -> &str {
        RULE_ID
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Ask
    }

    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "`${DIR:?}` is shell syntax"
    )]
    fn evaluate(&self, facts: &Facts, _input: &HookInput) -> Option<Decision> {
        let bash = facts.bash.as_ref()?;
        let commands = bash.commands();
        if !commands
            .iter()
            .any(|argv| deletes_tree(argv, may_be_protected))
        {
            return None;
        }
        Some(Decision::Ask {
            rule_id: RULE_ID.into(),
            reason: reason::build(
                RULE_ID,
                "The command recursively deletes a path that is only known at run \
                 time: the output of another command, or a variable that leaves `/` \
                 when it is not set. It may be a system, home, or root path.",
                &[
                    "Run the inner command first, then delete the paths it prints by name.",
                    "Write `${DIR:?}` instead of `$DIR`, so that an unset variable stops the command.",
                    "Ask the user to confirm which paths are deleted.",
                ],
            ),
        })
    }
}

fn may_be_protected(arg: &str) -> bool {
    readings(arg)
        .iter()
        .any(|word| unset_variable_leaves_root(word) || may_print_protected(word))
}

/// Whether what a command prints into `word` may make it a protected path.
fn may_print_protected(word: &str) -> bool {
    expansion_candidates(word).iter().any(|path| {
        let Some(at) = path.find([NAME, UNKNOWN]) else {
            return false;
        };
        let before = &path[..at];
        // `$(cat f)`, `/$(cat f)`, `/us$(cat f)`: it picks the first segment.
        if path[at..].starts_with(UNKNOWN) && !before.trim_start_matches('/').contains('/') {
            return before.is_empty() || before.starts_with('/');
        }
        // `~/$(cat f)`, `/$(ls)`: nothing printed leaves the directory, and
        // one of its entries is as bad.
        !before.is_empty() && is_destructive_literal(&path.replace([NAME, UNKNOWN], ""))
    })
}

/// Whether `word` is `/` or a glob over its entries once its one variable
/// expands to nothing. With more variables, all of them have to be unset.
fn unset_variable_leaves_root(word: &str) -> bool {
    let mut refs = var_refs(word).filter(|(_, name)| !name.is_empty());
    let (Some((span, name)), None) = (refs.next(), refs.next()) else {
        return false;
    };
    let rest = normalize_rm_target(&format!("{}{}", &word[..span.start], &word[span.end..]));
    !ALWAYS_SET.contains(&name) && (rest == "/" || first_segment_has_glob(&rest))
}

#[cfg(test)]
mod tests {
    use super::super::destructive_rm::DestructiveRm;
    use super::*;

    /// The stricter decision of this rule and `destructive-rm`.
    fn decide(cmd: &str) -> DecisionKind {
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        };
        let facts = crate::facts::extract(&input);
        [
            DestructiveRm.evaluate(&facts, &input),
            RmUnknownTarget.evaluate(&facts, &input),
        ]
        .iter()
        .flatten()
        .map(Decision::kind)
        .max()
        .unwrap_or(DecisionKind::Allow)
    }

    fn assert_all(expected: DecisionKind, commands: &[&str]) {
        for cmd in commands {
            assert_eq!(decide(cmd), expected, "{cmd}");
        }
    }

    #[test]
    fn metadata_is_stable() {
        let r = RmUnknownTarget;
        assert_eq!(r.id(), RULE_ID);
        assert_eq!(r.severity(), Severity::High);
        assert_eq!(r.default_decision(), DecisionKind::Ask);
        assert!(r.overridable());
        assert!(!r.hard_deny());
    }

    #[test]
    fn denies_a_protected_path_that_a_command_prints() {
        assert_all(
            DecisionKind::Deny,
            &[
                "rm -rf $(echo /usr)",
                "rm -rf \"$(realpath /usr)\"",
                "D=$(echo /usr); rm -rf \"$D\"",
                "for f in $(echo /usr); do rm -rf \"$f\"; done",
                "echo /usr | while read -r f; do rm -rf \"$f\"; done",
                "ls -d /* | xargs rm -rf",
                "echo /usr | sort | xargs rm -rf",
                "echo /usr | xargs rm -rf",
                "rm -rf `echo /usr`",
                "rm -rf $(dirname /usr/x)",
                "rm -rf \"$(cd /usr && pwd)\"",
                "rm -rf $(printf /%s usr)",
                "rm -rf $(echo $(echo /usr))",
                "find $(echo /usr) -delete",
                "while read -r f; do rm -rf \"$f\"; done <<< /usr",
                "while read -r f; do rm -rf \"$f\"; done < <(ls -d /*)",
                "find / | head -1 | xargs rm -rf",
                "ls -d /* | while read a; do rm -rf $a; done",
                "echo \"x /usr\" | while read a b; do rm -rf \"$b\"; done",
                "echo /usr | parallel rm -rf",
                "bash -c 'ls -d /* | xargs rm -rf'",
                "X=/usr; rm -rf $(echo $X)",
                "rm -rf \"$(dirname \"$(realpath /usr/x)\")\"",
            ],
        );
    }

    #[test]
    fn asks_about_a_target_that_cannot_be_read() {
        assert_all(
            DecisionKind::Ask,
            &[
                "cat list | xargs rm -rf",
                "xargs rm -rf < list",
                "xargs -a list rm -rf",
                "echo a | xargs -a list rm -rf",
                "cat list | xargs -I{} rm -rf {}",
                "cat list | xargs -I{} sh -c 'rm -rf {}'",
                "cat list | sudo xargs rm -rf",
                "cat list | parallel rm -rf",
                "rm -rf $(cat list)",
                "rm -rf $(cat ../list)",
                "rm -rf /$(cat list)",
                "rm -rf /us$(cat list)",
                "rm -rf ~/$(cat list)",
                "rm -rf \"$(brew --prefix)/foo\"",
                "D=$(./where); rm -rf \"$D\"",
                "while read f; do rm -rf \"$f\"; done < list",
                "cat list | while read f; do rm -rf \"$f\"; done",
                "echo /usrx | sed s/x$// | xargs rm -rf",
                "rm -rf \"$DIR\"/*",
                "rm -rf \"$DIR/\"",
                "rm -rf /\"$X\"",
                "rm -rf \"$1\"/*",
                "ls / | xargs -I{} rm -rf /{}",
                "find $(cat x) -delete",
                "rm -rf \"$(readlink x)\"",
                "find . | grep -ex list | xargs rm -rf",
            ],
        );
    }

    #[test]
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "`${DIR:?}` is shell syntax"
    )]
    fn allows_targets_that_cannot_be_protected_paths() {
        assert_all(
            DecisionKind::Allow,
            &[
                "rm -rf \"$(mktemp -d)\"",
                "T=$(mktemp -d); trap 'rm -rf \"$T\"' EXIT; ls",
                "git ls-files -o | xargs rm -rf",
                "find build -name x | xargs rm -rf",
                "find . -name node_modules -type d -prune | xargs rm -rf",
                "find . -name x | sort | head -5 | xargs rm -rf",
                "find . -name x | while read d; do rm -rf \"$d\"; done",
                "find . -name x | while read d; do rm -rf \"$d\"/*; done",
                "while IFS= read -r -d '' f; do rm -rf \"$f\"; done < <(find . -name x -print0)",
                "rm -rf build/$(date +%F)",
                "rm -rf /tmp/x-$(date +%s)",
                "rm -rf \"$(git rev-parse --show-toplevel)/target\"",
                "rm -rf \"$(pwd)/build\"",
                "rm -rf \"$(cd build && pwd)/x\"",
                "ls | xargs rm -rf",
                "ls -t | tail -n +6 | xargs rm -rf",
                "ls -dt /tmp/x* | tail -n +6 | xargs rm -rf",
                "rm -rf \"${DIR:?}\"/*",
                "rm -rf \"$DIR\"",
                "rm -rf \"$DIR/build\"",
                "rm -rf \"$HOME/x/y\"",
                "rm -rf \"$A/$B\"",
                "rm -rf \"$(dirname \"$0\")/build\"",
                "rm -rf $((i-1))",
                "for i in $(seq 3); do rm -rf out$i; done",
                "for d in a b; do rm -rf \"$d\"/*; done",
                "cat list | xargs rm -f",
                "cat list | xargs grep x",
                "ls /tmp/foo | xargs -I{} rm -rf /tmp/foo/{}",
                "echo a b | xargs rm -rf",
                "cat list | xargs rm -ri",
                "ls *.log | xargs rm -rf",
            ],
        );
    }
}
