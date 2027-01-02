//! `core.secrets.sensitive-link` — asks the user before a command gives
//! a credentials file another name (`ln`, `cp`, `mv`).
//!
//! `sensitive-bash-read` judges the path text on the command line, so
//! after `ln -s .env /tmp/x` a later `cat /tmp/x`
//! carries nothing to match. Resolving links at read time would put
//! filesystem I/O on every Bash token and still miss relative paths and
//! retargeted links (ADR 0001 A4), so the alias is caught when it is made.
//!
//! Hard links, copies and renames count too: `cp .env /tmp/x` hides the name
//! just as well, and each Bash call is judged alone, so nothing later can
//! tell what `/tmp/x` holds.

use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::facts::shell::{Argv, Bash, unwrap_all_prefix_wrappers};
use crate::hook_input::HookInput;
use crate::reason;

use super::ConfigRule;
use super::patterns::matches_sensitive_path;
use super::secret_args::is_secret_file;
use super::sensitive_cwd::SpelledOut;
use super::sensitive_glob::can_expand_to_secret;

pub(crate) struct SensitiveLink;

const RULE_ID: &str = "core.secrets.sensitive-link";

impl ConfigRule for SensitiveLink {
    fn id(&self) -> &str {
        RULE_ID
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Ask
    }

    fn evaluate(&self, facts: &Facts, input: &HookInput) -> Option<Decision> {
        let bash = facts.bash.as_ref()?;
        let links = |bash: &Bash| bash.commands().into_iter().any(links_sensitive_source);
        if !links(bash) {
            if !bash.commands().into_iter().any(is_link) {
                return None;
            }
            let spelled_out = SpelledOut::find(facts, input)?;
            if !links(&spelled_out.apply(bash)) {
                return None;
            }
        }
        let reason = reason::build(
            RULE_ID,
            "The command would link, copy or move a credentials file or directory (SSH key, \
             AWS / gcloud / kube config, dotenv, npmrc, ...) to another name. Later reads through that name \
             would no longer be recognised as credential access.",
            &[
                "Refer to the credentials file by its own path so each access can be reviewed.",
                "Ask the user to do it themselves.",
                "If it is part of an audited setup step, suppress this rule for it via \
                 `overrides.allow` in `.ptuf.yaml`.",
            ],
        );
        Some(Decision::Ask {
            rule_id: RULE_ID.into(),
            reason,
        })
    }
}

fn is_link(argv: &Argv) -> bool {
    matches!(
        &*unwrap_all_prefix_wrappers(argv).head_basename(),
        "ln" | "cp" | "mv" | "install" | "link"
    )
}

fn links_sensitive_source(argv: &Argv) -> bool {
    let argv = unwrap_all_prefix_wrappers(argv);
    let is_secret: fn(&str) -> bool = match &*argv.head_basename() {
        "ln" => matches_sensitive_path,
        // `cp .env.example .env` is how most projects are set up.
        "cp" | "mv" | "install" | "link" => {
            |path| is_secret_file(path) || can_expand_to_secret(path)
        },
        _ => return false,
    };
    sources_and_target(&argv.args).0.into_iter().any(is_secret)
}

/// The existing files an `ln`, `cp`, `mv` or `install` call starts from, and
/// the name or directory they go to. The final operand is the target, unless
/// it is the only one or `-t DIR` already named it.
pub(super) fn sources_and_target(args: &[String]) -> (Vec<&str>, Option<&str>) {
    let mut operands = Vec::new();
    let mut target = None;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if arg == "--" {
            operands.extend(args.by_ref());
        } else if let Some(long) = arg.strip_prefix("--") {
            let (name, value) = long
                .split_once('=')
                .map_or((long, None), |(name, value)| (name, Some(value)));
            // `--target-directory` / `--suffix`: GNU getopt accepts any
            // unambiguous abbreviation.
            let is_target_dir = name.starts_with('t');
            if is_target_dir || name.starts_with("su") {
                let value = value.or_else(|| args.next());
                if is_target_dir {
                    target = value.or(Some(""));
                }
            }
        } else if let Some(cluster) = arg.strip_prefix('-') {
            // The first value flag swallows the rest of the cluster, or the
            // next argument when nothing follows it.
            if let Some((before, value)) = cluster.split_once(['t', 'S']) {
                let value = if value.is_empty() {
                    args.next().unwrap_or_default()
                } else {
                    value
                };
                if cluster[before.len()..].starts_with('t') {
                    target = Some(value);
                }
            }
        } else {
            operands.push(arg);
        }
    }
    if target.is_none() && operands.len() > 1 {
        target = operands.pop();
    }
    (operands, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evaluate_for(cmd: &str) -> Option<Decision> {
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        };
        SensitiveLink.evaluate(&crate::facts::extract(&input), &input)
    }

    fn assert_ask(cmd: &str) {
        let result = evaluate_for(cmd);
        assert!(
            matches!(&result, Some(Decision::Ask { rule_id, .. }) if rule_id == RULE_ID),
            "expected Ask for {cmd:?}, got {result:?}",
        );
    }

    fn assert_silent(cmd: &str) {
        let result = evaluate_for(cmd);
        assert!(
            result.is_none(),
            "expected None for {cmd:?}, got {result:?}"
        );
    }

    #[test]
    fn asks_when_the_source_is_sensitive() {
        for cmd in [
            "ln -s .env /tmp/l",
            "ln -sfn ~/.ssh/id_rsa /tmp/l",
            "ln --symbolic ~/.aws /tmp/l",
            "ln .env /tmp/l -s",
            "ln .env /tmp/l",
            "/bin/ln -s .env /tmp/l",
            "ln -s ~/.ssh/id_rsa",
            "ln -s README.md .env /tmp/dir",
            "ln -s -- .env /tmp/l",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn asks_when_the_directory_comes_first() {
        // With `-t DIR` every operand is a source, including the last.
        for cmd in [
            "ln -s -t /tmp README.md .env",
            "ln -st /tmp README.md .env",
            "ln -s -t/tmp README.md .env",
            "ln -s --target-directory=/tmp README.md .env",
            "ln -s --target-directory /tmp README.md .env",
            "ln -s --target /tmp README.md .env",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn suffix_value_is_not_an_operand() {
        for cmd in [
            "ln -s .env -S .bak",
            "ln -sS .bak .env",
            "ln -s .env --suffix .bak",
            "ln -s --suffix=.bak .env",
            "ln -s -S.bak .env",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn asks_behind_wrappers_and_substitutions() {
        for cmd in [
            "sudo ln -s .env /tmp/l",
            "env A=1 ln -s .env /tmp/l",
            "bash -c 'ln -s .env /tmp/l'",
            "echo $(ln -s .env /tmp/l)",
            "ln -s $(echo .env) /tmp/l",
            "ln -s \"$PWD/.env\" /tmp/l",
            "F=.env; ln -s $F /tmp/l",
            "echo .env | xargs ln -s -t /tmp",
            "echo .env | xargs -I{} ln -s {} /tmp/l",
            "ls && ln -s .env /tmp/l && cat /tmp/l",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn silent_when_only_the_link_name_is_sensitive() {
        for cmd in [
            "ln -s config/dev.conf .env",
            "ln -s -- config/dev.conf .env",
            "ln -s -t ~/.ssh dotfiles/config",
            "ln -st ~/.ssh dotfiles/config",
            "ln -s --target-directory=~/.ssh dotfiles/config",
            "ln -s --target-directory ~/.ssh dotfiles/config",
        ] {
            assert_silent(cmd);
        }
    }

    #[test]
    fn asks_when_a_secret_is_copied_or_moved() {
        for cmd in [
            "cp .env x",
            "mv .env .env.bak",
            "cp -s .env x",
            "cp -as ~/.aws x",
            "cp -t /tmp a .env",
            "link .env x",
            "install -m 600 .env x",
            "cp .env.example/../.env x",
            "cp ~/.ssh/.env.example x",
            "sudo cp ~/.ssh/id_rsa x",
            "cp .env x; cat x",
            "cp .e* x",
            "mv .en? x",
        ] {
            assert_ask(cmd);
        }
        for cmd in [
            "cp .env.example .env",
            "cp a/.env.sample .env",
            "mv config.tmp .env",
            "cp key.pub ~/.ssh/",
            "install -d -m 700 ~/.ssh",
        ] {
            assert_silent(cmd);
        }
    }

    #[test]
    fn silent_on_ordinary_links_and_other_writers() {
        for cmd in [
            "ln -s ./docs /tmp/d",
            "ln -s ./docs",
            "ln",
            "ln --help",
            "mv a b",
            "echo ln -s .env /tmp/l",
        ] {
            assert_silent(cmd);
        }
    }

    #[test]
    fn metadata_matches_design() {
        assert_eq!(SensitiveLink.id(), RULE_ID);
        assert_eq!(SensitiveLink.severity(), Severity::High);
        assert_eq!(SensitiveLink.default_decision(), DecisionKind::Ask);
        assert!(!SensitiveLink.hard_deny());
        assert!(SensitiveLink.overridable());
    }

    use crate::testing::proptest::{arbitrary_command, dotenv_anchored_literal_token};
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_evaluate_never_panics(tail in arbitrary_command()) {
            let _ = evaluate_for(&format!("ln {tail}"));
        }

        #[test]
        fn pbt_fires_iff_the_source_is_sensitive(
            source in prop_oneof![dotenv_anchored_literal_token(), "[a-z][a-z./]{0,12}"],
            link in prop_oneof![Just(".env".to_string()), "[a-z][a-z./]{0,12}"],
            flags in proptest::sample::select(&["-s", "-sf", "--symbolic", "-s --", ""][..]),
        ) {
            // Brace alternatives with a leading dash expand to options.
            // Replaced, not assumed away: about 1 in 6 tokens has a dash,
            // more than the reject budget at `PROPTEST_CASES=10000`.
            let source = source.replace('-', "_");
            let cmd = format!("ln {flags} {source} {link}");
            prop_assert_eq!(
                evaluate_for(&cmd).is_some(),
                matches_sensitive_path(&source),
                "{}", cmd
            );
        }
    }
}
