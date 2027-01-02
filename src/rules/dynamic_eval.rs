//! `core.engine.dynamic-eval` — Ask before running interpreters whose
//! `-c` / `-e` / first-positional argument hides code from the parser
//! (so other built-in rules cannot inspect what will actually run), and
//! before commands whose *name* is only known at run time: a variable
//! or substitution (`$X -rf /`, `$(echo rm)`, `` `echo rm` ``) or a
//! pathname glob (`/bin/r? -rf /`). The parser reports a command whose
//! variables expand past its budget as such a name too.

use std::cell::Cell;

use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::facts::carrier::remote_code;
use crate::facts::shell::{
    Argv, Bash, Budget, EXPANSION_BYTES, STDIN_SCRIPT_SHELLS, bare_argv, extract_dash_c_payload,
    head_basename, parse_inner_code, reads_script_from_stdin, short_flag_cluster_contains,
    unwrap_all_prefix_wrappers,
};
use crate::facts::windows_shell::{self, is_windows_shell};
use crate::hook_input::HookInput;
use crate::reason;

use super::ConfigRule;
use super::destructive_rm::deletes_protected_tree;

pub(crate) struct DynamicEval;

const RULE_ID: &str = "core.engine.dynamic-eval";

#[derive(Debug, Clone, Copy)]
enum EvalShape {
    FlagDashC,
    FlagDashE,
    FlagDashCorE,
    FirstPositional,
}

const DYNAMIC_EVAL_HEADS: &[(&str, EvalShape)] = &[
    ("bash", EvalShape::FlagDashC),
    ("sh", EvalShape::FlagDashC),
    ("zsh", EvalShape::FlagDashC),
    ("ksh", EvalShape::FlagDashC),
    ("dash", EvalShape::FlagDashC),
    ("fish", EvalShape::FlagDashC),
    ("ash", EvalShape::FlagDashC),
    ("mksh", EvalShape::FlagDashC),
    ("rbash", EvalShape::FlagDashC),
    ("csh", EvalShape::FlagDashC),
    ("tcsh", EvalShape::FlagDashC),
    ("python", EvalShape::FlagDashC),
    ("python3", EvalShape::FlagDashC),
    ("ruby", EvalShape::FlagDashCorE),
    ("perl", EvalShape::FlagDashE),
    ("node", EvalShape::FlagDashE),
    ("eval", EvalShape::FirstPositional),
];

impl ConfigRule for DynamicEval {
    fn id(&self) -> &str {
        RULE_ID
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Ask
    }

    fn overridable(&self) -> bool {
        true
    }

    fn hard_deny(&self) -> bool {
        false
    }

    fn evaluate(&self, facts: &Facts, _input: &HookInput) -> Option<Decision> {
        let bash = facts.bash.as_ref()?;
        let triggered = bash
            .commands()
            .into_iter()
            .any(|argv| invokes_dynamic_eval(argv) || hands_over_deletion(argv))
            || pipes_opaque_script(bash);
        if !triggered {
            return None;
        }

        let reason = reason::build(
            RULE_ID,
            "The command loads code at runtime through an interpreter flag \
             (`bash -c`, `python -c`, `node -e`, `eval`, `cmd /c`, \
             `powershell -c`, …), pipes a script the \
             command line does not spell out into a shell (`… | base64 -d | sh`), \
             picks the command name at runtime (`$X …`, `$(…) …`, a glob such \
             as `/bin/r?`), or assigns shell variables that expand to more text \
             than ptuf reads (`A1=$A0$A0; A2=$A1$A1; …`), or hands a recursive \
             deletion to a program ptuf does not know or to another machine \
             (`some-wrapper rm -rf /usr`, `ssh host 'rm -rf /usr'`). In PowerShell, \
             variables other than `$env:NAME`, `( )`, `{ }`, `[type]::…` and \
             backtick escapes are not read either. The \
             real command is opaque to ptuf, so other rules cannot inspect what \
             will actually run.",
            &[
                "Save the inner code to a script file and run that file directly.",
                "Show the inner code to the user before approving.",
                "Suppress this rule via an allowlist when the inner code is trusted.",
            ],
        );

        Some(Decision::Ask {
            rule_id: RULE_ID.into(),
            reason,
        })
    }
}

/// A shell that reads its script from a pipe whose content the command
/// line does not spell out (`… | base64 -d | sh`, `cat f | bash`). When
/// the content is literal (`echo CODE | sh`) the parser re-parses it into
/// `inner_code` / `inner_argv`, so other rules see it and this does not fire.
fn pipes_opaque_script(bash: &Bash) -> bool {
    let expansion = Cell::new(EXPANSION_BYTES);
    pipes_opaque_script_in_shell(bash, Budget::new(&expansion))
        // `parallel` jobs left unexpanded are unseen code too.
        || expansion.get() == 0
}

/// Shell code run by a command (`su -c '…'`, `eval '…'`) is its own shell
/// with its own pipelines, so it is checked the same way (`su -c 'echo X |
/// base64 -d | bash'`). The flattened `inner_argv` drops the inner
/// pipeline boundaries.
fn pipes_opaque_script_in_shell(bash: &Bash, budget: Budget<'_>) -> bool {
    pipes_opaque_script_at_top(bash)
        || budget.deeper().is_some_and(|next| {
            bash.commands()
                .iter()
                .flat_map(|c| &c.inner_code)
                .any(|code| {
                    let inner = parse_inner_code(code, next);
                    pipes_opaque_script_in_shell(&inner, next)
                })
        })
}

fn pipes_opaque_script_at_top(bash: &Bash) -> bool {
    let stages_have_opaque_shell = |stages: &[Argv]| {
        stages.iter().skip(1).any(|cmd| {
            cmd.inner_code.is_empty() && reads_script_from_stdin(&unwrap_all_prefix_wrappers(cmd))
        })
    };
    bash.segments
        .iter()
        .any(|pipe| stages_have_opaque_shell(&pipe.commands))
        // A pipeline in a substitution body is a headless `subst_argv` entry.
        || bash
            .commands()
            .iter()
            .any(|a| a.head.is_empty() && stages_have_opaque_shell(&a.inner_argv))
}

fn invokes_dynamic_eval(argv: &Argv) -> bool {
    let inner = unwrap_all_prefix_wrappers(argv);
    matches_dynamic_eval(&inner)
        || has_dynamic_head(&inner.head)
        // Any code found for them (`-c`, a heredoc, literal stdin) is only
        // read as if it were bash, so it stays unseen.
        || (is_windows_shell(&inner.head_basename()) && !argv.inner_code.is_empty())
}

/// True when the command name (the basename of `head`) is decided by the shell at run time, so
/// no head table can match it: a parameter / command substitution in
/// the basename (`$X`, `${X:-rm}`, `$(echo rm)`, `` `rm` ``), a known
/// variable that holds several words (`X='rm -rf'; $X`), or a glob
/// (`/bin/r?`, `/usr/bin/[r]m`). A variable directory with a literal
/// basename (`$HOME/bin/tool`) is not dynamic: rules still match `tool`.
fn has_dynamic_head(head: &str) -> bool {
    // The last separator is inside a `${…}` (`${X:-/bin/rm}`), so what follows it
    // is a piece of the expansion, not a basename.
    if head
        .rsplit_once(['/', '\\'])
        .is_some_and(|(dir, _)| dir.matches("${").count() > dir.matches('}').count())
    {
        return true;
    }
    let base = head_basename(head);
    if base.is_empty() || base == "[" || base == "[[" {
        return false;
    }
    // `)` / a backquote: the tail of a body cut at its own `/` (`$(./gen)`).
    base.contains(['$', '*', '?', '[', ')', '`'])
        || base.contains(|c: char| c.is_ascii_whitespace())
}

/// Commands whose operands are text, files or a subcommand of their own
/// (`grep rm -r /usr`, `git rm -r ../x`), or that the parser or another
/// rule reads in full.
const NOT_WRAPPERS: &[&str] = &[
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "git", "hg", "svn", "find",
    "xargs", "parallel", "trap", "tmux",
];

/// Whether a command that is not known to run its operands has the deletion
/// of a protected path among them, as separate words (`some-wrapper rm -rf
/// /usr`) or behind a shell (`docker exec c sh -c 'rm -rf /usr'`).
///
/// This is the net under the wrapper tables, which cannot be complete. A
/// deletion inside one quoted operand is not looked for: it is far more
/// often a message or a pattern.
fn hands_over_deletion(argv: &Argv) -> bool {
    let argv = unwrap_all_prefix_wrappers(argv);
    if let Some(code) = remote_code(&argv) {
        return code_deletes(&code);
    }
    if NOT_WRAPPERS.contains(&&*argv.head_basename()) {
        return false;
    }
    // The words after the first match include those after any later one.
    let from_first = |heads: &[&str]| {
        let mut words = argv
            .args
            .iter()
            .skip_while(|a| !heads.contains(&&*head_basename(a)))
            .cloned();
        Some(bare_argv(words.next()?, words.collect()))
    };
    ["rm", "find"]
        .iter()
        .filter_map(|head| from_first(&[head]))
        .any(|command| deletes_protected_tree(&command))
        || from_first(STDIN_SCRIPT_SHELLS)
            .and_then(|shell| extract_dash_c_payload(&shell.args))
            .is_some_and(|code| code_deletes(&code))
}

fn code_deletes(code: &str) -> bool {
    let expansion = Cell::new(EXPANSION_BYTES);
    parse_inner_code(code, Budget::new(&expansion))
        .commands()
        .into_iter()
        .any(deletes_protected_tree)
}

fn matches_dynamic_eval(argv: &Argv) -> bool {
    let head = argv.head_basename();
    if is_windows_shell(&head) {
        return windows_shell::payload(&head, &argv.args).is_some();
    }
    let Some(shape) = DYNAMIC_EVAL_HEADS
        .iter()
        .find(|(name, _)| head == *name)
        .map(|(_, shape)| *shape)
    else {
        return false;
    };
    shape_triggers(shape, &argv.args)
}

fn shape_triggers(shape: EvalShape, args: &[String]) -> bool {
    match shape {
        EvalShape::FlagDashC => has_flag_with_value(args, "-c"),
        EvalShape::FlagDashE => has_flag_with_value(args, "-e"),
        EvalShape::FlagDashCorE => {
            has_flag_with_value(args, "-c") || has_flag_with_value(args, "-e")
        },
        EvalShape::FirstPositional => args.iter().any(|a| !a.is_empty() && !a.starts_with('-')),
    }
}

/// Return `true` when `args` contains `flag` followed by another arg, i.e.
/// the interpreter is actually being asked to evaluate code.
fn has_flag_with_value(args: &[String], flag: &str) -> bool {
    let Some(short_flag) = flag
        .strip_prefix('-')
        .filter(|rest| rest.len() == 1)
        .and_then(|rest| rest.chars().next())
    else {
        return false;
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag || short_flag_cluster_contains(arg, short_flag) {
            return iter.any(|a| !a.is_empty());
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bash(cmd: &str) -> HookInput {
        HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        }
    }

    fn evaluate_for(input: &HookInput) -> Option<Decision> {
        let facts = crate::facts::extract(input);
        DynamicEval.evaluate(&facts, input)
    }

    fn assert_ask(cmd: &str) {
        let input = bash(cmd);
        let result = evaluate_for(&input);
        assert!(
            matches!(&result, Some(Decision::Ask { rule_id, .. }) if rule_id == RULE_ID),
            "expected ask for {cmd:?}, got {result:?}",
        );
    }

    fn assert_allow(cmd: &str) {
        let input = bash(cmd);
        let result = evaluate_for(&input);
        assert!(
            result.is_none(),
            "expected allow for {cmd:?}, got {result:?}"
        );
    }

    #[test]
    fn asks_when_parallel_runs_unseen_commands() {
        assert_ask("cat jobs.txt | parallel");
        assert_ask("cat jobs.txt | sudo parallel -j4");
        assert_ask("base64 -d x | parallel --pipe sh");
        assert_ask("parallel --colsep , rm {2} ::: a,b");
        // More jobs than the expansion allowance, at the top or in a payload.
        let many = format!("parallel ls ::: {}", "a ".repeat(4000));
        assert_ask(&many);
        assert_ask(&format!("true; flock f -c '{many}'"));
        assert_allow(&format!("parallel ls ::: {}", "a ".repeat(400)));
        assert_allow("cat files.txt | parallel gzip");
        assert_allow("parallel gzip ::: a b");
        assert_allow("echo ls | parallel");
        assert_allow("watch -n 1 git status");
    }

    #[test]
    fn asks_when_an_unknown_program_is_handed_a_deletion() {
        for cmd in [
            "some-wrapper rm -rf /usr",
            "some-wrapper --opt v /bin/rm -r ~",
            "some-wrapper find / -delete",
            "sudo some-wrapper rm -rf /usr",
            "docker exec c sh -c 'rm -rf /usr'",
            "docker exec c sh -c 'cd /; rm -rf /usr'",
            "ssh h 'rm -rf /usr'",
            "ssh -p 22 h -t rm -rf /usr",
        ] {
            assert_ask(cmd);
        }
        for cmd in [
            "some-wrapper rm -rf build",
            "some-wrapper rm /usr",
            "some-wrapper 'rm -rf /usr'",
            "docker exec c sh -c 'rm -rf build'",
            "docker run --rm -it alpine ls /usr",
            "ssh h ls /usr",
            "echo rm -rf /usr",
            "grep rm -r /usr",
            "git rm -r ../x",
            // Left to `core.filesystem.destructive-rm`.
            "rm -rf /usr",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn asks_when_a_later_shell_reads_unseen_text() {
        for cmd in [
            "bash <(./gen)",
            "source <(base64 -d x)",
            "cat x | at now",
            "./gen | crontab -",
            "./gen | make -f -",
            "cat x | uv run bash",
            "awk '{system($0)}' f",
            "sed 's/.*/x &/e' f",
        ] {
            assert_ask(cmd);
        }
        for cmd in [
            "source .venv/bin/activate",
            "cat x | uv run python y.py",
            "crontab -l | grep x",
            "awk '$1 == \"a\" || $2 ~ /b|c/' f",
            "sed -i 's/e/x/g' f",
            "uv run pytest -k rm",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn metadata_matches_design() {
        // 他の rule ファイル (sensitive_bash_read.rs 等) と同様、`ConfigRule`
        // の各メタデータ実装を直接叩いて固定する。concrete 型経由の呼び出しは
        // `rules::iter()` 越しの dyn dispatch とは別のコードパスを踏む。
        assert!(!DynamicEval.hard_deny());
        assert!(DynamicEval.overridable());
        assert_eq!(DynamicEval.severity(), Severity::Medium);
        assert_eq!(DynamicEval.default_decision(), DecisionKind::Ask);
        assert_eq!(DynamicEval.id(), RULE_ID);
    }

    #[test]
    fn asks_when_an_opaque_script_is_piped_into_a_shell() {
        for cmd in [
            "echo x | base64 -d | bash",
            "cat script.sh | sh",
            "rev <<< x | sudo bash",
            "make | bash -s",
            "a | bash /dev/stdin",
            "{ a; } | bash",
            // Inside shell payload code, within the nesting budget.
            "su -c 'echo x | base64 -d | bash'",
            "eval 'cat f | sh'",
            "su -c \"su -c 'cat f | sh'\"",
            // Inside a substitution body, at any depth.
            "echo $(echo x | base64 -d | sh)",
            "echo \"`cat f | sudo bash`\"",
            "cat <(echo $(cat f | sh))",
            "echo $(su -c 'cat f | sh')",
            // The substitution's output is the script / the command name.
            "echo \"`./gen`\" | bash",
            "echo \"$(./gen)\" | bash",
            "\"`./gen`\" -rf /",
            "$(./gen) -rf /",
            "echo `./gen` | bash",
            "`./gen` -rf /",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn allows_shells_whose_stdin_script_is_literal_or_absent() {
        for cmd in [
            "echo ls | bash",
            "bash <<< ls",
            "bash < script.sh",
            "bash",
            "cat x | bash script.sh",
            "cat x | grep bash",
            "echo $(cat x | grep bash)",
            "$(brew --prefix)/bin/tool",
            "\"`brew --prefix`/bin/tool\"",
            "echo $(echo ls | bash)",
            "echo $(cat x; bash)",
            "a; bash",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn allows_interpreter_script_with_trailing_arguments() {
        assert_allow("python3 script.py --verbose");
        assert_allow("bash -x build.sh arg");
    }

    #[test]
    fn asks_on_windows_shell_code() {
        for cmd in [
            "cmd /c 'del x'",
            "cmd.exe //c 'del x'",
            "sudo cmd /c dir",
            "powershell -c 'Get-Date'",
            "pwsh -Command Get-Date",
            // Read as bash only, so literal stdin does not count as seen.
            "echo 'Remove-Item x' | powershell",
            "echo 'del x' | sudo cmd",
            "powershell <<< 'Remove-Item x'",
            "cat x.ps1 | pwsh -",
            "base64 -d x | parallel --pipe pwsh",
        ] {
            assert_ask(cmd);
        }
        for cmd in [
            "cmd",
            "powershell -File x.ps1",
            "pwsh x.ps1",
            "ls | pwsh x.ps1",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn asks_on_bash_dash_c() {
        assert_ask("bash -c 'echo hi'");
    }

    #[test]
    fn asks_on_interpreter_dash_eval_flags() {
        for cmd in [
            "sh -c 'rm -rf /'",
            "python -c 'import os; os.system(\"id\")'",
            "python3 -c 'print(1)'",
            "node -e 'console.log(1)'",
            "perl -e 'print 1'",
            "ruby -e 'puts 1'",
            "ruby -c file.rb",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn asks_on_combined_shell_short_options() {
        assert_ask("bash -lc 'echo hi'");
        assert_ask("sh -ec 'echo hi'");
    }

    #[test]
    fn asks_on_eval_first_positional() {
        assert_ask("eval 'echo hi'");
    }

    #[test]
    fn asks_on_sudo_bash_dash_c() {
        assert_ask("sudo bash -c 'echo hi'");
        assert_ask("sudo -u root python -c 'pass'");
    }

    #[test]
    fn asks_on_absolute_path_head() {
        assert_ask("/usr/bin/bash -c 'echo hi'");
    }

    #[test]
    fn asks_on_find_exec_eval_wrapper_itself() {
        assert_ask(r"find . -exec bash -c 'echo hi' \;");
    }

    #[test]
    // `${X:-rm}` is shell syntax, not a format string.
    #[allow(clippy::literal_string_with_formatting_args)]
    fn asks_on_dynamic_or_glob_heads() {
        for cmd in [
            "$(echo rm) -rf /",
            "`echo rm` -rf /",
            "`rm` -rf /",
            "$X -rf /",
            "${X:-rm} -rf /",
            "${X:-/bin/rm} -rf /",
            "${X:-/bin/rm -rf /}",
            "sudo ${X:-${Y}/bin/rm} -rf /",
            "${X##*/} -rf /",
            "/bin/r? -rf /",
            "/bin/r* -rf /",
            "/usr/bin/[r]m -rf /",
            "sudo $CMD",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn asks_when_variables_expand_past_the_budget() {
        let long = "x".repeat(200);
        let refs = "$A".repeat(200);
        assert_ask(&format!("A={long}; B={refs}; C={}", "$B".repeat(200)));
        assert_ask(&format!(
            "A={long}; bash -x <<< 'B={refs}; C={}'",
            "$B".repeat(200)
        ));
        assert_allow(&format!("A={long}; echo {}", "$A".repeat(50)));
    }

    #[test]
    fn allows_literal_heads_under_variable_directories() {
        assert_allow("$HOME/bin/tool --flag");
        assert_allow("${CARGO_HOME}/bin/cargo build");
        assert_allow("${DIR:-/opt}/bin/tool");
        assert_allow("${DIR%/}/tool");
        assert_allow("X='/opt/My App/bin/tool'; \"$X\" --flag");
        // U+3000 is not a blank to bash, and neither is a byte of `à`.
        assert_allow("/opt/a\u{3000}b");
        assert_allow("/opt/à");
        assert_allow("[ -f x ]");
        assert_allow("[[ -f x ]]");
        assert_allow("ls *.txt");
    }

    #[test]
    fn asks_when_wrapper_options_leave_the_command_unknown() {
        assert_ask("xargs --frobnicate V ls");
        assert_ask("sudo xargs --max 1 ls");
        assert_ask("env -S-S-S-S-S-S-S-S-S-Sls");
    }

    #[test]
    fn allows_harmless_commands_behind_wrapper_options() {
        for cmd in [
            "ls | xargs -i echo {}",
            "git diff --name-only | xargs --max-args 5 git add",
            "ls | xargs -0 -n1 -P 4 cargo test",
            "ls | xargs --no-run-if-empty -L 1 echo",
            "env -S 'RUST_LOG=debug cargo test'",
            "find . -name '*.tmp' -ok rm {} \\;",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn allows_bash_login_shell() {
        assert_allow("bash --login");
        assert_allow("bash");
    }

    #[test]
    fn allows_python_repl_or_script() {
        assert_allow("python file.py");
        assert_allow("python3");
    }

    #[test]
    fn allows_eval_without_argument() {
        assert_allow("eval");
        // `eval -x` has no positional args, so we do not fire.
        assert_allow("eval -x");
    }

    #[test]
    fn allows_dash_c_without_value() {
        assert_allow("bash -c");
    }

    #[test]
    fn allows_unrelated_command() {
        assert_allow("echo hello");
        assert_allow("ls -la");
    }

    #[test]
    fn ignores_non_bash_tools() {
        let input = HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({ "command": "bash -c 'rm -rf /'" }),
        };
        let facts = crate::facts::extract(&input);
        assert!(DynamicEval.evaluate(&facts, &input).is_none());
    }

    #[test]
    fn fires_inside_pipeline() {
        assert_ask("ls | bash -c 'cat'");
    }

    #[test]
    fn fires_after_separator() {
        assert_ask("echo hi; bash -c 'rm tmp'");
    }

    #[test]
    fn has_flag_with_value_ignores_multi_char_flag() {
        // 実際の呼び出し元は常に "-c"/"-e" のような 1 文字フラグしか渡さない
        // ため、この 1 文字以外の形の flag を渡すガード節は本番コードからは
        // 到達不能。ここで直接叩いて分岐を踏む。
        assert!(!has_flag_with_value(&["-c".to_string()], "--long"));
    }

    use crate::testing::proptest::{arbitrary_command, bash_command, non_bash_hook_input};
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_non_bash_yields_none(input in non_bash_hook_input()) {
            prop_assert!(evaluate_for(&input).is_none());
        }

        #[test]
        fn pbt_evaluate_never_panics(cmd in arbitrary_command()) {
            let input = bash(&cmd);
            let _ = evaluate_for(&input);
        }

        #[test]
        fn pbt_only_emits_ask_with_correct_id(cmd in bash_command()) {
            let input = bash(&cmd);
            if let Some(d) = evaluate_for(&input) {
                match d {
                    Decision::Ask { rule_id, .. } => prop_assert_eq!(rule_id, RULE_ID),
                    other => prop_assert!(
                        false,
                        "expected Ask, got {other:?}",
                    ),
                }
            }
        }

        // Negative space: heads outside the dynamic-eval table never fire.
        #[test]
        fn pbt_no_dynamic_head_means_no_fire(
            head in "[a-z][a-z0-9]{0,5}",
            args in proptest::collection::vec("[a-zA-Z0-9_./-]{1,8}", 0..3),
        ) {
            let known: Vec<&str> = DYNAMIC_EVAL_HEADS.iter().map(|(n, _)| *n).collect();
            prop_assume!(!known.contains(&head.as_str()));
            let cmd = if args.is_empty() {
                head
            } else {
                format!("{} {}", head, args.join(" "))
            };
            let input = bash(&cmd);
            prop_assert!(evaluate_for(&input).is_none());
        }
    }
}
