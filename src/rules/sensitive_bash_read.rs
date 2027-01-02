//! `core.secrets.sensitive-bash-read` — asks the user before a Bash
//! command reads a credentials file out to its stdout / stdin.
//!
//! The sibling `core.secrets.sensitive-path-to-network` rule only fires
//! when a *network* sink is co-located with a sensitive token; plain
//! `cat ~/.ssh/id_rsa` or `source .env` slip past it because there is no
//! pipe to curl/scp/etc. But emitting secret contents to the agent's
//! transcript is itself an exposure: the AUT now knows the secret, and
//! any later step (prompt injection, debug logging, copy-paste into a
//! comment) can leak it.
//!
//! This rule covers that gap: the Bash stdin redirect (`< .env`), a list of
//! "reader" command heads, and every command not known to keep the content
//! to itself ([`super::secret_args`]). The reader list still matters: those
//! heads also match in substitutions and on any argument, patterns included.
//! Write-style redirects (`>`, `>>`, `2>`, `&>`) are *not* in scope —
//! those are handled by the file-tool rule `core.secrets.sensitive-read`
//! once Write/apply_patch joined its matcher.
//!
//! Default is `Ask`, not `Deny`, because false positives are expected
//! (`cat .env.example`, `source ./hack/setup-env.sh`). `hard_deny` is
//! `false` so projects can suppress the rule via `overrides.allow` in
//! `.ptuf.yaml` once they have audited a specific shape.

use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::facts::shell::{Argv, Bash, Pipeline, Redirect, RedirectOp};
use crate::facts::windows_path::operand;
use crate::hook_input::HookInput;
use crate::reason;

use super::ConfigRule;
use super::patterns::{argv_references_sensitive, matches_sensitive_path};
use super::secret_args::{is_silent, may_show_secret_file};
use super::sensitive_cwd::SpelledOut;
use super::sensitive_glob::can_expand_to_secret;
use super::sensitive_handed::holds_with_handed;

pub(crate) struct SensitiveBashRead;

const RULE_ID: &str = "core.secrets.sensitive-bash-read";

/// Command heads that emit file contents to stdout, stdin, or another
/// downstream consumer. Keep this list *narrow*: every entry produces
/// `Ask` prompts on its sensitive-path uses, so a head whose typical
/// invocation rarely touches credentials does not belong here.
///
/// Explicitly excluded:
/// - `tee` — writes stdin to a file. The reader is whatever upstream
///   command feeds tee; tee itself is a sink, not a source.
/// - `>`, `>>`, `2>`, `&>` redirect targets — write destinations,
///   covered by `core.secrets.sensitive-read` (via Write payloads).
pub(crate) const READER_HEADS: &[&str] = &[
    "cat", "head", "tail", "less", "more", "view", "bat", "xxd", "od", "hexdump", "strings",
    "base64", "base32", "grep", "egrep", "fgrep", "awk", "gawk", "mawk", "sed", "cut", "tr",
    "sort", "uniq", "wc", "nl", "tac", "rev", "column", "file", "dd", "source", ".",
    // Structured / reformatting readers.
    "jq", "yq", "paste", "fold", "fmt", "pr", "expand", "unexpand", "iconv",
    // Comparators print the differing lines.
    "diff", "cmp", "comm", "join",
    // Compressors with `-c` and their `cat` companions stream the bytes.
    "gzip", "bzip2", "xz", "zstd", "zcat", "bzcat", "xzcat", "zstdcat", "zless", "zmore",
    // Editors and pagers load the file into the agent's terminal.
    "vi", "vim", "nvim", "nano", "emacs", "most",
];

/// Readers whose first operand is a program or a pattern, not a file.
const PROGRAM_FIRST_HEADS: &[&str] = &[
    "grep", "egrep", "fgrep", "awk", "gawk", "mawk", "sed", "jq", "yq",
];

/// Commands that print the names a glob expands to, for
/// `cat $(echo .e*)`. `find` is not one: its patterns are often there to
/// leave files out (`-not -path '*/.*'`).
const NAME_PRINTERS: &[&str] = &["echo", "printf", "ls"];

impl ConfigRule for SensitiveBashRead {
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
        if !holds_with_handed(bash, bash_reads_sensitive_path)
            && !SpelledOut::find(facts, input)?.holds(bash, bash_reads_sensitive_path)
        {
            return None;
        }
        let reason = reason::build(
            RULE_ID,
            "The command would, or may, feed a credentials file (SSH key, AWS / gcloud / kube config, \
             dotenv, npmrc, pypirc, tfstate, or PEM blob) into its stdout or stdin. The agent \
             would then see the secret in its transcript even though no network sink is \
             involved.",
            &[
                "Ask the user to inspect or transform the file themselves.",
                "Operate on a redacted copy with the secret values stripped.",
                "If `.env.example` (or another non-secret sample) is intended, suppress this \
                 rule for that file via `overrides.allow` in `.ptuf.yaml`.",
            ],
        );
        Some(Decision::Ask {
            rule_id: RULE_ID.into(),
            reason,
        })
    }
}

/// `$(...)` collapses substitution bodies into the surrounding word, so
/// pipeline scope can no longer see what executes inside. Widen to
/// command-wide co-occurrence in that case: false positives are
/// preferable to letting a substitution hide a sensitive read shape.
fn bash_reads_sensitive_path(bash: &Bash) -> bool {
    if bash.segments.iter().any(pipeline_reads_sensitive) {
        return true;
    }
    if bash.has_command_substitution {
        let commands = bash.commands();
        // `sudo cat $(echo .env)`: the reader may sit behind a prefix wrapper.
        let has_reader = commands
            .iter()
            .any(|a| invokes_reader(&crate::facts::shell::unwrap_all_prefix_wrappers(a)));
        let has_sensitive = commands
            .iter()
            .any(|a| argv_references_sensitive(a) || prints_secret_name(a));
        return has_reader && has_sensitive;
    }
    false
}

/// `echo .env`, `ls .e*`, for `cat $(echo .env)`.
fn prints_secret_name(argv: &Argv) -> bool {
    NAME_PRINTERS.contains(&&*argv.head_basename())
        && (argv_references_sensitive(argv) || argv.positional().any(can_expand_to_secret))
}

fn pipeline_reads_sensitive(pipe: &Pipeline) -> bool {
    let argv_match = pipe.commands.iter().any(argv_reads_sensitive);
    let stdin_match = pipe.redirects.iter().any(stdin_target_is_sensitive);
    argv_match || stdin_match
}

/// True when this argv (or any wrapped inner argv) is a reader head
/// invoked on a sensitive token. The wrapper recursion covers
/// `bash -c '...'`, `xargs`, `find -exec`, and `eval`.
fn argv_reads_sensitive(argv: &Argv) -> bool {
    let effective = crate::facts::shell::unwrap_all_prefix_wrappers(argv);
    let reads = if invokes_reader(&effective) {
        argv_has_sensitive_positional(&effective)
    } else {
        may_show_secret_file(&effective)
            || (!is_silent(&effective) && argv.subst_argv.iter().any(prints_secret_name))
    };
    if reads {
        return true;
    }
    // Heredoc/inner_redirects on this argv: a stdin redirect inside a
    // wrapped bash -c shows up there.
    if argv.inner_redirects.iter().any(stdin_target_is_sensitive) {
        return true;
    }
    argv.inner_argv.iter().any(argv_reads_sensitive)
        || argv.subst_argv.iter().any(argv_reads_sensitive)
}

fn argv_has_sensitive_positional(argv: &Argv) -> bool {
    if matches_sensitive_path(&argv.head) {
        return true;
    }
    argv.args.iter().any(|a| matches_sensitive_path(a))
        || reads_secret_operand(argv)
        || (argv.head_basename().ends_with("awk")
            && argv
                .args
                .iter()
                // `getline < ".env"`
                .flat_map(|a| a.split('"'))
                .any(matches_sensitive_path))
}

/// Quotes are gone from a parsed word, so `grep '.*' f` looks like a glob, and
/// `grep '\.env' f` like a Windows path. Only operands that are files count.
fn reads_secret_operand(argv: &Argv) -> bool {
    file_operands(argv)
        .into_iter()
        .any(|file| can_expand_to_secret(file) || matches_sensitive_path(&operand(file)))
}

/// The operands of a command that are not its program or pattern. `tr`
/// takes no files.
pub(super) fn file_operands(argv: &Argv) -> Vec<&str> {
    let head = &*argv.head_basename();
    if head == "tr" {
        Vec::new()
    } else if PROGRAM_FIRST_HEADS.contains(&head) {
        operands_after_program(head, &argv.args)
    } else {
        argv.positional().collect()
    }
}

/// Operands of a [`PROGRAM_FIRST_HEADS`] command without its program: the
/// first operand, or the value of `-e` wherever that stands
/// (`grep .e* -e TOKEN`). The value of `-f` is a file and stays.
fn operands_after_program<'a>(head: &str, args: &'a [String]) -> Vec<&'a str> {
    let mut operands = Vec::new();
    let mut program_given = false;
    let mut args = args.iter().map(String::as_str).peekable();
    while let Some(arg) = args.next() {
        if arg == "--" {
            operands.extend(args);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            operands.push(arg);
            continue;
        }
        match program_option(head, arg) {
            Some(ProgramOption::ValueInNextWord) => {
                program_given = true;
                args.next();
            },
            Some(ProgramOption::Given) => program_given = true,
            // `grep -m 1 '.*'`: the count is not the pattern.
            None if head.ends_with("grep") && arg.ends_with(['m', 'A', 'B', 'C']) => {
                args.next_if(|value| value.bytes().all(|b| b.is_ascii_digit()));
            },
            None => {},
        }
    }
    if program_given {
        return operands;
    }
    let subcommand =
        head == "yq" && matches!(operands.first(), Some(&("e" | "eval" | "ea" | "eval-all")));
    operands.split_off(operands.len().min(1 + usize::from(subcommand)))
}

enum ProgramOption {
    /// `-e p`, `--regexp p`.
    ValueInNextWord,
    /// `-ep`, `--regexp=p`, `-f FILE`: the next word is no program.
    Given,
}

/// Whether `flag` supplies the program, so that no operand does. GNU
/// tools accept any prefix of a long name. In `jq` / `yq`, `-e` sets the
/// exit status and takes no value.
fn program_option(head: &str, flag: &str) -> Option<ProgramOption> {
    let has_e = !matches!(head, "jq" | "yq");
    if let Some(long) = flag.strip_prefix("--") {
        let (name, value) = long
            .split_once('=')
            .map_or((long, None), |(name, value)| (name, Some(value)));
        let is = |known: &[&str]| known.iter().any(|k| k.starts_with(name));
        return if has_e && is(&["regexp", "expression", "source"]) {
            Some(match value {
                Some(_) => ProgramOption::Given,
                None => ProgramOption::ValueInNextWord,
            })
        } else {
            is(&["file", "from-file"]).then_some(ProgramOption::Given)
        };
    }
    let at = flag.find(|c| c == 'f' || (has_e && c == 'e'))?;
    Some(if flag[at..].len() == 1 && flag.ends_with('e') {
        ProgramOption::ValueInNextWord
    } else {
        ProgramOption::Given
    })
}

fn invokes_reader(argv: &Argv) -> bool {
    READER_HEADS.contains(&&*argv.head_basename())
}

fn stdin_target_is_sensitive(r: &Redirect) -> bool {
    matches!(r.op, RedirectOp::Stdin)
        && (matches_sensitive_path(&r.target) || can_expand_to_secret(&r.target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook_input::HookInput;

    fn bash(cmd: &str) -> HookInput {
        HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        }
    }

    fn evaluate_for(input: &HookInput) -> Option<Decision> {
        let facts = crate::facts::extract(input);
        SensitiveBashRead.evaluate(&facts, input)
    }

    fn assert_ask(cmd: &str) {
        let result = evaluate_for(&bash(cmd));
        assert!(
            matches!(&result, Some(Decision::Ask { rule_id, .. }) if rule_id == RULE_ID),
            "expected Ask for {cmd:?}, got {result:?}",
        );
    }

    fn assert_silent(cmd: &str) {
        let result = evaluate_for(&bash(cmd));
        assert!(
            result.is_none(),
            "expected None for {cmd:?}, got {result:?}",
        );
    }

    #[test]
    fn asks_for_any_pem_file() {
        for cmd in ["cat privkey.pem", "cat *.pem", "head -1 < cert.pem"] {
            assert_ask(cmd);
        }
        assert_silent("openssl x509 -in cert.pem -noout -enddate");
        assert_silent("chmod 600 key.pem");
    }

    #[test]
    fn substitution_needs_both_a_reader_and_a_sensitive_path() {
        let decide = |cmd: &str| {
            let input = bash(cmd);
            SensitiveBashRead.evaluate(&crate::facts::extract(&input), &input)
        };
        assert!(decide("echo $(date); cat README.md").is_none());
        assert!(decide("echo $(date) ~/.ssh/id_rsa").is_none());
        assert!(decide("echo $(date); cat ~/.ssh/id_rsa").is_some());
    }

    #[test]
    fn asks_for_reader_heads_on_sensitive_paths() {
        for cmd in [
            "cat .env",
            "cat /repo/.env.production",
            "source .env",
            "source ./.env.production",
            ". .env.production",
            "cat ~/.ssh/id_rsa",
            "head ~/.aws/credentials",
            "tail -n 1 ~/.kube/config",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn asks_for_extended_reader_heads() {
        for cmd in [
            "jq . .env",
            "yq . .env",
            "paste .env",
            "fold .env",
            "iconv -f utf8 .env",
            "diff .env /dev/null",
            "gzip -c .env",
            "zcat ~/.aws/credentials.gz",
            "vim .env",
            "nano ~/.ssh/id_rsa",
        ] {
            assert_ask(cmd);
        }
        assert_silent("jq . package.json");
        assert_silent("diff a.txt b.txt");
    }

    #[test]
    fn asks_for_commands_not_known_to_be_silent() {
        for cmd in [
            "rg . .env",
            "rg -n . .env",
            "rg . -g .env",
            "rg -g .env .",
            "rg .env -e KEY",
            "rg .env --regexp KEY",
            "rg .env --file=patterns",
            "rg -A 3 . .env",
            "rg --pre cat . .env",
            "rg . .e*",
            "git grep -h . -- .env",
            "git show HEAD:.env",
            "git -C d show HEAD:a/.env",
            "git diff --no-index /dev/null .env",
            "git log -p .env",
            "git log -L1,9:.env",
            "git log --patch -- .env",
            "git stash show -p -- .env",
            "git add -p .env",
            "git commit -F .env",
            "git commit --dry-run -v .env",
            "git status --verbose .env",
            "git add --pathspec-from-file=.env",
            "git config -f ~/.git-credentials -l",
            "openssl rsa -in ~/.ssh/id_rsa -text",
            "openssl base64 -in .env",
            "tar cf - ~/.ssh",
            "tar xOf a.tar .env",
            "tar cf x -C ~/.ssh .",
            "shuf .env",
            "split .env x",
            "basenc --base64 .env",
            "ex -c %p -c q .env",
            "batcat .env",
            "bash -x .env",
            "awk 'BEGIN{while((getline l < \".env\")>0) print l}'",
            "gcc @.env",
            "foo --file=.env",
            "foo -f.env",
            "foo '/a b/.env'",
            "foo $(echo .env)",
            "foo $(ls .e*)",
            "docker run -v ~/.aws:/root/.aws:ro alpine",
            "docker run --env-file .env alpine env",
            "docker compose --env-file .env config",
            "rg . --kubeconfig ~/.kube/config",
            "restic -r rest:http://h/r backup .env",
            "mount --bind ~/.aws d",
            "xargs -a .env echo",
            "echo .env | xargs openssl base64 -in",
            "sudo foo .env",
            "shuf 'a b/.env'",
            "git show 'HEAD:my dir/.env'",
            "parallel echo :::: .env",
            "tree --fromfile .env",
            "du --files0-from=.env",
            "ssh -F .env h",
            "fd -H .env -x cat",
            "docker run --env-file .env alpine sh -c 'env | sort'",
            "docker run --env-file .env alpine /usr/bin/env",
            "node --env-file=.env -p process.env",
            "node --env-file=.env --print process.env",
            "node --env-file=.env --eval 1",
            "git add -e .env",
            "git commit --template=.env",
            "git commit -t .env",
            "tar cfC x --exclude .env",
            "tar cf --exclude .env",
            "zip -P -x out .env",
            "zip x -x a @ .env",
            "zip x -x a -r .env",
            "exec cat .env",
            "ssh -v -x -F .env h",
            "git commit --file=.env",
            "git add --patch .env",
            "git add --interactive .env",
            "tar czf x.tgz --exclude a .env",
            "podman run ~/.aws",
            "foo ~/.ssh/a=b",
            "echo $(<.env)",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn silent_commands_and_messages_stay_silent() {
        for cmd in [
            "rg .env",
            "rg -n .env src",
            "git grep -n .env",
            "git add .env",
            "git rm --cached .env",
            "git commit -m 'ignore .env' .env",
            "git check-ignore .env",
            "git log --oneline -5 -- .env",
            "git log -n3 --format=%H .env",
            "git stash push .env",
            "git -C ~/.password-store log",
            "git -c core.sshCommand='ssh -i ~/.ssh/id_rsa' push",
            "openssl x509 -in tls.key -noout",
            "tar xf a.tar -C ~/.ssh",
            "tar xf a.tar --directory=.env",
            "tar czf x.tgz --exclude=.env .",
            "tar czf x.tgz --exclude .env --exclude .npmrc .",
            "tar --exclude .env -czf x.tgz .",
            "zip -r x.zip . -x .env .npmrc",
            "ssh -F ~/.ssh/config h",
            "fd .env",
            "rg --hidden .env src",
            "rg -- .env src",
            "foo https://h/docs/.env",
            "foo http://h/docs/.env",
            "helm upgrade x . --set tls.key=abc",
            "git commit -em x .env",
            "foo 'see ~/.aws/credentials'",
            "foo 'a\nb/.env'",
            "git check-ignore -v .env",
            "openssl genrsa -out s.key 2048",
            "kubectl get pod x -o jsonpath='{.metadata.key}'",
            "ssh -i ~/.ssh/id_rsa h",
            "ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519",
            "docker compose --env-file .env up -d",
            "docker run --env-file=.env app",
            "kubectl --kubeconfig ~/.kube/config get pods",
            "KUBECONFIG=~/.kube/config kubectl get pods",
            "node --env-file=.env app.js",
            "gh pr create --body 'explain .env handling'",
            "prettier --check .env.example",
            "open https://h/docs/.env",
            "if [ -f .env ]; then echo yes; fi",
            "for f in .env; do chmod 600 $f; done",
            "find . -name .env",
            "echo .env | xargs rm",
            "bash -c 'rm .env'",
            "Test-Path .env",
            "foo $(date)",
            "foo",
        ] {
            assert_silent(cmd);
        }
    }

    #[test]
    fn asks_when_a_glob_can_open_a_secret() {
        for cmd in [
            "cat .e*",
            "cat ~/.a*/cred*",
            "sudo cat ~/.ss[h]/id_rs?",
            "bash -c 'cat .e*'",
            "echo $(cat .e*)",
            "cat $(echo .e*)",
            "cat $(ls -d .e*)",
            "cat < .e*",
            "source .en?",
            "X=.e*; cat $X",
            "grep TOKEN .e*",
            "grep -e TOKEN .e*",
            "grep -eTOKEN .e*",
            "grep -eé .e*",
            "grep -reTOKEN .e*",
            "grep --regexp=TOKEN .e*",
            "grep -f/dev/null .e*",
            "grep --file=/dev/null .e*",
            "sed --expression=p .e*",
            "sed --expr=p .e*",
            "sed --expr p .e*",
            "awk --source=1 .e*",
            // GNU tools take options after the files.
            "grep .e* -e TOKEN",
            "grep .e* --regexp TOKEN",
            "sed .e* -n -e p",
            "jq .e* -f prog.jq",
            "jq .e* --from-file prog.jq",
            // `-f` names a file of its own.
            "grep -f .e* notes.txt",
            "grep -- -x .e*",
            "grep '' .e*",
            "grep - .e*",
            "grep 1 .e*",
            "grep -m 1 TOKEN .e*",
            "grep -m1 TOKEN .e*",
            "grep -A TOKEN .e*",
            "sed -m 1 .e*",
            "yq e .x .e*",
            "yq .x .e*",
            "jq e .e*",
            "sed -n p .e*",
            "jq . ~/.docker/*",
        ] {
            assert_ask(cmd);
        }
    }

    #[test]
    fn globs_that_are_not_secret_files_stay_silent() {
        for cmd in [
            "cat *",
            "cat src/*.rs",
            "head -n 5 *.md",
            // The first operand is a program, and `tr` takes no files.
            "grep '.*' notes.txt",
            "grep -rn '.*' src",
            "grep -e '.*' notes.txt",
            "sed -n '.*' notes.txt",
            "awk '.*' notes.txt",
            "jq '.*' a.json",
            "jq -er '.*' a.json",
            "yq e '.*' a.yaml",
            "yq -e eval-all '.*' a.yaml",
            "grep -m 1 '.*' notes.txt",
            "grep -rA 3 '.*' src",
            "grep notes.txt -e '.*'",
            "grep -- '.*' notes.txt",
            "grep --color=auto '.*' notes.txt",
            "grep",
            "yq e",
            "tr '.*' x",
            "git log | grep '.e*'",
            // Patterns given to other commands.
            "ls .e*",
            "wc -l $(find . -type f -not -path '*/.*')",
            "echo .e*; cat notes.txt",
        ] {
            assert_silent(cmd);
        }
    }

    #[test]
    fn asks_for_absolute_and_relative_path_reader_heads() {
        // Reader heads must match on basename: /bin/cat is still cat.
        assert_ask("/bin/cat ~/.ssh/id_rsa");
        assert_ask("/usr/bin/head -n 5 ~/.aws/credentials");
        assert_ask("./cat .env");
    }

    #[test]
    fn asks_for_redirected_stdin() {
        assert_ask("read -r LINE < .env");
        assert_ask("awk '{print}' < .env");
        assert_ask("cat <> .env");
        assert_ask("cat 1<>.env <&1");
        // An unrelated substitution must not hide the redirect.
        assert_ask("cat < .env; echo $(date)");
    }

    #[test]
    fn asks_for_sudo_cat() {
        assert_ask("sudo cat .env");
        assert_ask("sudo head -n 5 ~/.ssh/id_rsa");
    }

    #[test]
    fn asks_for_inner_bash_c() {
        assert_ask("bash -c 'cat .env'");
        assert_ask("bash -c 'cat < .env'");
    }

    #[test]
    fn asks_for_command_substitution_pessimistic() {
        // The substitution body is folded into the surrounding token,
        // so the outer reader head + the leaked sensitive substring
        // still satisfy the pessimistic-mode coexistence check.
        assert_ask("cat $(echo .env)");
        assert_ask("source $(printf %s .env.production)");
        // The reader behind a prefix wrapper counts too.
        assert_ask("sudo cat $(echo .env)");
        assert_ask("timeout 9 cat $(echo .env)");
    }

    #[test]
    fn gap_cmdsubst_outer_nonreader_surfaces_sensitive_token() {
        // ADR 0008: subst_argv re-entry surfaces inner `cat .env` so the
        // rule Asks even when the outer head is a non-reader.
        let cmd = "echo $(cat .env)";
        let input = bash(cmd);
        let facts = crate::facts::extract(&input);
        let bash_facts = facts.bash.as_ref().expect("bash facts");
        let outer = &bash_facts.segments[0].commands[0];
        assert_eq!(outer.head, "echo");
        assert!(
            outer
                .subst_argv
                .iter()
                .any(|a| a.head == "cat" && a.args.iter().any(|x| x == ".env")),
            "subst_argv should carry cat .env, got {:?}",
            outer.subst_argv
        );
        assert_ask(cmd);
        assert_ask("echo `cat .env`");
    }

    #[test]
    fn allows_benign_command_substitution() {
        assert_silent("echo $(date)");
        assert_silent("VERSION=$(git rev-parse HEAD)");
        assert_silent(r#"echo "backup of $(date).env-file""#);
    }

    #[test]
    fn asks_for_brace_expansion_dotenv() {
        assert_ask("cat {a,b}.env");
        assert_ask("head {x,y,z}.env");
        assert_ask("cat {.env,.env.local}");
        assert_ask("cat prefix{a,b}.env");
        assert_ask("tail -n 1 {app,web}.env.production");
    }

    #[test]
    fn gap_unicode_homoglyph_normalizes_or_flags() {
        // ADR 0007: Cyrillic homoglyph folds to dotenv → Ask.
        assert_ask("cat .\u{0435}nv"); // U+0435 CYRILLIC SMALL LETTER IE
    }

    #[test]
    fn asks_for_dd_in_either_direction() {
        // `dd if=.env of=/tmp/x` is a read; `dd if=/tmp/x of=.env` is a
        // write. Both surface a sensitive path on the argv so both Ask.
        // The Ask resolution is left to the user.
        assert_ask("dd if=.env of=/tmp/out");
        assert_ask("dd if=/tmp/in of=.env");
    }

    #[test]
    fn asks_for_absolute_path_ssh_config() {
        assert_ask("cat /home/user/.ssh/config");
        assert_ask("cat /root/.aws/credentials");
    }

    #[test]
    fn allows_non_reader_with_dotenv_arg() {
        assert_silent("rm .env");
        assert_silent("chmod 600 .env");
        assert_silent("ls -la .env");
    }

    #[test]
    fn allows_reader_without_sensitive_arg() {
        assert_silent("cat /repo/README.md");
        assert_silent("grep -r foo /repo/src");
        assert_silent("head -n 5 Cargo.toml");
    }

    #[test]
    fn allows_redirect_write_to_sensitive_path() {
        // Write-side redirects belong to sensitive-read (Write tool) —
        // this rule only fires on Stdin (`<`).
        assert_silent("echo X=1 > .env");
        assert_silent("echo X=1 >> .env");
    }

    #[test]
    fn allows_tee_into_sensitive_path() {
        // tee is a writer, not a reader. The shape `cat foo | tee .env`
        // is a write to `.env`; the reader judgement belongs to the
        // upstream `cat foo` (non-sensitive in this example).
        assert_silent("echo hi | tee .env");
    }

    #[test]
    fn allows_unrelated_segments_separated_by_semicolon() {
        // Each `;`-separated segment is judged independently; only
        // segments that themselves combine reader + sensitive fire.
        assert_silent("cat /repo/README.md; ls .env");
        assert_silent("ls -la; echo done");
    }

    #[test]
    fn asks_when_sensitive_segment_present_among_others() {
        // Even if other segments are unrelated, a single sensitive read
        // segment must fire.
        assert_ask("ls -la; cat .env; echo done");
    }

    #[test]
    fn ignores_non_bash_tools() {
        let input = HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({"command": "cat .env"}),
        };
        let facts = crate::facts::extract(&input);
        assert!(SensitiveBashRead.evaluate(&facts, &input).is_none());
    }

    #[test]
    fn metadata_matches_design() {
        assert!(!SensitiveBashRead.hard_deny());
        assert!(SensitiveBashRead.overridable());
        assert_eq!(SensitiveBashRead.severity(), Severity::High);
        assert_eq!(SensitiveBashRead.default_decision(), DecisionKind::Ask);
        assert_eq!(SensitiveBashRead.id(), RULE_ID);
    }

    use crate::testing::proptest::{
        arbitrary_command, bash_cmdsubst_outer_nonreader_sensitive, bash_command,
        bash_reader_brace_dotenv_command, dotenv_brace_token, non_bash_hook_input,
    };
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_non_bash_yields_none(input in non_bash_hook_input()) {
            prop_assert!(evaluate_for(&input).is_none());
        }

        #[test]
        fn pbt_evaluate_never_panics(cmd in arbitrary_command()) {
            let _ = evaluate_for(&bash(&cmd));
        }

        #[test]
        fn pbt_only_emits_ask_with_correct_id(cmd in bash_command()) {
            let input = bash(&cmd);
            if let Some(d) = evaluate_for(&input) {
                match d {
                    Decision::Ask { rule_id, .. } => prop_assert_eq!(rule_id, RULE_ID),
                    other => prop_assert!(false, "expected Ask, got {other:?}"),
                }
            }
        }

        // Reader + brace dotenv argv token must always Ask.
        #[test]
        fn pbt_reader_brace_dotenv_always_asks(cmd in bash_reader_brace_dotenv_command()) {
            let input = bash(&cmd);
            let d = evaluate_for(&input);
            prop_assert!(
                matches!(d, Some(Decision::Ask { ref rule_id, .. }) if rule_id == RULE_ID),
                "expected Ask for {cmd:?}, got {d:?}",
            );
        }

        // ADR 0008: outer non-reader + subst body reader×sensitive ⇒ Ask.
        #[test]
        fn pbt_cmdsubst_outer_nonreader_sensitive_asks(
            cmd in bash_cmdsubst_outer_nonreader_sensitive()
        ) {
            let input = bash(&cmd);
            let d = evaluate_for(&input);
            prop_assert!(
                matches!(d, Some(Decision::Ask { ref rule_id, .. }) if rule_id == RULE_ID),
                "expected Ask for {cmd:?}, got {d:?}",
            );
        }

        // Parsed argv must surface the brace token for regex matching.
        #[test]
        fn pbt_brace_dotenv_surfaces_on_argv(token in dotenv_brace_token()) {
            let cmd = format!("cat {token}");
            let facts = crate::facts::extract(&bash(&cmd));
            let bash_facts = facts.bash.as_ref().expect("bash facts");
            let surfaces = bash_facts.commands().iter().any(|argv| {
                crate::rules::patterns::argv_references_sensitive(argv)
            });
            prop_assert!(surfaces, "argv did not reference sensitive for {cmd:?}");
        }

        // A command on neither list asks, with or without other arguments.
        #[test]
        fn pbt_unknown_heads_ask(
            head in "zz[a-z0-9]{0,5}",
            args in proptest::collection::vec("[a-z0-9_]{1,8}", 0..3),
        ) {
            let args = args.join(" ");
            let secret = evaluate_for(&bash(&format!("{head} {args} .env")));
            let plain = evaluate_for(&bash(&format!("{head} {args}")));
            prop_assert!(secret.is_some() && plain.is_none(), "{head} {args}");
        }
    }
}
