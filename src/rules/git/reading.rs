//! What git makes of the words after its subcommand.
//!
//! The matchers ask whether a dangerous word is present, so they also fire
//! on one that is another option's value (`commit -m --no-verify`), that a
//! later word cancels (`push --force --no-force`) or that names a file
//! (`reset -- --hard`). [`fires`] lets such a command through, but only
//! when the command line leaves no doubt: every word is spelled out and
//! every option is listed here. Otherwise being present is enough.
//!
//! `formal/tla/GitArgv.tla` and `GitWords.tla` model both halves.

use std::collections::HashSet;

use crate::facts::shell::{Argv, Bash, head_basename, unwrap_all_prefix_wrappers};
use crate::hook_input::HookInput;

use super::argv::{args_after_subcommand, git_subcommand};

/// Whether a git command in `bash` triggers `matcher`.
pub(super) fn fires(bash: &Bash, input: &HookInput, matcher: impl Fn(&Argv) -> bool) -> bool {
    let mut hits = bash
        .commands()
        .into_iter()
        // Nested prefix wrappers (`sudo env git …`) are judged by the
        // command they run.
        .filter(|cmd| matcher(&unwrap_all_prefix_wrappers(cmd)))
        .peekable();
    if hits.peek().is_none() {
        return false;
    }
    let literal = literal_commands(bash, input);
    hits.any(|cmd| {
        !literal.contains(&std::ptr::from_ref(cmd))
            || as_git_reads(cmd).is_none_or(|read| matcher(&read))
    })
}

/// The commands that get exactly the arguments the parser shows. Not one
/// that `xargs`, `bash -c` or an alias runs, and none at all when the line
/// holds anything a shell rewrites: a variable may be empty, or stand for a
/// different word in each round of a loop.
fn literal_commands(bash: &Bash, input: &HookInput) -> HashSet<*const Argv> {
    let spelled_out = input.tool_name == "Bash" && input.bash_command().is_some_and(is_spelled_out);
    let commands = bash.segments.iter().flat_map(|p| &p.commands);
    let is_inert = |cmd: &Argv| INERT_HEADS.contains(&head_basename(&cmd.head));
    if !spelled_out || !commands.clone().all(is_inert) {
        return HashSet::new();
    }
    commands.map(std::ptr::from_ref).collect()
}

/// Whether every command `bash` holds gets exactly the arguments shown.
pub(crate) fn is_literal(bash: &Bash, input: &HookInput) -> bool {
    let commands = literal_commands(bash, input);
    !commands.is_empty() && commands.len() == bash.commands().len()
}

/// Commands that leave the shell as it was. Any other may be one that
/// makes `git` an alias or a function, or changes how the shell reads words
/// (`set -k`).
const INERT_HEADS: &[&str] = &[
    "cat", "cd", "echo", "git", "grep", "head", "ls", "tail", "true",
];

/// The only redirect read here. What bash and the parser take for the words
/// around others differs (`-m 99999999999>x`, `-m >&2>x`).
const STDERR_TO_STDOUT: &str = "2>&1";

/// Whether the shell passes every word of `command` on as written. Anything
/// not known to be inert counts as rewritten.
fn is_spelled_out(command: &str) -> bool {
    if command.len() > LINE_MAX {
        return false;
    }
    let mut quote = None;
    let mut previous = ' ';
    let mut rest = command.chars();
    while let Some(c) = rest.next() {
        let inert = match quote {
            Some('\'') => true,
            Some(_) => !matches!(c, '$' | '`' | '\\'),
            None => match c {
                // `HEAD~1`, but not `~` or `X=~`.
                '~' => previous.is_ascii_alphanumeric(),
                '2' if matches!(previous, ' ' | '\t') && rest.as_str().starts_with('>') => {
                    let after = rest.as_str().strip_prefix(&STDERR_TO_STDOUT[1..]);
                    let ends = |after: &&str| {
                        after.is_empty() || after.starts_with([' ', '\t', '\n', ';', '|'])
                    };
                    let Some(after) = after.filter(ends) else {
                        return false;
                    };
                    rest = after.chars();
                    true
                },
                _ => c.is_ascii_alphanumeric() || " \t\n'\"-_./:=+,@%^&;|".contains(c),
            },
        };
        if !inert {
            return false;
        }
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
        }
        previous = c;
    }
    quote.is_none()
}

/// Longer command lines are not read: [`Grammar::read`] is quadratic in the
/// number of options, and a hook that runs into its timeout stops nothing.
const LINE_MAX: usize = 4096;

/// The options of one subcommand. Names are exact: git also takes
/// prefixes, but a command that uses one is left to the matchers.
struct Grammar {
    flags: &'static [&'static str],
    /// Long options whose value is the next word unless attached.
    values: &'static [&'static str],
    /// Long options that only take an attached value, if any.
    optional: &'static [&'static str],
    /// Short options and the long name each stands for.
    shorts: &'static [(char, &'static str)],
}

const PUSH: Grammar = Grammar {
    flags: &[
        "all",
        "atomic",
        "branches",
        "delete",
        "dry-run",
        "follow-tags",
        "force",
        "force-if-includes",
        "ipv4",
        "ipv6",
        "mirror",
        "no-atomic",
        "no-delete",
        "no-dry-run",
        "no-follow-tags",
        "no-force",
        "no-force-if-includes",
        "no-force-with-lease",
        "no-mirror",
        "no-progress",
        "no-prune",
        "no-quiet",
        "no-signed",
        "no-tags",
        "no-thin",
        "no-verify",
        "porcelain",
        "progress",
        "prune",
        "quiet",
        "set-upstream",
        "tags",
        "thin",
        "verbose",
        "verify",
    ],
    values: &["exec", "push-option", "receive-pack", "repo"],
    optional: &["force-with-lease", "signed"],
    shorts: &[
        ('4', "ipv4"),
        ('6', "ipv6"),
        ('d', "delete"),
        ('f', "force"),
        ('n', "dry-run"),
        ('o', "push-option"),
        ('q', "quiet"),
        ('u', "set-upstream"),
        ('v', "verbose"),
    ],
};

const COMMIT: Grammar = Grammar {
    flags: &[
        "all",
        "allow-empty",
        "allow-empty-message",
        "amend",
        "branch",
        "dry-run",
        "edit",
        "include",
        "no-edit",
        "no-gpg-sign",
        "no-post-rewrite",
        "no-signoff",
        "no-status",
        "no-verify",
        "null",
        "only",
        "patch",
        "quiet",
        "reset-author",
        "short",
        "signoff",
        "status",
        "verbose",
        "verify",
    ],
    values: &[
        "author",
        "cleanup",
        "date",
        "file",
        "fixup",
        "message",
        "pathspec-from-file",
        "reedit-message",
        "reuse-message",
        "squash",
        "template",
        "trailer",
    ],
    optional: &["gpg-sign", "untracked-files"],
    shorts: &[
        ('C', "reuse-message"),
        ('F', "file"),
        ('S', "gpg-sign"),
        ('a', "all"),
        ('c', "reedit-message"),
        ('e', "edit"),
        ('i', "include"),
        ('m', "message"),
        ('n', "no-verify"),
        ('o', "only"),
        ('p', "patch"),
        ('q', "quiet"),
        ('s', "signoff"),
        ('t', "template"),
        ('u', "untracked-files"),
        ('v', "verbose"),
        ('z', "null"),
    ],
};

const RESET: Grammar = Grammar {
    flags: &[
        "hard",
        "intent-to-add",
        "keep",
        "merge",
        "mixed",
        "no-quiet",
        "no-refresh",
        "patch",
        "quiet",
        "refresh",
        "soft",
    ],
    values: &[],
    optional: &[],
    shorts: &[('N', "intent-to-add"), ('p', "patch"), ('q', "quiet")],
};

const REFLOG: Grammar = Grammar {
    flags: &[
        "all",
        "dry-run",
        "no-dry-run",
        "rewrite",
        "stale-fix",
        "updateref",
        "verbose",
    ],
    values: &["expire", "expire-unreachable"],
    optional: &[],
    shorts: &[('n', "dry-run")],
};

/// `git stash` verbs other than `clear`. Words after them are their own.
const OTHER_STASH_VERBS: &[&str] = &[
    "apply", "branch", "create", "drop", "list", "pop", "push", "save", "show", "store",
];

/// `argv` with only the words that have an effect, short options and
/// separate values spelled as `--name=value`. `None` when that is not clear.
fn as_git_reads(argv: &Argv) -> Option<Argv> {
    let sub = git_subcommand(argv)?;
    let words = args_after_subcommand(argv);
    let first = words.first().copied();
    let read = match sub {
        // git runs `git help` instead, but only for this exact place.
        "push" | "commit" | "reset" | "stash" | "reflog" if first == Some("--help") => Vec::new(),
        "push" => {
            let mut read = PUSH.read(&words)?;
            if read.iter().any(|word| word == "--dry-run") {
                // The hook still runs, or not.
                read.retain(|word| word == "--no-verify");
            }
            read
        },
        "commit" => COMMIT.read(&words)?,
        "reset" => RESET.read(&words)?,
        "stash" if OTHER_STASH_VERBS.contains(&first?) => Vec::new(),
        "reflog" if matches!(first?, "expire" | "delete") => {
            let read = REFLOG.read(&words)?;
            // Before git 2.37 the first ref after the verb ended the options.
            let mut options = read.iter().skip(1).take_while(|w| w.starts_with("--"));
            if options.any(|word| word == "--dry-run") {
                Vec::new()
            } else {
                read
            }
        },
        _ => return None,
    };
    let globals = argv.args.len() - words.len();
    let mut out = argv.clone();
    out.args.truncate(globals);
    out.args.extend(read);
    Some(out)
}

impl Grammar {
    /// `words` as git's parse-options reads them, or `None` at the first
    /// one not listed: it might take the next word as its value.
    fn read(&self, words: &[&str]) -> Option<Vec<String>> {
        let mut out = Vec::new();
        let mut words = words.iter().copied();
        while let Some(word) = words.next() {
            if word == "--" {
                // What looks like an option is an operand from here on.
                out.extend(words.filter(|w| !w.starts_with('-')).map(String::from));
                break;
            }
            if let Some(long) = word.strip_prefix("--") {
                let (name, attached) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (long, None),
                };
                self.apply(name, attached, &mut words, &mut out)?;
            } else if let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty()) {
                self.read_cluster(cluster, &mut words, &mut out)?;
            } else {
                out.push(word.to_owned());
            }
        }
        Some(out)
    }

    fn read_cluster<'a>(
        &self,
        cluster: &'a str,
        words: &mut impl Iterator<Item = &'a str>,
        out: &mut Vec<String>,
    ) -> Option<()> {
        let mut letters = cluster.chars();
        while let Some(letter) = letters.next() {
            let (_, name) = self.shorts.iter().find(|(short, _)| *short == letter)?;
            if self.flags.contains(name) {
                self.apply(name, None, words, out)?;
                continue;
            }
            // The rest of the cluster is the value.
            let rest = Some(letters.as_str()).filter(|rest| !rest.is_empty());
            return self.apply(name, rest, words, out);
        }
        Some(())
    }

    /// Record the option `name`. It cancels its opposite.
    fn apply<'a>(
        &self,
        name: &str,
        attached: Option<&'a str>,
        words: &mut impl Iterator<Item = &'a str>,
        out: &mut Vec<String>,
    ) -> Option<()> {
        let value = if self.values.contains(&name) {
            Some(attached.or_else(|| words.next())?)
        } else if self.optional.contains(&name)
            || (self.flags.contains(&name) && attached.is_none())
        {
            attached
        } else {
            return None;
        };
        let opposite = name.strip_prefix("no-").map_or_else(
            || format!("--no-{name}"),
            |positive| format!("--{positive}"),
        );
        out.retain(|word| word.split('=').next() != Some(opposite.as_str()));
        out.push(value.map_or_else(|| format!("--{name}"), |value| format!("--{name}={value}")));
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(command: &str) -> Option<Vec<String>> {
        let bash = crate::facts::shell::parse(command);
        as_git_reads(&bash.segments[0].commands[0]).map(|argv| argv.args)
    }

    /// Whether `word` is in the arguments of any command, as git reads them.
    fn finds(tool: &str, command: &str, word: &str) -> bool {
        let input = HookInput {
            tool_name: tool.into(),
            tool_input: serde_json::json!({ "command": command }),
        };
        let bash = crate::facts::shell::parse(command);
        fires(&bash, &input, |argv| argv.args.iter().any(|a| a == word))
    }

    #[test]
    fn reads_values_clusters_and_opposites() {
        for (command, want) in [
            ("git commit -m --no-verify", "commit --message=--no-verify"),
            ("git commit -am x f", "commit --all --message=x f"),
            ("git commit -anmx", "commit --all --no-verify --message=x"),
            (
                "git commit -Sn -un",
                "commit --gpg-sign=n --untracked-files=n",
            ),
            ("git commit -S -n", "commit --gpg-sign --no-verify"),
            ("git commit --no-verify --verify", "commit --verify"),
            ("git commit --verify --no-verify", "commit --no-verify"),
            ("git commit -- --no-verify f", "commit f"),
            (
                "git push --force-with-lease=a:b --no-force-with-lease",
                "push --no-force-with-lease",
            ),
            (
                "git push --force --no-force-with-lease",
                "push --force --no-force-with-lease",
            ),
            (
                "git push --force --dry-run --no-verify +x",
                "push --no-verify",
            ),
            ("git push -nf --no-dry-run", "push --force --no-dry-run"),
            ("git push -- +x", "push +x"),
            (
                "git -C push push -o --force x",
                "-C push push --push-option=--force x",
            ),
            ("git push --help --force", "push"),
            ("git reset -q - -- --hard", "reset --quiet -"),
            ("git stash push clear", "stash"),
            (
                "git reflog expire --expire now --all",
                "reflog expire --expire=now --all",
            ),
            ("git reflog expire --expire=now -n", "reflog"),
            ("git reflog delete --dry-run x", "reflog"),
            ("git reflog delete x --dry-run", "reflog delete x --dry-run"),
        ] {
            let want: Vec<String> = want.split(' ').map(String::from).collect();
            assert_eq!(read(command), Some(want), "{command}");
        }
    }

    #[test]
    fn gives_up_on_anything_not_listed() {
        for command in [
            "git commit --unknown -m --no-verify",
            "git commit --mess --no-verify",
            "git commit -Um --no-verify",
            "git commit -m",
            "git commit --all=x",
            "git commit --end-of-options --no-verify",
            "git commit --verify=x",
            "git push --no-forc --force",
            "git push --force --help",
            "git reset --pathspec-from-file f",
            "git stash",
            "git stash clear",
            "git stash -m clear",
            "git reflog",
            "git reflog show -n",
            "git clean -- -x",
            "git merge -m --no-verify",
            "git --version",
        ] {
            assert_eq!(read(command), None, "{command}");
        }
    }

    #[test]
    fn gives_up_on_very_long_lines() {
        let line = |len| format!("{:len$}", "git commit -m --no-verify");
        assert!(!finds("Bash", &line(LINE_MAX), "--no-verify"));
        assert!(finds("Bash", &line(LINE_MAX + 1), "--no-verify"));
    }

    #[test]
    fn trusts_only_words_the_shell_leaves_alone() {
        for command in [
            "git commit -m --no-verify",
            "git commit -m '$x `y` \\ (#1)' --message \"a; b\" -m --no-verify",
            "cd a && /usr/bin/git commit HEAD~1 -m --no-verify 2>&1 | cat",
            "git commit -m --no-verify 2>&1; git status 2>&1\n",
            "git commit -m 2 -m --no-verify\t2>&1",
        ] {
            assert!(!finds("Bash", command, "--no-verify"), "{command}");
            assert!(finds("PowerShell", command, "--no-verify"), "{command}");
        }
        for command in [
            "git commit -m $x -m --no-verify",
            "git commit -m \"$x\" -m --no-verify",
            "git commit -m \"`x`\" -m --no-verify",
            "git commit -m \"\\n\" -m --no-verify",
            "git commit -m a*b -m --no-verify",
            "git commit ~ -m --no-verify",
            "HOME=~x git commit -m --no-verify",
            "git commit -m --no-verify '",
            "git commit -m --no-verify # x",
            "sudo git commit -m --no-verify",
            "bash -c 'git commit -m --no-verify'",
            "echo x | xargs git commit -m --no-verify",
            "alias git=x; git commit -m --no-verify",
            "eval 'git() { x; }'; git commit -m --no-verify",
            "set -k; git commit -F A=1 -m --no-verify",
            "A=1; git commit -m --no-verify",
            "git commit -m --no-verify > x",
            "git commit -m 99999999999>x --no-verify",
            "git commit -m >&2>x -m --no-verify",
            "git commit -F x 2>&1>y -m --no-verify",
            "git commit -m --no-verify 2>&12",
            "git commit -m2>&1 --no-verify",
            "git commit -m --no-verify 2>x",
            // One harmless command does not vouch for the next.
            "git commit -m --no-verify; git commit --no-verify",
        ] {
            assert!(finds("Bash", command, "--no-verify"), "{command}");
        }
    }
}
