//! `core.workspace` v1 — restrict tool I/O to a configured set of
//! workspace boundaries.
//!
//! `outside-access` denies any `Read` / `Edit` / `Write` / `apply_patch`
//! / MCP `path` / Bash redirect target / Bash reader or writer file
//! operand (`cat FILE`, `cp SRC DST`, `tee FILE`, `dd of=FILE`) whose
//! canonical destination falls outside the boundary set. The boundary
//! set comes from the engine's `repo_root` plus
//! `packs.core.workspace.additionalWorkspaces` from the merged config.
//!
//! Path resolution applies `canonicalize` to both candidate and
//! boundary so symlinks and `..` traversals are collapsed before the
//! prefix check; non-existent leaves fall back to climbing the ancestor
//! chain (see `crate::facts::path::resolve_for_containment`). Prefix
//! matching uses [`std::path::Path::starts_with`] (component-wise) so `/work-evil`
//! cannot impersonate `/work`.
//!
//! The pack ships disabled by default — Read inclusion would otherwise
//! block reads of external libraries (`~/.cargo/registry/...`,
//! `/usr/include`) for projects that have not opted in. Enable via
//! `packs.core.workspace.enabled: true` in `.ptuf.yaml`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::config::scope::SystemEnv;
use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::path::{self, PathFact, PathOrigin, PathTool};
use crate::facts::shell::{
    Argv, Bash, Redirect, RedirectOp, find_start_paths, long_flag_matches,
    short_flag_cluster_contains, unwrap_all_prefix_wrappers,
};
use crate::facts::workdir::{self, Place, UNREAD, Visit};
use crate::facts::{Facts, patch};
use crate::hook_input::{HookInput, WORKDIR_KEYS};
use crate::reason;

use super::ConfigRule;
use super::sensitive_bash_read::READER_HEADS;
use super::sensitive_link::sources_and_target;

const RULE_ID: &str = "core.workspace.outside-access";

pub(crate) struct OutsideAccessRule;

pub(crate) static OUTSIDE_ACCESS_RULE: OutsideAccessRule = OutsideAccessRule;

impl ConfigRule for OutsideAccessRule {
    fn id(&self) -> &str {
        RULE_ID
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Deny
    }

    fn evaluate(&self, facts: &Facts, input: &HookInput) -> Option<Decision> {
        if facts.workspaces.is_empty() {
            return None;
        }
        if let Some(outside) = outside_after_moving(facts, input) {
            return Some(outside);
        }
        let bash = facts.bash.as_ref();
        let entered = bash.is_some_and(only_enters);
        // From where the command runs. A path the shell still changes (`$X`)
        // was not really read there.
        let judged =
            |fact: &PathFact| entered && !fact.expanded.has_root() && path::is_plain_relative(fact);
        let operands = bash_file_operands(bash);
        facts
            .paths
            .iter()
            .chain(facts.bash_redirects.iter())
            .chain(operands.iter())
            .filter(|fact| !judged(fact))
            .find_map(|fact| {
                let resolved = path::resolve_for_containment(fact);
                (!path::is_within_workspace(&resolved, &facts.workspaces))
                    .then(|| deny(fact, &resolved, &facts.workspaces))
            })
    }
}

/// Bash commands whose positional arguments are files they create,
/// modify, move, or delete.
const WRITER_HEADS: &[&str] = &[
    "cp", "mv", "tee", "ln", "install", "rsync", "touch", "mkdir", "rm", "rmdir", "unlink",
    "chmod", "chown", "chgrp", "truncate", "shred", "sponge",
];

/// Reader heads whose first positional argument is a pattern or a
/// script, not a file.
const PATTERN_FIRST_HEADS: &[&str] = &["grep", "egrep", "fgrep", "awk", "gawk", "mawk", "sed"];

/// Reader heads that take no file operands at all.
const NO_FILE_HEADS: &[&str] = &["tr"];

/// File operands of every reader / writer command in a Bash line, as
/// path facts. `Bash::commands()` already flattens `bash -c`, `xargs`,
/// `find -exec` and command substitutions; prefix wrappers (`sudo`,
/// `env`, `nice`, …) are peeled here.
fn bash_file_operands(bash: Option<&Bash>) -> Vec<PathFact> {
    let commands = bash.map(Bash::commands).unwrap_or_default();
    let settled = bash.is_some_and(is_settled);
    commands
        .into_iter()
        .filter_map(|argv| {
            let argv = unwrap_all_prefix_wrappers(argv);
            let (tool, operands) = file_operands(&argv)?;
            Some(
                operands
                    .iter()
                    .flat_map(|operand| operand.facts(tool, None, settled))
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect()
}

/// A file a command names.
#[derive(Clone, Copy)]
struct Operand<'a> {
    raw: &'a str,
    role: Role<'a>,
}

#[derive(Clone, Copy)]
enum Role<'a> {
    /// The file the name leads to.
    File,
    /// The name itself: `rm` and `mv` do not follow a link.
    Entry,
    /// The text of a symbolic link that `ln` puts at the given place. It is
    /// read from there, not from where the command runs.
    LinkText(&'a str),
}

impl<'a> Operand<'a> {
    const fn file(raw: &'a str) -> Self {
        Self {
            raw,
            role: Role::File,
        }
    }

    const fn entry(raw: &'a str) -> Self {
        Self {
            raw,
            role: Role::Entry,
        }
    }

    /// What it names for a command that runs in `dir`: more than one path
    /// if the disk does not tell where a link goes. See [`is_settled`].
    fn facts(self, tool: PathTool, dir: Option<&Path>, settled: bool) -> Vec<PathFact> {
        let fact = |raw: String, dir| {
            PathFact::from_raw(raw, tool, PathOrigin::BashArgument, dir, &SystemEnv)
        };
        let as_written = fact(self.raw.to_owned(), dir);
        // `as_written`, for another path.
        let instead = |path: &Path| PathFact {
            raw: self.raw.to_owned(),
            ..fact(path.to_string_lossy().into_owned(), None)
        };
        match self.role {
            Role::Entry if as_written.absolute.is_symlink() && !as_written.absolute.exists() => {
                let folder = as_written.absolute.parent();
                let folder = folder.filter(|folder| !folder.as_os_str().is_empty());
                vec![instead(folder.unwrap_or_else(|| Path::new(".")))]
            },
            // `$X` is no less unknown behind the folder of the link.
            Role::LinkText(link) if path::is_plain_relative(&as_written) => {
                let at = path::resolve_with_env(link, dir, &SystemEnv);
                let into = at.is_dir() || link.ends_with('/');
                // `ln -n` and `ln -T` replace a link to a directory.
                let beside = (!into || at.is_symlink()).then(|| at.parent()).flatten();
                into.then_some(at.as_path())
                    .into_iter()
                    .chain(beside)
                    .map(|folder| instead(&folder.join(self.raw)))
                    .chain((!settled).then_some(as_written))
                    .collect()
            },
            _ => vec![as_written],
        }
    }
}

/// The files `argv`, which has no prefix wrappers, names.
fn file_operands(argv: &Argv) -> Option<(PathTool, Vec<Operand<'_>>)> {
    let head = argv.head_basename();
    if head == "find" {
        // The parser drops a trailing `{}`, and what is left of `chmod 600
        // {}` reads as a file in the workspace.
        let tool = argv.inner_argv.iter().find_map(|run| {
            let run = unwrap_all_prefix_wrappers(run);
            let (tool, operands) = file_operands(&run)?;
            (!operands.is_empty()).then_some(tool)
        })?;
        let starts = find_start_paths(argv).into_iter().map(Operand::file);
        return Some((tool, starts.collect()));
    }
    let tool = if WRITER_HEADS.contains(&head) {
        PathTool::Write
    } else if READER_HEADS.contains(&head) && !NO_FILE_HEADS.contains(&head) {
        PathTool::Read
    } else {
        return None;
    };
    let mut operands: Vec<Operand<'_>> = if head == "dd" {
        argv.args
            .iter()
            .filter_map(|a| a.strip_prefix("if=").or_else(|| a.strip_prefix("of=")))
            .map(Operand::file)
            .collect()
    } else if head == "ln" && writes_link_text(&argv.args) {
        let (texts, target) = sources_and_target(&argv.args);
        let role = Role::LinkText(target.unwrap_or("."));
        texts
            .into_iter()
            .map(|raw| Operand { raw, role })
            .chain(target.map(Operand::entry))
            .collect()
    } else {
        // An empty pattern is still the pattern (`grep '' FILE`, `sed ''
        // FILE`). After an option of awk / sed it is that option's value
        // (`awk -F ''`, BSD `sed -i ''`).
        let empty_pattern = argv
            .args
            .iter()
            .position(|a| !a.starts_with('-'))
            .is_some_and(|i| argv.args[i].is_empty() && (i == 0 || head.ends_with("grep")));
        let skip = usize::from(PATTERN_FIRST_HEADS.contains(&head) && !empty_pattern);
        let operand = match head {
            "rm" | "unlink" | "mv" => Operand::entry,
            _ => Operand::file,
        };
        argv.positional().skip(skip).map(operand).collect()
    };
    operands.retain(|operand| !operand.raw.is_empty() && operand.raw != "-");
    Some((tool, operands))
}

/// Whether `ln` writes its sources into symbolic links as they are: `-s`,
/// without the `-r` that converts them.
fn writes_link_text(args: &[String]) -> bool {
    let (mut symbolic, mut relative) = (false, false);
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next().filter(|arg| *arg != "--") {
        if let Some(long) = arg.strip_prefix("--") {
            symbolic |= long_flag_matches(arg, "symbolic");
            relative |= long_flag_matches(arg, "relative");
            if !long.contains('=') && (long.starts_with('t') || long.starts_with("su")) {
                args.next();
            }
            continue;
        }
        // What follows `-t` or `-S` in a cluster, or else the next word, is
        // its value.
        let (flags, value) = arg.split_once(['t', 'S']).unwrap_or((arg, "none"));
        symbolic |= short_flag_cluster_contains(flags, 's');
        relative |= short_flag_cluster_contains(flags, 'r');
        if arg.starts_with('-') && value.is_empty() {
            args.next();
        }
    }
    symbolic && !relative
}

/// Patch paths judged in one line, each once per `apply_patch`. Past these
/// the hook could outlast its timeout.
const MAX_PATCHED: usize = 10_000;

/// A relative path that leaves the workspace because its command runs in
/// another directory (`cd /etc && cat passwd`, or the payload's `workdir`).
fn outside_after_moving(facts: &Facts, input: &HookInput) -> Option<Decision> {
    let bash = facts.bash.as_ref()?;
    let here = std::env::current_dir().ok();
    let mut starts: Vec<Option<PathBuf>> = WORKDIR_KEYS
        .iter()
        .filter_map(|key| input.workdir(key, here.as_deref()).map(Some))
        .collect();
    let moves = workdir::moves(bash);
    if moves {
        starts.push(here);
    }
    if starts.is_empty() {
        return None;
    }
    let command = input.posix_command()?;
    let settled = is_settled(bash);
    let fd_copies = fd_copies(&command);
    // Which patch goes to which `apply_patch` is not told apart.
    let paths = facts.paths.iter();
    let patched: Vec<&PathFact> = paths
        .filter(|fact| fact.origin == PathOrigin::ApplyPatch)
        .collect();
    let mut left = MAX_PATCHED;
    let mut found = None;
    for start in starts {
        workdir::walk(&command, bash, start, &mut |visit| {
            if found.is_some() {
                return;
            }
            let (places, (tool, operands)) = match visit {
                Visit::Command(command) if patch::is_invoked_by(command.argv) => {
                    if patched.len() > left {
                        let first = patched.first();
                        found = first.map(|fact| deny(fact, &fact.absolute, &facts.workspaces));
                        return;
                    }
                    left -= patched.len();
                    let operands = patched.iter().map(|fact| Operand::file(&fact.raw));
                    (command.places, (PathTool::ApplyPatch, operands.collect()))
                },
                Visit::Command(command) => match file_operands(command.argv) {
                    Some(found) => (command.places, found),
                    None => return,
                },
                // `Facts::bash_redirects` knows where the line starts.
                Visit::Redirect {
                    redirect, places, ..
                } if moves && names_file(redirect, &fd_copies) => (
                    places,
                    (PathTool::Write, vec![Operand::file(&redirect.target)]),
                ),
                Visit::Redirect { .. } => return,
            };
            found = places
                .iter()
                .flat_map(|place| operands.iter().map(move |operand| (place, *operand)))
                .flat_map(|(place, operand)| facts_from(place, operand, tool, settled))
                .find_map(|fact| {
                    let resolved = path::climb_and_canonicalize(&fact.canonical_or_raw);
                    (!path::is_within_workspace(&resolved, &facts.workspaces))
                        .then(|| deny(&fact, &resolved, &facts.workspaces))
                });
        });
    }
    found
}

/// Whether `redirect` goes to a file. The parser drops the `&` of `2>&1`.
fn names_file(redirect: &Redirect, fd_copies: &HashSet<&str>) -> bool {
    let target = redirect.target.as_str();
    redirect.op != RedirectOp::Heredoc && !target.is_empty() && !fd_copies.contains(target)
}

/// What a line may copy file descriptors from: the `1` of `2>&1`, the `-`
/// of `3>&-`. `echo x > 1` next to one is taken for a copy too.
fn fd_copies(command: &str) -> HashSet<&str> {
    command
        .split('&')
        .skip(1)
        .map(|rest| {
            let rest = rest.trim_start_matches([' ', '\t']);
            let end = rest.find(|c: char| !c.is_ascii_digit() && c != '-');
            &rest[..end.unwrap_or(rest.len())]
        })
        .collect()
}

/// `operand` as a command in `place` reads it, if that depends on `place`.
fn facts_from(place: &Place, operand: Operand<'_>, tool: PathTool, settled: bool) -> Vec<PathFact> {
    let raw = operand.raw.replace(UNREAD, "{}");
    let link;
    let role = match operand.role {
        Role::LinkText(at) => {
            link = at.replace(UNREAD, "{}");
            Role::LinkText(&link)
        },
        role => role,
    };
    let operand = Operand { raw: &raw, role };
    // `cd "$X"`, `cd src/$X` and `cd l*` can lead anywhere. A name that
    // exists where the line starts is taken to be that one, as it was
    // before directories were followed.
    let known = place.cwd.as_deref().filter(|_| !place.lost).filter(|cwd| {
        !cwd.to_string_lossy()
            .contains(['$', '`', '*', '?', '[', '{'])
            || cwd.is_dir()
    });
    let mut as_written = operand.facts(tool, None, settled);
    as_written.retain(|fact| !fact.expanded.has_root());
    if as_written.is_empty() {
        return as_written;
    }
    match known {
        Some(cwd) => operand.facts(tool, Some(cwd), settled),
        None => as_written,
    }
}

/// Whether the line is `cd DIR && COMMAND`, which leaves no doubt where the
/// command runs. In a longer one a loop, a function or an earlier command
/// (`rmdir DIR`, `export CDPATH=..`) can make `cd` lead elsewhere, so the
/// relative paths are judged from where the line starts too.
fn only_enters(bash: &Bash) -> bool {
    matches!(
        bash.commands().as_slice(),
        [cd, _] if cd.head == "cd" && cd.env_assignments.is_empty()
    )
}

/// Whether no other command of the line can change the directories that a
/// path of it goes through.
fn is_settled(bash: &Bash) -> bool {
    bash.commands().len() == 1 || only_enters(bash)
}

fn deny(fact: &PathFact, resolved: &Path, workspaces: &[PathBuf]) -> Decision {
    Decision::Deny {
        rule_id: RULE_ID.into(),
        reason: build_reason(fact, resolved, workspaces),
    }
}

fn build_reason(fact: &PathFact, resolved: &Path, workspaces: &[PathBuf]) -> String {
    let workspace_list = workspaces
        .iter()
        .map(|w| w.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let problem = format!(
        "Path {raw:?} (resolved {resolved}) falls outside the configured workspace \
         boundaries [{workspace_list}]. core.workspace.outside-access blocks reads \
         and writes that escape the project root.",
        raw = fact.raw,
        resolved = resolved.display(),
    );
    reason::build(
        RULE_ID,
        &problem,
        &[
            "Move the file under the project root or a directory listed in \
             packs.core.workspace.additionalWorkspaces.",
            "Add packs.core.workspace.additionalWorkspaces: [<path>] to .ptuf.yaml \
             if this destination is intentionally shared.",
            "Disable the rule for this repo with packs.core.workspace.enabled: false \
             when external access is the norm.",
        ],
    )
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::facts::path::{PathFact, PathOrigin, PathTool, canonicalize};
    use crate::testing::bash_path;
    use std::path::PathBuf;

    fn read_input(p: &str) -> HookInput {
        HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({ "file_path": p }),
        }
    }

    fn write_input(p: &str) -> HookInput {
        HookInput {
            tool_name: "Write".into(),
            tool_input: serde_json::json!({ "file_path": p, "content": "x" }),
        }
    }

    fn facts_with_workspaces(input: &HookInput, workspaces: Vec<PathBuf>) -> Facts {
        // macOS `/var/folders/...` is a symlink to `/private/var/folders/...`.
        // `tempfile::TempDir::path()` returns the un-canonicalized form, but
        // the rule's `PathFact` canonicalizes its target — so the workspace
        // boundary check would compare `/private/var/folders/...` (resolved
        // input) against `/var/folders/...` (workspace) and report a false
        // Deny. Canonicalize each workspace path here so both sides share
        // the same resolved form. Falls back to the original path when the
        // directory does not exist (proptest passes synthetic paths).
        let mut f = crate::facts::extract(input);
        f.workspaces = workspaces
            .into_iter()
            .map(|w| canonicalize(&w).unwrap_or(w))
            .collect();
        f
    }

    #[test]
    fn skips_when_no_workspaces_configured() {
        let f = facts_with_workspaces(&read_input("/etc/passwd"), Vec::new());
        let d = OUTSIDE_ACCESS_RULE.evaluate(&f, &read_input("/etc/passwd"));
        assert!(d.is_none(), "no workspace ⇒ skip; got {d:?}");
    }

    #[test]
    fn allows_write_inside_workspace() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let inside = dir.path().join("note.txt");
        let input = write_input(inside.to_str().expect("utf-8"));
        let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
        let d = OUTSIDE_ACCESS_RULE.evaluate(&f, &input);
        assert!(d.is_none(), "inside ⇒ allow; got {d:?}");
    }

    #[test]
    fn denies_write_outside_workspace() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let input = write_input("/etc/ptuf-must-not-write");
        let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
        match OUTSIDE_ACCESS_RULE.evaluate(&f, &input) {
            Some(Decision::Deny { rule_id, .. }) => assert_eq!(rule_id, RULE_ID),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn allows_read_inside_workspace() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let inside = dir.path().join("subdir/file.rs");
        let input = read_input(inside.to_str().expect("utf-8"));
        let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
        assert!(OUTSIDE_ACCESS_RULE.evaluate(&f, &input).is_none());
    }

    #[test]
    fn denies_read_outside_workspace() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let input = read_input("/etc/passwd");
        let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
        assert!(matches!(
            OUTSIDE_ACCESS_RULE.evaluate(&f, &input),
            Some(Decision::Deny { .. })
        ));
    }

    #[test]
    fn denies_bash_redirect_outside_workspace() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": "echo x > /etc/ptuf-redirect-x" }),
        };
        let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
        assert!(matches!(
            OUTSIDE_ACCESS_RULE.evaluate(&f, &input),
            Some(Decision::Deny { .. })
        ));
    }

    fn bash_input(cmd: &str) -> HookInput {
        HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        }
    }

    #[test]
    fn denies_bash_file_operands_outside_workspace() {
        // #334: reader / writer operands, not only redirects.
        let dir = tempfile::TempDir::new().expect("tempdir");
        let inside = dir.path().join("a.txt");
        let inside = inside.display();
        for cmd in [
            format!("cp {inside} /tmp/ptuf-outside.txt"),
            "tee /tmp/ptuf-o.txt".to_string(),
            format!("mv {inside} ~/ptuf-x"),
            "cat /etc/passwd".to_string(),
            "grep root /etc/passwd".to_string(),
            "grep '' /etc/passwd".to_string(),
            "sed -i '' s/a/b/ /etc/hosts".to_string(),
            "sed '' /etc/hosts".to_string(),
            "sed -n 1p /etc/hosts".to_string(),
            "dd if=/etc/passwd of=x".to_string(),
            "sudo cat /etc/shadow".to_string(),
            "bash -c 'cat /etc/passwd'".to_string(),
            "find . -name x -exec cp {} /tmp/ptuf-y \\;".to_string(),
            "echo $(cat /etc/passwd)".to_string(),
        ] {
            let input = bash_input(&cmd);
            let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
            assert!(
                matches!(
                    OUTSIDE_ACCESS_RULE.evaluate(&f, &input),
                    Some(Decision::Deny { .. })
                ),
                "cmd: {cmd}",
            );
        }
    }

    #[test]
    fn allows_bash_operands_inside_workspace_and_non_file_args() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        let (a, b) = (bash_path(&a), bash_path(&b));
        for cmd in [
            format!("cp {a} {b}"),
            format!("cat {a} -"),
            // Pattern / script operands are not files.
            format!("grep /etc/passwd {a}"),
            format!("sed s,/usr,/opt, {a}"),
            format!("sed -i '' /usr/d {a}"),
            format!("awk -F '' /etc/ {a}"),
            format!("grep '' {a}"),
            format!("grep /etc/passwd '' {a}"),
            format!("awk '/\\/etc/ {{print}}' {a}"),
            "tr /a /b".to_string(),
            // Non-reader heads are out of scope.
            "echo /etc/passwd".to_string(),
            format!("dd if={a} of={b} bs=1M"),
        ] {
            let input = bash_input(&cmd);
            let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
            let d = OUTSIDE_ACCESS_RULE.evaluate(&f, &input);
            assert!(d.is_none(), "cmd: {cmd} got {d:?}");
        }
    }

    /// The verdict on a Bash payload, with the directory the tests run in as
    /// the workspace.
    fn denied_here(tool_input: serde_json::Value) -> bool {
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input,
        };
        let here = std::env::current_dir().expect("cwd");
        let f = facts_with_workspaces(&input, vec![here]);
        OUTSIDE_ACCESS_RULE.evaluate(&f, &input).is_some()
    }

    #[test]
    fn relative_operands_follow_the_directory_of_the_command() {
        for cmd in [
            "cd /etc && cat passwd",
            // The name also exists in the workspace.
            "cd /etc && cat Cargo.toml",
            "cd .. && rm ptuf-none",
            "cd src && cd ../.. && rm ptuf-none",
            "cd src || cd /etc; cat ptuf-none",
            "env -C / cat ptuf-none",
            "bash -c 'cd /etc && cat passwd'",
            "cd \"$X\" && cat ptuf-none",
            "cd src/$X && cat ptuf-none",
            "cd s*c && cat ptuf-none",
            "cd /etc && ls | xargs -I% cat %",
        ] {
            assert!(denied_here(serde_json::json!({ "command": cmd })), "{cmd}");
        }
        for cmd in [
            "cd src && cat ptuf-none",
            "cd src; cat ptuf-none",
            "mkdir -p ptuf-new && cd ptuf-new && touch x",
            "(cd /etc && pwd); cat ptuf-none",
            "cd /etc && cd - && cat ptuf-none",
            "pushd src && cat ptuf-none && popd && cat ptuf-none",
            "env -C src cat ptuf-none",
            "cd /etc && pwd",
            "cd \"$X\" && cat Cargo.toml",
        ] {
            assert!(!denied_here(serde_json::json!({ "command": cmd })), "{cmd}");
        }
        for key in WORKDIR_KEYS {
            for (dir, denied) in [("/etc", true), ("..", true), ("src", false), ("", false)] {
                let input = serde_json::json!({ "command": "cat ptuf-none", *key: dir });
                assert_eq!(denied_here(input), denied, "{key}: {dir}");
            }
        }
    }

    #[test]
    fn what_find_hands_over_lies_below_its_start_paths() {
        for cmd in [
            "find / -exec chmod 600 {} +",
            "find /etc -execdir sudo chown me {} \\;",
            "find src /etc -exec chmod 600 {} +",
            "find \"$X\" -exec chmod 600 {} +",
            "cd /etc && find . -exec chmod 600 {} +",
            "cd \"$X\" && find . -exec chmod 600 {} +",
            "find . -exec true \\; -exec cat [s]rc/x \\;",
        ] {
            assert!(denied_here(serde_json::json!({ "command": cmd })), "{cmd}");
        }
        for cmd in [
            "find . -exec chmod 600 {} +",
            "find src -type f -exec chmod 600 {} +",
            "find / -name 600",
            "find / -exec echo 600 {} +",
        ] {
            assert!(!denied_here(serde_json::json!({ "command": cmd })), "{cmd}");
        }
    }

    fn assert_verdicts(cases: &[(&str, bool)]) {
        for (cmd, denied) in cases {
            let input = serde_json::json!({ "command": cmd });
            assert_eq!(denied_here(input), *denied, "{cmd}");
        }
    }

    #[test]
    fn redirects_follow_the_directory_of_the_command() {
        assert_verdicts(&[
            ("cd /etc && echo x > ptuf-none", true),
            ("cd .. && echo x >> ptuf-none", true),
            ("cd /etc; { pwd; } > ptuf-none", true),
            ("cd /etc && echo $(cat < ptuf-none)", true),
            ("bash -c 'cd /etc && echo x > ptuf-none'", true),
            ("cd \"$X\" && echo x > ptuf-none", true),
            ("cd src && echo x > ../../ptuf-none", true),
            ("cd src && echo x > ../ptuf-none", false),
            // These open the file before the shell moves.
            ("cd /etc > ptuf-none", false),
            ("(cd /etc; pwd) > ptuf-none", false),
            // No file at all.
            ("cd /etc && make 2>&1", false),
            ("cd /etc && make >&2 3<&0", false),
            ("cd /etc && cat <<EOF\nx\nEOF", false),
            ("cd /etc && make 2>& 1", false),
            ("cd /etc && echo x > 1", true),
        ]);
    }

    #[test]
    fn a_path_outside_the_start_may_be_inside_after_moving() {
        assert_verdicts(&[
            ("cd src && cat ../ptuf-none", false),
            ("cd src/rules && cat ../../ptuf-none", false),
            ("cd src && cat ../../ptuf-none", true),
            ("cd src && cp ptuf-none ..", false),
            ("cd src && cp ptuf-none ../..", true),
            ("cd src; cat ../ptuf-none", false),
            ("cd src & cat ../ptuf-none", true),
            ("cd ptuf-none; cat ../ptuf-none", true),
            // `cd` may lead elsewhere than it seems, or not be the last word.
            ("sudo cd src; cat ../ptuf-none", true),
            ("/usr/bin/cd src; cat ../ptuf-none", true),
            ("CDPATH=/etc cd src && cat ../ptuf-none", true),
            ("CDPATH=/etc; cd src && cat ../ptuf-none", true),
            ("rmdir src; cd src; cat ../ptuf-none", true),
            ("cd src; while cat ../ptuf-none; do cd ..; done", true),
            ("cd src; f() { cat ../ptuf-none; }; cd ..; f", true),
            ("cd src; trap 'cat ../ptuf-none' EXIT; cd ..", true),
            // Lost, the way up leads nowhere known.
            ("cd \"$X\" && cat ../src/ptuf-none", true),
            // The shell still changes these.
            ("cat ../src/$X", true),
            ("cd src && cat ../$X", true),
            ("cd src && cat ../[s]rc/x", true),
            ("cd src && echo x > ../[s]rc/x", true),
        ]);
        // An agent may ignore the key.
        let given = serde_json::json!({ "command": "cat ../ptuf-none", "workdir": "src" });
        assert!(denied_here(given));
    }

    #[test]
    fn a_patch_from_the_shell_follows_the_directory_of_the_command() {
        let patch = |path| format!("*** Begin Patch\n*** Add File: {path}\n+x\n*** End Patch");
        let (here, up) = (patch("ptuf-none"), patch("../ptuf-none"));
        for (cmd, denied) in [
            (format!("apply_patch '{here}'"), false),
            (format!("cd /etc && apply_patch '{here}'"), true),
            (format!("cd /etc && apply_patch <<'E'\n{here}\nE"), true),
            (format!("env -C .. apply_patch <<'E'\n{here}\nE"), true),
            (
                format!("cat <<'E' | (cd .. && apply_patch)\n{here}\nE"),
                true,
            ),
            (format!("apply_patch '{here}'; cd /etc && pwd"), false),
            (format!("cd src && apply_patch '{up}'"), false),
            (format!("apply_patch '{up}'"), true),
        ] {
            assert_verdicts(&[(cmd.as_str(), denied)]);
        }
        let given = serde_json::json!({ "command": format!("apply_patch '{here}'"), "cwd": ".." });
        assert!(denied_here(given));
        // A line nobody writes is not worth outlasting the hook's timeout.
        let many = |calls: usize| {
            let headers = "*** Add File: x\n".repeat(MAX_PATCHED / 100);
            format!(
                "cd src; apply_patch '{headers}'{}",
                "; apply_patch".repeat(calls - 1)
            )
        };
        assert_verdicts(&[(&many(100), false), (&many(101), true)]);
    }

    #[test]
    fn the_text_of_a_symbolic_link_is_read_from_where_the_link_is() {
        assert_verdicts(&[
            ("ln -s ../ptuf-none ptuf-link", true),
            ("ln -s ../ptuf-none", true),
            ("ln -s ../ptuf-none src/ptuf-link", false),
            ("ln --symbolic ../ptuf-none src/ptuf-link", false),
            ("ln -s ../ptuf-none src", false),
            ("ln -s .. src/ptuf-link", false),
            ("cd src/rules && ln -s ../.. ../ptuf-link", true),
            ("ln -s ../../ptuf-none src", true),
            ("ln -st src ../ptuf-none", false),
            ("ln -s -tsrc ../../ptuf-none", true),
            ("ln -s -Sr ../ptuf-none src/ptuf-link", false),
            ("cd src && ln -s ../ptuf-none", false),
            ("cd src && ln -s ../../ptuf-none rules", false),
            ("cd src && ln -s ../../ptuf-none ptuf-link", true),
            ("cd src && ln -s ../ptuf-none ../ptuf-link", true),
            // A name that is not there yet may become a directory or a link.
            ("ln -s ../ptuf-none ptuf-new", true),
            ("ln -s ../ptuf-none ptuf-new/", false),
            ("rmdir src/rules; ln -s ../../ptuf-none src/rules", true),
            ("ln -s . src/a && ln -s ../ptuf-none src/a", true),
            // Where the link goes counts too.
            ("ln -s ptuf-none ../ptuf-link", true),
            ("ln -s ptuf-none -t/etc", true),
            ("ln -s /etc/passwd src/ptuf-link", true),
            ("ln -s $X src/ptuf-link", true),
            // These start from the current directory.
            ("ln ../ptuf-none src/ptuf-link", true),
            ("ln -tsrc ../ptuf-none", true),
            ("ln -sr ../ptuf-none src/ptuf-link", true),
            ("ln -s --relative ../ptuf-none src/ptuf-link", true),
            ("ln -s --relative ptuf-none src/ptuf-link", false),
            // Values of other options.
            (
                "cd src/rules && ln -s -S -r ../ptuf-none ../ptuf-link",
                false,
            ),
            (
                "cd src/rules && ln -s -S -r ../../ptuf-none ../ptuf-link",
                true,
            ),
            (
                "cd src/rules && ln -s --suffix -r ../../ptuf-none ../ptuf-link",
                true,
            ),
            (
                "cd src/rules && ln -s --suf -r ../../ptuf-none ../ptuf-link",
                true,
            ),
            (
                "cd src/rules && ln -s --suffix=x -r ../../ptuf-none ../ptuf-link",
                false,
            ),
            ("cd src/rules && ln -s ../../ptuf-none ../ptuf-link", true),
            ("cd src/rules && ln -sr ../../ptuf-none ../ptuf-link", false),
        ]);
    }

    #[test]
    fn the_reason_names_the_text_of_a_link_as_written() {
        let input = bash_input("ln -s ../../ptuf-none src");
        let here = std::env::current_dir().expect("cwd");
        let f = facts_with_workspaces(&input, vec![here]);
        let Some(Decision::Deny { reason, .. }) = OUTSIDE_ACCESS_RULE.evaluate(&f, &input) else {
            panic!("expected Deny");
        };
        assert!(reason.contains("\"../../ptuf-none\""), "{reason}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_directory_may_itself_be_replaced() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let link = dir.path().join("link");
        std::fs::create_dir(dir.path().join("sub")).expect("mkdir");
        std::os::unix::fs::symlink("sub", &link).expect("symlink");
        for (target, denied) in [("link", true), ("link/", false), ("sub", false)] {
            let target = dir.path().join(target);
            let input = bash_input(&format!("ln -sfn ../x {}", target.display()));
            let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
            let d = OUTSIDE_ACCESS_RULE.evaluate(&f, &input);
            assert_eq!(d.is_some(), denied, "{}", target.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_counts_as_what_it_points_at() {
        let parent = tempfile::TempDir::new().expect("tempdir");
        let workspace = parent.path().join("ws");
        std::fs::create_dir_all(workspace.join("sub")).expect("mkdir");
        for (target, name) in [
            ("../ptuf-none", "out"),
            ("sub/ptuf-none", "in"),
            ("out", "chain"),
            ("loop", "loop"),
        ] {
            std::os::unix::fs::symlink(target, workspace.join(name)).expect("symlink");
        }
        for (name, denied) in [
            ("out", true),
            ("sub/../out", true),
            ("chain", true),
            ("out/x", true),
            ("in", false),
            ("loop", false),
        ] {
            let path = workspace.join(name).display().to_string();
            for input in [
                write_input(&path),
                bash_input(&format!("echo x >> {path}")),
                bash_input(&format!("tee {path}")),
            ] {
                let f = facts_with_workspaces(&input, vec![workspace.clone()]);
                let d = OUTSIDE_ACCESS_RULE.evaluate(&f, &input);
                assert_eq!(d.is_some(), denied, "{input:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_itself_can_be_removed_or_replaced() {
        let parent = tempfile::TempDir::new().expect("tempdir");
        let workspace = parent.path().join("ws");
        std::fs::create_dir(&workspace).expect("mkdir");
        for dir in [&workspace, &parent.path().to_path_buf()] {
            std::os::unix::fs::symlink("../ptuf-none", dir.join("link")).expect("symlink");
        }
        let (inside, outside) = (workspace.join("link"), parent.path().join("link"));
        let live = workspace.join("live");
        std::os::unix::fs::symlink(parent.path(), &live).expect("symlink");
        for (command, link, denied) in [
            ("rm", &inside, false),
            ("unlink", &inside, false),
            ("mv -t /etc", &inside, true),
            ("mv", &inside, false),
            ("ln -sfn x", &inside, false),
            ("touch", &inside, true),
            ("rm", &outside, true),
            ("rm", &live, true),
        ] {
            let input = bash_input(&format!("{command} {}", link.display()));
            let f = facts_with_workspaces(&input, vec![workspace.clone()]);
            let d = OUTSIDE_ACCESS_RULE.evaluate(&f, &input);
            assert_eq!(d.is_some(), denied, "{command} {}", link.display());
        }
    }

    #[test]
    fn denies_numeric_fd_redirect_outside_workspace() {
        // Regression: `1>` (and other numeric fd forms) must tokenize as a
        // redirect so its target is subject to the workspace boundary. If
        // the fd redirect were dropped by the lexer, the write would slip
        // past this guard.
        let dir = tempfile::TempDir::new().expect("tempdir");
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": "echo x 1> /etc/ptuf-redirect-x" }),
        };
        let f = facts_with_workspaces(&input, vec![dir.path().to_path_buf()]);
        assert!(matches!(
            OUTSIDE_ACCESS_RULE.evaluate(&f, &input),
            Some(Decision::Deny { .. })
        ));
    }

    #[test]
    fn lookalike_prefix_does_not_satisfy_boundary() {
        // workspace ≠ workspace-evil as a path component prefix, even
        // though `<ws>-evil/x` byte-prefix-matches `<ws>`. Both dirs
        // sit inside the same parent TempDir so RAII cleans them up
        // even on panic.
        let parent = tempfile::TempDir::new().expect("tempdir");
        let workspace = parent.path().join("work");
        let evil_root = parent.path().join("work-evil");
        std::fs::create_dir_all(&workspace).expect("mkdir workspace");
        std::fs::create_dir_all(&evil_root).expect("mkdir evil");
        let evil_target = evil_root.join("payload.txt");
        let input = write_input(evil_target.to_str().expect("utf-8"));
        let f = facts_with_workspaces(&input, vec![workspace]);
        assert!(matches!(
            OUTSIDE_ACCESS_RULE.evaluate(&f, &input),
            Some(Decision::Deny { .. })
        ));
    }

    #[test]
    fn dotdot_traversal_resolved_before_check() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let workspace = canonicalize(dir.path()).expect("canonicalize");
        // /<ws>/foo/../../etc/passwd ⇒ /etc/passwd after normalization,
        // which lives outside the workspace.
        let traversal = workspace.join("foo/../../etc/passwd");
        let traversal_str = traversal.to_str().expect("utf-8");
        let input = read_input(traversal_str);
        let f = facts_with_workspaces(&input, vec![workspace]);
        assert!(matches!(
            OUTSIDE_ACCESS_RULE.evaluate(&f, &input),
            Some(Decision::Deny { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_workspace_pointing_outside_is_denied() {
        // Use a self-contained outside tempdir as the symlink target rather
        // than an OS-specific path like /etc/hostname: macOS does not ship
        // /etc/hostname by default, which makes the symlink dangling and
        // lets climb-and-canonicalize re-resolve the path back inside the
        // workspace, producing a false Allow.
        let outside_dir = tempfile::TempDir::new().expect("outside tempdir");
        let outside_target = outside_dir.path().join("target");
        std::fs::write(&outside_target, b"x").expect("write outside target");
        let outside_canonical = canonicalize(&outside_target).expect("canonicalize outside target");

        let dir = tempfile::TempDir::new().expect("tempdir");
        let workspace = canonicalize(dir.path()).expect("canonicalize");
        let link = workspace.join("escape");
        std::os::unix::fs::symlink(&outside_canonical, &link).expect("symlink");
        let input = read_input(link.to_str().expect("utf-8"));
        let f = facts_with_workspaces(&input, vec![workspace]);
        assert!(matches!(
            OUTSIDE_ACCESS_RULE.evaluate(&f, &input),
            Some(Decision::Deny { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn workspace_root_itself_being_a_symlink_is_followed_for_internal_writes() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let real = dir.path().join("real-root");
        std::fs::create_dir_all(&real).expect("mkdir");
        let alias = dir.path().join("alias-root");
        std::os::unix::fs::symlink(&real, &alias).expect("symlink");
        let canonical_workspace = canonicalize(&alias).expect("canonicalize");
        let inside = real.join("note.txt");
        let input = write_input(inside.to_str().expect("utf-8"));
        let f = facts_with_workspaces(&input, vec![canonical_workspace]);
        assert!(OUTSIDE_ACCESS_RULE.evaluate(&f, &input).is_none());
    }

    #[test]
    fn nonexistent_descendant_is_classified_via_existing_ancestor() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let workspace = canonicalize(dir.path()).expect("canonicalize");
        // /<ws>/new/nested/dir/x.txt does not exist; the climb-and-canon
        // helper should resolve it via the workspace ancestor and judge
        // it inside.
        let target = workspace.join("new/nested/dir/x.txt");
        let input = write_input(target.to_str().expect("utf-8"));
        let f = facts_with_workspaces(&input, vec![workspace]);
        assert!(OUTSIDE_ACCESS_RULE.evaluate(&f, &input).is_none());
    }

    #[test]
    fn matches_any_of_multiple_workspaces() {
        let a = tempfile::TempDir::new().expect("a");
        let b = tempfile::TempDir::new().expect("b");
        let inside_b = b.path().join("file.txt");
        let input = write_input(inside_b.to_str().expect("utf-8"));
        let f = facts_with_workspaces(&input, vec![a.path().to_path_buf(), b.path().to_path_buf()]);
        assert!(OUTSIDE_ACCESS_RULE.evaluate(&f, &input).is_none());
    }

    #[test]
    fn deny_reason_carries_resolved_path_and_workspace_list() {
        let rule: &dyn ConfigRule = &OUTSIDE_ACCESS_RULE;
        assert_eq!(rule.severity(), Severity::Medium);
        assert_eq!(rule.default_decision(), DecisionKind::Deny);
        let dir = tempfile::TempDir::new().expect("tempdir");
        let workspace = canonicalize(dir.path()).expect("canonicalize");
        let input = write_input("/etc/ptuf-test-outside-write");
        let f = facts_with_workspaces(&input, vec![workspace.clone()]);
        let Some(Decision::Deny { reason, .. }) = OUTSIDE_ACCESS_RULE.evaluate(&f, &input) else {
            panic!("expected Deny");
        };
        assert!(reason.contains("/etc/ptuf-test-outside-write"));
        assert!(reason.contains(&workspace.display().to_string()));
        assert!(reason.contains(RULE_ID));
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_no_panic_with_arbitrary_inputs(
            input in crate::testing::proptest::richer_hook_input(),
            ws_count in 0usize..=3usize,
        ) {
            let workspaces: Vec<PathBuf> = (0..ws_count)
                .map(|i| PathBuf::from(format!("/tmp/ptuf-pbt-ws-{i}")))
                .collect();
            let mut facts = crate::facts::extract(&input);
            facts.workspaces = workspaces;
            let _ = OUTSIDE_ACCESS_RULE.evaluate(&facts, &input);
        }

        #[test]
        fn pbt_empty_workspaces_always_skip(
            input in crate::testing::proptest::richer_hook_input(),
        ) {
            let facts = crate::facts::extract(&input);
            // facts.workspaces left empty — the engine never injected a boundary.
            prop_assert!(OUTSIDE_ACCESS_RULE.evaluate(&facts, &input).is_none());
        }

        #[test]
        fn pbt_outside_path_is_denied(
            // Pin to a known outside path; randomise the rest of the
            // payload so the rule's path-only check is still covered
            // for varied tool names.
            tool in prop::sample::select(vec!["Read", "Write", "Edit"]),
        ) {
            let dir = tempfile::TempDir::new().expect("tempdir");
            let input = HookInput {
                tool_name: tool.into(),
                tool_input: serde_json::json!({
                    "file_path": "/etc/ptuf-pbt-outside-path",
                    "content": "x",
                }),
            };
            let mut facts = crate::facts::extract(&input);
            facts.workspaces = vec![dir.path().to_path_buf()];
            let d = OUTSIDE_ACCESS_RULE.evaluate(&facts, &input);
            let is_deny = matches!(d, Some(Decision::Deny { .. }));
            prop_assert!(is_deny);
        }

        #[test]
        fn pbt_inside_path_is_allowed(
            tool in prop::sample::select(vec!["Read", "Write", "Edit"]),
            tail in "[a-z][a-z0-9_]{0,16}",
        ) {
            let dir = tempfile::TempDir::new().expect("tempdir");
            // Canonicalize for macOS /var/folders → /private/var/folders
            // parity with the rule's PathFact resolution.
            let workspace = canonicalize(dir.path()).expect("canonicalize");
            let inside = workspace.join(&tail);
            let input = HookInput {
                tool_name: tool.into(),
                tool_input: serde_json::json!({
                    "file_path": inside.to_str().expect("utf-8"),
                    "content": "x",
                }),
            };
            let mut facts = crate::facts::extract(&input);
            facts.workspaces = vec![workspace];
            let allowed = OUTSIDE_ACCESS_RULE.evaluate(&facts, &input).is_none();
            prop_assert!(allowed);
        }
    }

    // Re-export PathFact / PathOrigin / PathTool so the proptest module
    // can build hand-crafted facts when needed without touching other
    // crates' visibility.
    #[allow(dead_code)]
    type _Reexport = (PathFact, PathOrigin, PathTool);
}
