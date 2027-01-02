//! `core.workspace` v1 — restrict tool I/O to a configured set of
//! workspace boundaries.
//!
//! `outside-access` denies any `Read` / `Edit` / `Write` / `apply_patch`
//! / MCP `path` / Bash redirect target / Bash reader or writer file
//! operand (`cat FILE`, `cp SRC DST`, `tee FILE`, `dd of=FILE`) whose
//! canonical destination falls outside the boundary set. The boundary
//! set comes from the engine's `repo_root` plus
//! `packs.core.workspace.additionalWorkspaces` from the merged config, or
//! from the directory the agent started in when there is neither.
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

use std::path::{Path, PathBuf};

use crate::config::scope::SystemEnv;
use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::facts::path::{self, PathFact, PathOrigin, PathTool};
use crate::facts::shell::{Argv, Bash, find_start_paths, unwrap_all_prefix_wrappers};
use crate::facts::workdir::{self, Place, UNREAD, Visit};
use crate::hook_input::{HookInput, WORKDIR_KEYS};
use crate::reason;

use super::ConfigRule;
use super::sensitive_bash_read::READER_HEADS;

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
        let operands = bash_file_operands(facts.bash.as_ref());
        for fact in facts
            .paths
            .iter()
            .chain(facts.bash_redirects.iter())
            .filter(|fact| !(keeps_the_file(fact.tool) && is_standard_device(&fact.raw)))
            .chain(operands.iter())
        {
            let resolved = path::resolve_for_containment(fact);
            if !path::is_within_workspace(&resolved, &facts.workspaces) {
                return Some(deny(fact, &resolved, &facts.workspaces));
            }
        }
        outside_after_moving(facts, input)
    }
}

/// Whether `raw` names a device every process may use, as `2>/dev/null` does.
///
/// Compared as written: `/dev/stdin` resolves to whatever the hook itself
/// reads, and Windows resolves `/dev/null` to `C:\dev\null`. What an
/// `exec 3<FILE` opened as `/dev/fd/3` is judged at that redirect.
fn is_standard_device(raw: &str) -> bool {
    let is_fd = |fd: &str| !fd.is_empty() && fd.bytes().all(|b| b.is_ascii_digit());
    matches!(
        raw,
        "/dev/null" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr" | "/dev/tty"
    ) || raw.strip_prefix("/dev/fd/").is_some_and(is_fd)
        || (cfg!(windows) && raw.eq_ignore_ascii_case("nul"))
}

/// Whether the tool only reads or writes the file it names. A patch and an
/// MCP tool may also delete or move it.
const fn keeps_the_file(tool: PathTool) -> bool {
    matches!(tool, PathTool::Read | PathTool::Edit | PathTool::Write)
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
    commands
        .into_iter()
        .filter_map(|argv| {
            let argv = unwrap_all_prefix_wrappers(argv);
            let (tool, operands) = file_operands(&argv)?;
            Some(
                operands
                    .iter()
                    .map(|raw| operand_fact(raw, tool, None))
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect()
}

fn operand_fact(raw: &str, tool: PathTool, dir: Option<&Path>) -> PathFact {
    PathFact::from_raw(
        raw.to_owned(),
        tool,
        PathOrigin::BashArgument,
        dir,
        &SystemEnv,
    )
}

/// The files `argv`, which has no prefix wrappers, names, without the
/// standard devices it only reads or writes. Other commands replace the
/// device (`mv x /dev/null`) or change its mode.
fn file_operands(argv: &Argv) -> Option<(PathTool, Vec<&str>)> {
    let (tool, mut operands) = named_operands(argv)?;
    let only_uses_devices = match argv.head_basename() {
        // The source may be one. What follows it is the destination only as
        // the last word: `600` is none in `install x /dev/null -m 600`.
        "cp" | "install" | "ln" => matches!(
            argv.args.as_slice(),
            [.., source, destination] if is_standard_device(source)
                && !is_standard_device(destination)
                && !destination.starts_with('-')
        ),
        // A later `-exec` may change what an earlier one reads.
        "find" => false,
        "tee" => true,
        _ => tool == PathTool::Read,
    };
    if only_uses_devices {
        operands.retain(|raw| !is_standard_device(raw));
    }
    Some((tool, operands))
}

fn named_operands(argv: &Argv) -> Option<(PathTool, Vec<&str>)> {
    let head = argv.head_basename();
    if head == "find" {
        // The parser drops a trailing `{}`, and what is left of `chmod 600
        // {}` reads as a file in the workspace.
        let tool = argv.inner_argv.iter().find_map(|run| {
            let run = unwrap_all_prefix_wrappers(run);
            let (tool, operands) = named_operands(&run)?;
            (!operands.is_empty()).then_some(tool)
        })?;
        return Some((tool, find_start_paths(argv)));
    }
    let tool = if WRITER_HEADS.contains(&head) {
        PathTool::Write
    } else if READER_HEADS.contains(&head) && !NO_FILE_HEADS.contains(&head) {
        PathTool::Read
    } else {
        return None;
    };
    let mut operands: Vec<&str> = if head == "dd" {
        argv.args
            .iter()
            .filter_map(|a| a.strip_prefix("if=").or_else(|| a.strip_prefix("of=")))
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
        argv.positional().skip(skip).collect()
    };
    operands.retain(|raw| !raw.is_empty() && *raw != "-");
    Some((tool, operands))
}

/// A relative operand that leaves the workspace because the command runs
/// in another directory (`cd /etc && cat passwd`, or the payload's
/// `workdir`).
fn outside_after_moving(facts: &Facts, input: &HookInput) -> Option<Decision> {
    let bash = facts.bash.as_ref()?;
    let here = std::env::current_dir().ok();
    let given = WORKDIR_KEYS
        .iter()
        .filter_map(|key| input.workdir(key, here.as_deref()));
    let mut starts: Vec<(Option<PathBuf>, bool)> = given.map(|dir| (Some(dir), true)).collect();
    if workdir::moves(bash) {
        starts.push((here.clone(), false));
    }
    if starts.is_empty() {
        return None;
    }
    let command = input.posix_command()?;
    let mut found = None;
    for (start, elsewhere) in starts {
        workdir::walk(&command, bash, start, &mut |visit| {
            let Visit::Command(command) = visit else {
                return;
            };
            if found.is_some() {
                return;
            }
            let Some((tool, operands)) = file_operands(command.argv) else {
                return;
            };
            found = command
                .places
                .iter()
                .filter(|place| elsewhere || place.moved)
                .flat_map(|place| operands.iter().map(move |raw| (place, raw)))
                .find_map(|(place, raw)| {
                    let raw = raw.replace(UNREAD, "{}");
                    let fact = operand_from(place, &raw, tool)?;
                    let resolved = path::climb_and_canonicalize(&fact.canonical_or_raw);
                    (!path::is_within_workspace(&resolved, &facts.workspaces))
                        .then(|| deny(&fact, &resolved, &facts.workspaces))
                });
        });
    }
    found
}

/// `raw` as a command in `place` reads it, if it is relative.
fn operand_from(place: &Place, raw: &str, tool: PathTool) -> Option<PathFact> {
    let as_written = operand_fact(raw, tool, None);
    if as_written.absolute.has_root() {
        return None;
    }
    // `cd "$X"`, `cd src/$X` and `cd l*` can lead anywhere. A name that
    // exists where the line starts is taken to be that one, as it was
    // before directories were followed.
    let known = place.cwd.as_deref().filter(|_| !place.lost).filter(|cwd| {
        !cwd.to_string_lossy()
            .contains(['$', '`', '*', '?', '[', '{'])
            || cwd.is_dir()
    });
    Some(match known {
        Some(cwd) => operand_fact(raw, tool, Some(cwd)),
        None => as_written,
    })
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
    fn standard_devices_are_no_files_of_any_workspace() {
        for (cmd, denied) in [
            ("cargo test > /dev/null 2>&1", false),
            ("echo x 2>/dev/null", false),
            ("echo x > /dev/stdout", false),
            ("echo x > /dev/stderr", false),
            ("echo x > /dev/tty", false),
            ("cat /dev/stdin", false),
            ("cat /dev/fd/0 < /dev/fd/3", false),
            ("cd src && cat /dev/stdin", false),
            ("echo x | tee /dev/stderr", false),
            ("dd if=Cargo.toml of=/dev/null", false),
            ("cp /dev/null ptuf-none", false),
            ("install -m 600 /dev/null ptuf-none", false),
            ("find . -exec grep x /dev/null {} +", false),
            // Another device, or not the device itself.
            ("cd /etc && cat NUL", !cfg!(windows)),
            ("echo x > /dev/sda", true),
            ("cat /dev/null/../sda", true),
            ("cat /dev/nullx", true),
            ("cat /dev/fd", true),
            ("cat /dev/fd/", true),
            ("cat /dev/fd/../../etc/passwd", true),
            ("cat \"/dev/fd/$X\"", true),
            // The device does not hide the other files.
            ("cat /dev/null /etc/passwd", true),
            ("find /etc -exec grep x /dev/null {} +", true),
            ("exec 3</etc/passwd; cat /dev/fd/3", true),
            ("cat /dev/stdin < /etc/passwd", true),
            // These replace the device or change its mode.
            ("rm /dev/null", true),
            ("mv Cargo.toml /dev/null", true),
            ("mv /dev/null ptuf-none", true),
            ("ln -sf Cargo.toml /dev/null", true),
            ("cp Cargo.toml /dev/null", true),
            ("install Cargo.toml /dev/null", true),
            ("install Cargo.toml /dev/null -m 600", true),
            ("ln -sf Cargo.toml /dev/null -S .bak", true),
            ("cp Cargo.toml /dev/null --remove-destination", true),
            ("cp /dev/null /dev/null", true),
            (
                "find /dev/null -exec grep x Cargo.toml {} \\; -exec chmod 600 {} \\;",
                true,
            ),
            ("chmod 600 /dev/null", true),
            ("cd src && rm /dev/null", true),
        ] {
            let input = serde_json::json!({ "command": cmd });
            assert_eq!(denied_here(input), denied, "{cmd}");
        }
        let here = std::env::current_dir().expect("cwd");
        for (path, denied) in [("/dev/null", false), ("NUL", false), ("/dev/sda", true)] {
            for input in [read_input(path), write_input(path)] {
                let f = facts_with_workspaces(&input, vec![here.clone()]);
                let fired = OUTSIDE_ACCESS_RULE.evaluate(&f, &input).is_some();
                assert_eq!(fired, denied, "{path}");
            }
        }
        // These can delete or move the device.
        let delete = "*** Begin Patch\n*** Delete File: /dev/null\n*** End Patch";
        for (tool, input) in [
            ("apply_patch", serde_json::json!({ "command": delete })),
            (
                "mcp__fs__delete",
                serde_json::json!({ "path": "/dev/null" }),
            ),
        ] {
            let input = HookInput {
                tool_name: tool.into(),
                tool_input: input,
            };
            let f = facts_with_workspaces(&input, vec![here.clone()]);
            assert!(!f.paths.is_empty(), "{tool}");
            assert!(OUTSIDE_ACCESS_RULE.evaluate(&f, &input).is_some(), "{tool}");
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
