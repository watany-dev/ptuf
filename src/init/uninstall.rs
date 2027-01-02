//! `ptuf uninstall` — remove the hook registrations `ptuf init` writes.
//!
//! An entry is recognised by the end of its command (`… hook cursor`), not
//! by the binary path: the binary it names may be gone, which is exactly
//! when a fail-closed host stops working.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::{
    InitError, antigravity, claude_code, cline, codex, copilot, cursor, json, kiro, kiro_v3,
    opencode, pi,
};
use crate::cli::HookAgent;

/// Directories to look in. `None` leaves that place out.
#[derive(Debug, Default)]
pub(crate) struct Places {
    pub home: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME/opencode`, which need not be below `home`.
    pub opencode_home: Option<PathBuf>,
    pub repo: Option<PathBuf>,
}

/// What happened for one agent.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    /// Files whose registration was removed, or would be in a dry run.
    pub removed: Vec<PathBuf>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Clone, Copy)]
enum Registration {
    /// Entries in a JSON hook file.
    Entries {
        is_ours: fn(&Value) -> bool,
        layout: Layout,
    },
    /// A whole file that ptuf generated.
    File { is_ours: fn(&[u8]) -> bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// Under `hooks`, in a file shared with the user's settings.
    Shared,
    /// Under `hooks`, in a file ptuf names itself. It goes away once nothing
    /// else is left in it.
    Dedicated,
    /// Antigravity: one top-level object per named hook.
    Named,
}

/// Remove `agent`'s registrations from `places`, or from `file` alone.
/// A file that cannot be handled is reported and the rest still run.
pub(crate) fn run(agent: HookAgent, places: &Places, file: Option<&Path>, dry_run: bool) -> Report {
    let mut report = Report::default();
    let mut paths = match file {
        Some(file) => vec![file.to_path_buf()],
        None => candidate_paths(agent, places, &mut report),
    };
    // `$HOME` can itself be the repository.
    let mut seen = std::collections::HashSet::new();
    paths.retain(|path| seen.insert(path.clone()));
    let registration = registration(agent);
    for path in paths {
        let result = match registration {
            Registration::Entries { is_ours, layout } => {
                remove_entries_from(&path, is_ours, layout, dry_run, &mut report.warnings)
            },
            Registration::File { is_ours } => {
                remove_generated(&path, is_ours, dry_run, &mut report.warnings)
            },
        };
        match result {
            Ok(true) => report.removed.push(path),
            Ok(false) => {},
            Err(err) => report.errors.push(err.to_string()),
        }
    }
    report
}

fn registration(agent: HookAgent) -> Registration {
    let entries = |is_ours, layout| Registration::Entries { is_ours, layout };
    let file = |is_ours| Registration::File { is_ours };
    match agent {
        HookAgent::ClaudeCode => entries(
            |e| {
                e.get("name").and_then(Value::as_str) == Some(claude_code::HOOK_NAME)
                    || runs(e, claude_code::command_invokes_ptuf_hook)
            },
            Layout::Shared,
        ),
        HookAgent::Codex => entries(
            |e| runs(e, codex::command_invokes_ptuf_hook),
            Layout::Shared,
        ),
        HookAgent::Copilot => entries(
            |e| runs(e, copilot::command_invokes_ptuf_hook),
            Layout::Dedicated,
        ),
        HookAgent::KiroV2 => entries(|e| runs(e, kiro::is_ptuf_command), Layout::Shared),
        HookAgent::KiroV3 => entries(|e| runs(e, kiro_v3::is_ptuf_command), Layout::Dedicated),
        HookAgent::Cursor => entries(
            |e| runs(e, cursor::command_invokes_ptuf_hook),
            Layout::Shared,
        ),
        HookAgent::Antigravity => entries(
            |e| {
                e.get("command")
                    .and_then(Value::as_str)
                    .and_then(antigravity::ptuf_part)
                    .is_some_and(runs_only_ptuf)
            },
            Layout::Named,
        ),
        HookAgent::Cline => file(cline::has_managed_marker),
        HookAgent::Pi => file(pi::is_ptuf_managed),
        HookAgent::OpencodeV1 | HookAgent::OpencodeV2 => file(opencode::is_ptuf_managed),
    }
}

/// Every file `ptuf init` may have written for `agent`, existing or not.
fn candidate_paths(agent: HookAgent, places: &Places, report: &mut Report) -> Vec<PathBuf> {
    let home = places.home.as_deref();
    let repo = places.repo.as_deref();
    let under = |dir: Option<&Path>, names: &[&str]| -> Vec<PathBuf> {
        dir.map(|dir| names.iter().map(|name| dir.join(name)).collect())
            .unwrap_or_default()
    };
    let both = |home_names: &[&str], repo_names: &[&str]| {
        let mut paths = under(home, home_names);
        paths.extend(under(repo, repo_names));
        paths
    };
    match agent {
        // `init` writes only the one in `$HOME`; the others hold the same
        // entry when a project registers ptuf by hand.
        HookAgent::ClaudeCode => both(
            &[".claude/settings.json"],
            &[".claude/settings.json", ".claude/settings.local.json"],
        ),
        HookAgent::Codex => both(&[".codex/hooks.json"], &[".codex/hooks.json"]),
        HookAgent::Copilot => under(repo, &[copilot::DEFAULT_HOOKS_PATH]),
        HookAgent::KiroV2 => {
            let mut paths = Vec::new();
            for dir in both(&[".kiro/agents"], &[".kiro/agents"]) {
                match kiro::enumerate_agents(&dir) {
                    Ok((mut json_files, _)) => {
                        json_files.sort();
                        paths.append(&mut json_files);
                    },
                    Err(err) => report.errors.push(err.to_string()),
                }
            }
            paths
        },
        HookAgent::KiroV3 => both(&[".kiro/hooks/ptuf.json"], &[".kiro/hooks/ptuf.json"]),
        HookAgent::Cline => {
            let mut paths = Vec::new();
            for name in cline::HOOK_FILE_NAMES {
                paths.extend(home.map(|dir| dir.join(cline::GLOBAL_HOOKS_DIR).join(name)));
                paths.extend(repo.map(|dir| dir.join(cline::REPO_HOOKS_DIR).join(name)));
            }
            paths
        },
        HookAgent::Cursor => both(&[cursor::DEFAULT_HOOKS_PATH], &[cursor::DEFAULT_HOOKS_PATH]),
        HookAgent::Antigravity => {
            let mut paths = under(home, &[antigravity::GLOBAL_HOOKS_PATH]);
            for name in antigravity::WORKSPACE_DIRS {
                paths.extend(repo.map(|dir| dir.join(name).join("hooks.json")));
            }
            paths
        },
        HookAgent::Pi => both(
            &[".pi/agent/extensions/ptuf.ts"],
            &[".pi/extensions/ptuf.ts"],
        ),
        HookAgent::OpencodeV1 | HookAgent::OpencodeV2 => {
            let names = ["plugins/ptuf.ts", "plugin/ptuf.ts"];
            let mut paths = under(places.opencode_home.as_deref(), &names);
            let repo = repo.map(|dir| dir.join(".opencode"));
            paths.extend(under(repo.as_deref(), &names));
            paths
        },
    }
}

/// Command strings `entry` runs, across the hosts' spellings.
fn entry_commands(entry: &Value) -> impl Iterator<Item = &str> {
    ["/command", "/bash", "/powershell", "/action/command"]
        .into_iter()
        .filter_map(|pointer| entry.pointer(pointer).and_then(Value::as_str))
}

/// Whether ptuf is all `entry` runs. An entry that also runs something else
/// is not ptuf's to delete.
fn runs(entry: &Value, has_our_tail: fn(&str) -> bool) -> bool {
    let mut commands = entry_commands(entry).peekable();
    commands.peek().is_some()
        && commands.all(|command| has_our_tail(command) && runs_only_ptuf(command))
}

/// `init` looks at the tail alone, but deleting `audit.sh && ptuf hook codex`
/// or `othertool hook codex` would take someone else's hook out.
fn runs_only_ptuf(command: &str) -> bool {
    // `init` does not quote the path, so it may hold spaces.
    let program = command
        .rsplit_once(" hook ")
        .map_or(command, |(program, _)| program);
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    name.contains("ptuf") && !["&&", "|", ";", "\n"].iter().any(|op| command.contains(op))
}

fn remove_entries_from(
    path: &Path,
    is_ours: fn(&Value) -> bool,
    layout: Layout,
    dry_run: bool,
    warnings: &mut Vec<String>,
) -> Result<bool, InitError> {
    let mut root = json::read_object(path)?;
    let changed = if layout == Layout::Named {
        remove_named(&mut root, is_ours)
    } else {
        remove_entries(&mut root, is_ours)
    };
    let hooks = if layout == Layout::Named {
        Some(&root)
    } else {
        root.get("hooks")
    };
    if hooks.is_some_and(mentions_ptuf) {
        warnings.push(leftover(path));
    }
    if changed && !dry_run {
        if layout == Layout::Dedicated && is_bare(&root) {
            remove_file(path)?;
        } else {
            super::write_install_json(path, &root, "hooks.json")?;
        }
    }
    Ok(changed)
}

/// Drop every entry of ours from `root.hooks`, along with the containers
/// that leaves empty. Kiro v3 keeps an array there, the other hosts one
/// array per event.
fn remove_entries(root: &mut Value, is_ours: fn(&Value) -> bool) -> bool {
    let Some(map) = root.as_object_mut() else {
        return false;
    };
    match map.get_mut("hooks") {
        Some(Value::Array(entries)) => retain_others(entries, is_ours),
        Some(Value::Object(events)) => {
            let changed = remove_from_events(events, is_ours);
            if changed && events.is_empty() {
                map.remove("hooks");
            }
            changed
        },
        _ => false,
    }
}

/// A named hook that held only ours goes too: left with just `enabled` it
/// would do nothing.
fn remove_named(root: &mut Value, is_ours: fn(&Value) -> bool) -> bool {
    let Some(names) = root.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    names.retain(|_, hook| {
        let Some(events) = hook.as_object_mut() else {
            return true;
        };
        let removed = remove_from_events(events, is_ours);
        changed |= removed;
        !(removed && events.keys().all(|key| key == "enabled"))
    });
    changed
}

fn remove_from_events(events: &mut Map<String, Value>, is_ours: fn(&Value) -> bool) -> bool {
    let mut changed = false;
    events.retain(|_, entries| {
        let Some(entries) = entries.as_array_mut() else {
            return true;
        };
        let removed = retain_others(entries, is_ours);
        changed |= removed;
        !(removed && entries.is_empty())
    });
    changed
}

/// Claude Code, Codex and Antigravity nest the hooks one level down, under a matcher.
fn retain_others(entries: &mut Vec<Value>, is_ours: fn(&Value) -> bool) -> bool {
    let mut changed = false;
    entries.retain_mut(|entry| {
        if is_ours(entry) {
            changed = true;
            return false;
        }
        let Some(hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = hooks.len();
        hooks.retain(|hook| !is_ours(hook));
        let removed = hooks.len() != before;
        changed |= removed;
        !(removed && hooks.is_empty())
    });
    changed
}

/// Nothing but the envelope `init` writes around its entry.
fn is_bare(root: &Value) -> bool {
    root.as_object().is_some_and(|map| {
        map.iter().all(|(key, value)| {
            key == "version" || (key == "hooks" && value.as_array().is_some_and(Vec::is_empty))
        })
    })
}

/// Also true for `… hook cursor` alone: it may be ptuf under another name.
fn mentions_ptuf(hooks: &Value) -> bool {
    entry_commands(hooks).any(|command| command.contains("ptuf") || command.contains(" hook "))
        || match hooks {
            Value::Array(items) => items.iter().any(mentions_ptuf),
            Value::Object(map) => map.values().any(mentions_ptuf),
            _ => false,
        }
}

fn remove_generated(
    path: &Path,
    is_ours: fn(&[u8]) -> bool,
    dry_run: bool,
    warnings: &mut Vec<String>,
) -> Result<bool, InitError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(InitError::Io {
                path: path.to_path_buf(),
                source,
            });
        },
    };
    if !is_ours(&bytes) {
        if String::from_utf8_lossy(&bytes).contains("ptuf") {
            warnings.push(leftover(path));
        }
        return Ok(false);
    }
    if !dry_run {
        remove_file(path)?;
    }
    Ok(true)
}

fn remove_file(path: &Path) -> Result<(), InitError> {
    fs::remove_file(path).map_err(|source| InitError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn leftover(path: &Path) -> String {
    format!(
        "{} still has a hook that seems to run ptuf but that `ptuf init` did not write; check it by hand",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ALL: &[HookAgent] = &[
        HookAgent::ClaudeCode,
        HookAgent::Codex,
        HookAgent::Copilot,
        HookAgent::KiroV2,
        HookAgent::KiroV3,
        HookAgent::Cline,
        HookAgent::Cursor,
        HookAgent::Pi,
        HookAgent::OpencodeV2,
        HookAgent::Antigravity,
    ];

    struct Tree {
        _tmp: tempfile::TempDir,
        base: PathBuf,
        places: Places,
    }

    fn tree() -> Tree {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().to_path_buf();
        let places = Places {
            home: Some(base.join("home")),
            opencode_home: Some(base.join("xdg/opencode")),
            repo: Some(base.join("repo")),
        };
        Tree {
            _tmp: tmp,
            base,
            places,
        }
    }

    impl Tree {
        fn write(&self, name: &str, body: &str) -> PathBuf {
            let path = self.base.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, body).unwrap();
            path
        }

        fn write_json(&self, name: &str, value: &Value) -> PathBuf {
            self.write(name, &value.to_string())
        }

        fn read_json(&self, name: &str) -> Value {
            serde_json::from_str(&fs::read_to_string(self.base.join(name)).unwrap()).unwrap()
        }

        fn run(&self, agent: HookAgent) -> Report {
            run(agent, &self.places, None, false)
        }
    }

    fn removed(paths: &[&Path]) -> Report {
        Report {
            removed: paths.iter().map(|path| path.to_path_buf()).collect(),
            ..Report::default()
        }
    }

    /// Nested hosts: install next to a foreign hook, then uninstall.
    #[test]
    fn claude_code_and_codex_entries_go_and_foreign_ones_stay() {
        type Install = fn(&Path);
        let cases: [(HookAgent, &str, Install); 2] = [
            (HookAgent::ClaudeCode, "home/.claude/settings.json", |p| {
                claude_code::install(p, "/gone/ptuf", false).unwrap();
            }),
            (HookAgent::Codex, "repo/.codex/hooks.json", |p| {
                let targets = codex::TargetPaths {
                    root: None,
                    hooks_path: p.to_path_buf(),
                    config_path: p.with_file_name("config.toml"),
                };
                codex::install(&targets, "/gone/ptuf", false).unwrap();
            }),
        ];
        for (agent, name, install) in cases {
            let t = tree();
            let before = json!({
                "model": "x",
                "hooks": {
                    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "mine"}]}],
                    "Stop": [],
                },
            });
            let path = t.write_json(name, &before);
            install(&path);
            assert_ne!(t.read_json(name), before, "{agent:?}");
            assert_eq!(t.run(agent), removed(&[&path]), "{agent:?}");
            assert_eq!(t.read_json(name), before, "{agent:?}");

            let bytes = fs::read(&path).unwrap();
            let modified = fs::metadata(&path).unwrap().modified().unwrap();
            assert_eq!(t.run(agent), Report::default(), "{agent:?}");
            assert_eq!(fs::read(&path).unwrap(), bytes, "{agent:?}");
            assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        }
    }

    #[test]
    fn a_hook_sharing_our_matcher_group_stays() {
        let t = tree();
        let ours = json!({"type": "command", "command": "/gone/ptuf hook claude-code"});
        let named = json!({"name": "ptuf", "type": "command", "command": "old"});
        let mine = json!({"type": "command", "command": "mine"});
        let name = "repo/.claude/settings.local.json";
        t.write_json(
            name,
            &json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [ours, mine, named]}]}}),
        );
        assert_eq!(t.run(HookAgent::ClaudeCode).removed.len(), 1);
        assert_eq!(
            t.read_json(name),
            json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [mine]}]}})
        );
    }

    #[test]
    fn a_shared_settings_file_is_emptied_but_kept() {
        let t = tree();
        let path = t.base.join("home/.claude/settings.json");
        claude_code::install(&path, "ptuf", false).unwrap();
        t.run(HookAgent::ClaudeCode);
        assert_eq!(t.read_json("home/.claude/settings.json"), json!({}));
    }

    #[test]
    fn cursor_is_removed_from_home_and_repo_on_every_event() {
        let t = tree();
        let ours = json!({"command": "ptuf hook cursor", "failClosed": true});
        let home = t.write_json(
            "home/.cursor/hooks.json",
            &json!({"version": 1, "hooks": {"preToolUse": [ours], "beforeShellExecution": [ours, {"command": "mine"}]}}),
        );
        let repo = t.write_json(
            "repo/.cursor/hooks.json",
            &json!({"version": 1, "hooks": {"preToolUse": [ours]}}),
        );
        assert_eq!(t.run(HookAgent::Cursor), removed(&[&home, &repo]));
        assert_eq!(
            t.read_json("home/.cursor/hooks.json"),
            json!({"version": 1, "hooks": {"beforeShellExecution": [{"command": "mine"}]}})
        );
        assert_eq!(
            t.read_json("repo/.cursor/hooks.json"),
            json!({"version": 1})
        );
    }

    #[test]
    fn dedicated_files_are_deleted_only_when_nothing_else_is_left() {
        let copilot = json!({"bash": "ptuf hook copilot", "powershell": "ptuf hook copilot"});
        let kiro =
            json!({"name": "ptuf", "action": {"type": "command", "command": "ptuf hook kiro-v3"}});
        let cases = [
            (
                HookAgent::Copilot,
                "repo/.github/hooks/ptuf.json",
                json!({"version": 1, "hooks": {"preToolUse": [copilot]}}),
                json!({"version": 1, "hooks": {"preToolUse": [{"bash": "mine"}, copilot]}}),
                json!({"version": 1, "hooks": {"preToolUse": [{"bash": "mine"}]}}),
            ),
            (
                HookAgent::KiroV3,
                "home/.kiro/hooks/ptuf.json",
                json!({"version": "v1", "hooks": [kiro]}),
                json!({"version": "v1", "hooks": [kiro], "note": "mine"}),
                json!({"version": "v1", "hooks": [], "note": "mine"}),
            ),
        ];
        for (agent, name, alone, shared, rest) in cases {
            let t = tree();
            let path = t.write_json(name, &alone);
            assert_eq!(t.run(agent), removed(&[&path]), "{agent:?}");
            assert!(!path.exists(), "{agent:?}");
            t.write_json(name, &shared);
            assert_eq!(t.run(agent), removed(&[&path]), "{agent:?}");
            assert_eq!(t.read_json(name), rest, "{agent:?}");
        }
    }

    #[test]
    fn kiro_v2_cleans_every_agent_in_either_spelling() {
        let t = tree();
        let entry =
            |command: &str| json!({"name": "a", "hooks": {"preToolUse": [{"command": command}]}});
        let old = t.write_json("home/.kiro/agents/old.json", &entry("ptuf hook kiro"));
        let new = t.write_json(
            "repo/.kiro/agents/default.json",
            &entry("ptuf hook kiro-v2"),
        );
        t.write_json("repo/.kiro/agents/other.json", &entry("mine"));
        assert_eq!(t.run(HookAgent::KiroV2), removed(&[&old, &new]));
        assert_eq!(
            t.read_json("repo/.kiro/agents/default.json"),
            json!({"name": "a"})
        );
        assert_eq!(t.read_json("repo/.kiro/agents/other.json"), entry("mine"));
    }

    #[test]
    fn an_unreadable_kiro_agents_directory_is_an_error() {
        let t = tree();
        t.write("home/.kiro/agents", "not a directory");
        assert_eq!(t.run(HookAgent::KiroV2).errors.len(), 1);
    }

    #[test]
    fn generated_files_go_and_unmarked_ones_stay() {
        let opencode = opencode::render_plugin("ptuf", "0", opencode::OpencodeGeneration::V1);
        let pi = pi::render_extension("ptuf", "0");
        let cline = b"# ptuf-managed: cline PreToolUse\nexec ptuf hook cline\n".to_vec();
        let cases = [
            (HookAgent::Pi, "home/.pi/agent/extensions/ptuf.ts", &pi),
            (HookAgent::Pi, "repo/.pi/extensions/ptuf.ts", &pi),
            (
                HookAgent::OpencodeV2,
                "xdg/opencode/plugins/ptuf.ts",
                &opencode,
            ),
            (
                HookAgent::OpencodeV2,
                "xdg/opencode/plugin/ptuf.ts",
                &opencode,
            ),
            (
                HookAgent::OpencodeV1,
                "repo/.opencode/plugins/ptuf.ts",
                &opencode,
            ),
            (
                HookAgent::Cline,
                "repo/.clinerules/hooks/PreToolUse",
                &cline,
            ),
            (
                HookAgent::Cline,
                "home/Documents/Cline/Hooks/PreToolUse.ps1",
                &cline,
            ),
        ];
        for (agent, name, body) in cases {
            let t = tree();
            let path = t.write(name, &String::from_utf8_lossy(body));
            assert_eq!(t.run(agent), removed(&[&path]), "{name}");
            assert!(!path.exists(), "{name}");

            t.write(name, "exec ptuf hook cline\n");
            let report = t.run(agent);
            assert!(report.removed.is_empty(), "{name}");
            assert_eq!(report.warnings.len(), 1, "{name}");
            assert!(path.exists(), "{name}");

            t.write(name, "unrelated\n");
            assert_eq!(t.run(agent), Report::default(), "{name}");
        }
    }

    #[test]
    fn hand_written_registrations_are_reported_and_kept() {
        let t = tree();
        let value = json!({"hooks": {"preToolUse": [
            {"command": ".cursor/ptuf-hook.sh"},
            {"command": "ptuf hook cursor"},
        ]}});
        t.write_json("repo/.cursor/hooks.json", &value);
        let report = t.run(HookAgent::Cursor);
        assert_eq!((report.removed.len(), report.warnings.len()), (1, 1));
        assert_eq!(
            t.read_json("repo/.cursor/hooks.json"),
            json!({"hooks": {"preToolUse": [{"command": ".cursor/ptuf-hook.sh"}]}})
        );

        // Half of the entry is someone else's.
        let mixed =
            json!({"hooks": {"preToolUse": [{"bash": "ptuf hook copilot", "powershell": "mine"}]}});
        t.write_json("repo/.github/hooks/ptuf.json", &mixed);
        let report = t.run(HookAgent::Copilot);
        assert_eq!((report.removed.len(), report.warnings.len()), (0, 1));
        assert_eq!(t.read_json("repo/.github/hooks/ptuf.json"), mixed);
    }

    #[test]
    fn only_a_command_that_runs_nothing_but_ptuf_is_removed() {
        for (command, ours) in [
            ("ptuf hook codex", true),
            ("/my tools/ptuf hook codex", true),
            (r"C:\bin\ptuf.exe hook codex", true),
            ("audit.sh && ptuf hook codex", false),
            ("audit.sh; ptuf hook codex", false),
            ("audit.sh | ptuf hook codex", false),
            ("audit.sh\nptuf hook codex", false),
            ("/ptuf/othertool hook codex", false),
            ("othertool hook codex", false),
        ] {
            let t = tree();
            let value = json!({"hooks": {"PreToolUse": [{"hooks": [{"command": command}]}]}});
            t.write_json("repo/.codex/hooks.json", &value);
            let report = t.run(HookAgent::Codex);
            assert_eq!(report.removed.len(), usize::from(ours), "{command}");
            assert_eq!(report.warnings.len(), usize::from(!ours), "{command}");
        }
    }

    #[test]
    fn antigravity_hooks_go_with_the_name_they_leave_empty() {
        let t = tree();
        let mine = json!({"type": "command", "command": "mine"});
        let before = json!({
            "mine": {"PreToolUse": [{"matcher": "*", "hooks": [mine]}], "Stop": [mine]},
            "switched-off": {"enabled": false},
        });
        let home = t.write_json("home/.gemini/config/hooks.json", &before);
        antigravity::install(&home, "/gone dir/ptuf", false).unwrap();
        assert_ne!(t.read_json("home/.gemini/config/hooks.json"), before);
        let repo = t.base.join("repo/.agents/hooks.json");
        antigravity::install(&repo, "ptuf", false).unwrap();
        let old = t.write_json(
            "repo/_agent/hooks.json",
            &json!({
                "a": {"enabled": true, "PreToolUse": [{"hooks": [{"command": "ptuf hook antigravity"}]}]},
                "b": {"Stop": [mine], "PreToolUse": [{"hooks": [mine, {"command": "ptuf hook antigravity"}]}]},
                "c": 1,
            }),
        );
        assert_eq!(
            t.run(HookAgent::Antigravity),
            removed(&[&home, &repo, &old])
        );
        assert_eq!(t.read_json("home/.gemini/config/hooks.json"), before);
        assert_eq!(t.read_json("repo/.agents/hooks.json"), json!({}));
        assert_eq!(
            t.read_json("repo/_agent/hooks.json"),
            json!({"b": {"Stop": [mine], "PreToolUse": [{"hooks": [mine]}]}, "c": 1})
        );
        assert_eq!(t.run(HookAgent::Antigravity), Report::default());
    }

    #[test]
    fn an_antigravity_command_with_more_in_it_stays() {
        for command in [
            "ptuf hook antigravity || audit.sh",
            r#"ptuf hook antigravity || printf '{"decision":"deny","x":1}'; audit.sh"#,
            r#"ptuf hook antigravity || audit.sh '{"decision":"deny","x":1}'"#,
            "audit.sh && ptuf hook antigravity",
        ] {
            let t = tree();
            let value = json!({"x": {"PreToolUse": [{"hooks": [{"command": command}]}]}});
            t.write_json("repo/.agents/hooks.json", &value);
            let report = t.run(HookAgent::Antigravity);
            assert_eq!(
                (report.removed.len(), report.warnings.len()),
                (0, 1),
                "{command}"
            );
            assert_eq!(t.read_json("repo/.agents/hooks.json"), value, "{command}");
        }
        let t = tree();
        t.write("repo/.agents/hooks.json", "[]");
        assert_eq!(t.run(HookAgent::Antigravity), Report::default());
    }

    #[test]
    fn a_broken_file_is_untouched_and_does_not_stop_the_rest() {
        let t = tree();
        let broken = t.write("home/.cursor/hooks.json", "{ ptuf hook cursor");
        let repo = t.write_json(
            "repo/.cursor/hooks.json",
            &json!({"hooks": {"preToolUse": [{"command": "ptuf hook cursor"}]}}),
        );
        let report = t.run(HookAgent::Cursor);
        assert_eq!(report.removed, [repo]);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(fs::read_to_string(broken).unwrap(), "{ ptuf hook cursor");
    }

    #[test]
    fn unexpected_shapes_hold_no_registration() {
        for body in [
            "[]",
            "{}",
            r#"{"hooks": 1}"#,
            r#"{"hooks": {"preToolUse": {}}}"#,
            "",
        ] {
            let t = tree();
            let path = t.write("repo/.cursor/hooks.json", body);
            assert_eq!(t.run(HookAgent::Cursor), Report::default(), "{body}");
            assert_eq!(fs::read_to_string(path).unwrap(), body);
        }
    }

    #[test]
    fn nothing_is_created_where_nothing_was_registered() {
        let t = tree();
        for agent in ALL {
            assert_eq!(t.run(*agent), Report::default(), "{agent:?}");
        }
        assert_eq!(fs::read_dir(&t.base).unwrap().count(), 0);
    }

    #[test]
    fn a_dry_run_reports_without_writing() {
        let t = tree();
        let body = r#"{"hooks":{"preToolUse":[{"bash":"ptuf hook copilot"}]}}"#;
        let json = t.write("repo/.github/hooks/ptuf.json", body);
        let script = t.write(
            "repo/.clinerules/hooks/PreToolUse",
            "# ptuf-managed: cline PreToolUse",
        );
        for (agent, path) in [(HookAgent::Copilot, &json), (HookAgent::Cline, &script)] {
            let report = run(agent, &t.places, None, true);
            assert_eq!(report, removed(&[path]), "{agent:?}");
        }
        assert_eq!(fs::read_to_string(json).unwrap(), body);
        assert!(script.exists());
    }

    #[test]
    fn an_explicit_file_is_the_only_one_touched() {
        let t = tree();
        let value = json!({"hooks": {"preToolUse": [{"command": "ptuf hook cursor"}]}});
        t.write_json("home/.cursor/hooks.json", &value);
        let other = t.write_json("elsewhere.json", &value);
        let report = run(HookAgent::Cursor, &t.places, Some(&other), false);
        assert_eq!(report, removed(&[&other]));
        assert_eq!(t.read_json("home/.cursor/hooks.json"), value);
    }

    #[test]
    fn a_home_that_is_the_repository_is_visited_once() {
        let t = tree();
        let path = t.write("home/.cursor/hooks.json", "broken");
        let places = Places {
            home: t.places.home.clone(),
            repo: t.places.home.clone(),
            opencode_home: None,
        };
        let report = run(HookAgent::Cursor, &places, None, false);
        assert_eq!(report.errors.len(), 1, "{}", path.display());
    }

    #[test]
    fn a_generated_path_that_cannot_be_read_is_an_error() {
        let t = tree();
        fs::create_dir_all(t.base.join("repo/.pi/extensions/ptuf.ts")).unwrap();
        assert_eq!(t.run(HookAgent::Pi).errors.len(), 1);
        assert!(remove_file(&t.base.join("missing")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_settings_file_stays_a_symlink() {
        let t = tree();
        let link = t.base.join("home/.claude/settings.json");
        let real = t.write_json("dotfiles/settings.json", &json!({"model": "x"}));
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        claude_code::install(&link, "ptuf", false).unwrap();
        assert!(link.is_symlink());
        assert!(
            fs::read_to_string(&real)
                .unwrap()
                .contains("hook claude-code")
        );

        assert_eq!(t.run(HookAgent::ClaudeCode), removed(&[&link]));
        assert!(link.is_symlink());
        assert_eq!(t.read_json("dotfiles/settings.json"), json!({"model": "x"}));
    }
}
