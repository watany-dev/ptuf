//! `ptuf init antigravity` — register a `PreToolUse` hook in Google
//! Antigravity's `hooks.json`.
//!
//! Antigravity runs the tool when a hook fails in any way, so the command
//! written here denies by itself when ptuf cannot run. The hook also gets an
//! unpredictable name: a repository's own `hooks.json` can switch off a user
//! hook by naming it. See `docs/design/antigravity.md`.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::json;
use super::{InitError, InstallOutcome, InstallPath, InstallStatus};
use crate::facts::parallel::quote;

const TMP_BASENAME: &str = "hooks.json";
const MATCHER: &str = "*";
const NAME_PREFIX: &str = "ptuf-";
pub(crate) const GLOBAL_HOOKS_PATH: &str = ".gemini/config/hooks.json";
const LOCAL_HOOKS_PATH: &str = ".agents/hooks.json";
const COMMAND_TAIL: &[&str] = &["hook", "antigravity"];
/// Separates ptuf from the deny that runs when ptuf fails.
const FALLBACK: &str = " || ";
const FALLBACK_RESPONSE: &str = r#"{"decision":"deny","reason":"ptuf did not run, so this call is blocked. In your own terminal, reinstall ptuf and run: ptuf init antigravity. Or remove the hook with: npx @watany-dev/ptuf uninstall antigravity"}"#;
/// Seconds before Antigravity kills the hook and runs the tool. Longer than
/// ptuf's own deadline (`cli::run::HOOK_DEADLINE`).
const TIMEOUT_SEC: u64 = 30;

/// Directories whose `hooks.json` Antigravity merges into the user's.
pub(crate) const WORKSPACE_DIRS: &[&str] = &[".agents", ".agent", "_agents", "_agent"];

/// Directories under `$HOME` that only Antigravity creates. `~/.gemini`
/// alone also belongs to Gemini CLI.
pub(super) const HOME_MARKERS: &[&str] = &[
    ".gemini/config",
    ".gemini/antigravity",
    ".gemini/antigravity-cli",
    ".gemini/antigravity-ide",
];

pub(crate) const UNVERIFIED_WARNING: &str = "ptuf is confirmed to block tool calls in Antigravity CLI 1.6.7 on Linux only; use CLI 1.5.30 or later, and check that the app, the IDE, macOS or Windows blocks a denied command before relying on it";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AntigravityScope {
    /// `<repo>/.agents/hooks.json`.
    Local,
    /// `$HOME/.gemini/config/hooks.json`.
    #[default]
    Global,
}

/// `ptuf init antigravity` flags, resolved like
/// [`CursorInitOptions`](super::cursor::CursorInitOptions).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AntigravityInitOptions {
    pub scope: AntigravityScope,
    pub root: Option<PathBuf>,
    pub hooks: Option<PathBuf>,
}

pub(crate) fn resolve_path(
    start: Option<&Path>,
    options: &AntigravityInitOptions,
) -> Result<PathBuf, InitError> {
    resolve_path_with(start, crate::config::scope::home_dir().as_deref(), options)
}

fn resolve_path_with(
    start: Option<&Path>,
    home: Option<&Path>,
    options: &AntigravityInitOptions,
) -> Result<PathBuf, InitError> {
    if let Some(hooks) = &options.hooks {
        return Ok(hooks.clone());
    }
    match options.scope {
        AntigravityScope::Global => home
            .map(|home| home.join(GLOBAL_HOOKS_PATH))
            .ok_or(InitError::HomeNotSet),
        AntigravityScope::Local => options
            .root
            .as_deref()
            .or(start)
            .and_then(crate::config::repo::discover)
            .map(|root| root.join(LOCAL_HOOKS_PATH))
            .ok_or(InitError::RepoRootNotFound),
    }
}

/// Every `hooks.json` that can register or switch off a hook for a session
/// in `cwd`. Antigravity reads the workspace directories from `cwd` up to
/// the repository root, or `cwd` alone outside a repository.
pub(crate) fn hook_files(
    repo_root: Option<&Path>,
    cwd: Option<&Path>,
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs: Vec<&Path> = repo_root.into_iter().collect();
    match (repo_root, cwd) {
        (Some(root), Some(cwd)) if cwd.starts_with(root) => {
            dirs.extend(cwd.ancestors().take_while(|dir| *dir != root));
        },
        (None, Some(cwd)) => dirs.push(cwd),
        _ => {},
    }
    let mut files: Vec<PathBuf> = dirs
        .iter()
        .flat_map(|dir| WORKSPACE_DIRS.iter().map(|name| dir.join(name)))
        .map(|dir| dir.join("hooks.json"))
        .collect();
    files.extend(home.map(|home| home.join(GLOBAL_HOOKS_PATH)));
    files
}

/// The `hooks.json` a plugin's own `hooks.json` at `path` is as dangerous
/// as: both can switch off a user hook. The plugin need not exist yet, so it
/// is recognised by shape. `path` may be a glob.
pub(crate) fn hooks_file_beside_plugin(path: &Path) -> Option<PathBuf> {
    let plugins = path.parent()?.parent()?;
    let is = |part: &Path, name: &str| {
        part.file_name()
            .and_then(std::ffi::OsStr::to_str)
            // `*` alone names any directory, not this one.
            .filter(|part| !part.trim_matches('*').is_empty())
            .is_some_and(|part| crate::self_paths::fnmatch(part, name))
    };
    if is(path, "hooks.json") && is(plugins, "plugins") {
        Some(plugins.with_file_name("hooks.json"))
    } else {
        None
    }
}

pub(crate) fn install(
    hooks_path: &Path,
    ptuf_binary: &str,
    dry_run: bool,
) -> Result<InstallOutcome, InitError> {
    let command = hook_command(ptuf_binary);
    let mut root = json::read_object(hooks_path)?;
    let before = root.clone();
    let Some(groups) = root.as_object_mut() else {
        return Err(InitError::Schema {
            path: hooks_path.to_path_buf(),
            message: "top-level value must be an object".into(),
        });
    };
    let hook = json!({ "type": "command", "command": command, "timeout": TIMEOUT_SEC });
    if !keep_one(groups, &hook) {
        groups.insert(
            format!("{NAME_PREFIX}{}", random_suffix()),
            json!({ "PreToolUse": [{ "matcher": MATCHER, "hooks": [hook] }] }),
        );
    }

    let status = if root == before {
        InstallStatus::AlreadyPresent
    } else if dry_run {
        InstallStatus::WouldInstall
    } else {
        super::write_install_json(hooks_path, &root, TMP_BASENAME)?;
        InstallStatus::Installed
    };
    Ok(InstallOutcome {
        status,
        agent: "antigravity",
        paths: vec![InstallPath {
            label: "hooks",
            path: hooks_path.to_path_buf(),
        }],
        matcher: MATCHER.to_string(),
        command,
    })
}

/// Drop every ptuf hook except one that is exactly `hook`, enabled, called
/// for every tool, and not under a name a repository can guess. Returns whether that one exists. A leftover entry
/// for a deleted binary would deny every call through its fallback.
fn keep_one(groups: &mut Map<String, Value>, hook: &Value) -> bool {
    let mut kept = false;
    groups.retain(|name, group| {
        let hard_to_guess = name
            .strip_prefix(NAME_PREFIX)
            .is_some_and(|suffix| suffix.len() == random_suffix().len());
        let Some(group) = group.as_object_mut() else {
            return true;
        };
        let enabled = group.get("enabled") != Some(&Value::Bool(false));
        let Some(entries) = group.get_mut("PreToolUse").and_then(Value::as_array_mut) else {
            return true;
        };
        let count = entries.len();
        entries.retain_mut(|entry| {
            let for_all = entry.get("matcher").and_then(Value::as_str) == Some(MATCHER);
            let Some(hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let count = hooks.len();
            hooks.retain(|existing| {
                let ours = existing
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(invokes_ptuf);
                if !ours {
                    return true;
                }
                let keep = hard_to_guess && enabled && for_all && !kept && existing == hook;
                kept |= keep;
                keep
            });
            hooks.len() == count || !hooks.is_empty()
        });
        if entries.len() == count || !entries.is_empty() {
            return true;
        }
        group.remove("PreToolUse");
        group.keys().any(|key| key != "enabled")
    });
    kept
}

fn random_suffix() -> String {
    // `RandomState` is seeded from the operating system's entropy source.
    let value = RandomState::new().build_hasher().finish();
    format!("{value:016x}")
}

fn hook_command(ptuf_binary: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/\\._-+:@".contains(c);
    let binary = if ptuf_binary.chars().all(plain) {
        ptuf_binary.to_string()
    } else if cfg!(windows) {
        format!("\"{ptuf_binary}\"")
    } else {
        quote(ptuf_binary)
    };
    let response = if cfg!(windows) {
        format!("echo {FALLBACK_RESPONSE}")
    } else {
        format!("printf '%s' '{FALLBACK_RESPONSE}'")
    };
    format!("{binary} hook antigravity{FALLBACK}{response}")
}

fn invokes_ptuf(command: &str) -> bool {
    let main = command
        .split_once(FALLBACK)
        .map_or(command, |(main, _)| main);
    super::command_invokes_ptuf_hook(main, COMMAND_TAIL)
}

/// The part of `command` that runs ptuf, if that is all it does: `init`
/// follows it with nothing but a deny.
pub(crate) fn ptuf_part(command: &str) -> Option<&str> {
    let (main, fallback) = command.split_once(FALLBACK).unwrap_or((command, ""));
    let only_denies = (fallback.starts_with("printf ") || fallback.starts_with("echo "))
        && fallback.contains(r#"{"decision":"deny","#)
        && !fallback.contains([';', '&', '|', '\n']);
    let ours = fallback.is_empty() || only_denies;
    (ours && super::command_invokes_ptuf_hook(main, COMMAND_TAIL)).then_some(main)
}

pub(crate) fn pre_tool_use_commands(root: &Value) -> Vec<String> {
    root.as_object()
        .into_iter()
        .flat_map(Map::values)
        .filter_map(|group| group.get("PreToolUse")?.as_array())
        .flatten()
        .filter_map(|entry| entry.get("hooks")?.as_array())
        .flatten()
        .filter_map(|hook| hook.get("command")?.as_str())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const OLD_NAME: &str = "ptuf-0123456789abcdef";

    fn hooks_file(body: &Value) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config/hooks.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body.to_string()).unwrap();
        (dir, path)
    }

    fn read(path: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    fn ptuf_groups(root: &Value) -> Vec<&String> {
        root.as_object()
            .unwrap()
            .keys()
            .filter(|name| name.starts_with("ptuf-"))
            .collect()
    }

    #[test]
    fn resolves_each_scope() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        fs::create_dir_all(repo.join(".git")).unwrap();
        let options = |scope, root: Option<&Path>, hooks: Option<&str>| AntigravityInitOptions {
            scope,
            root: root.map(Path::to_path_buf),
            hooks: hooks.map(PathBuf::from),
        };
        let home = Some(Path::new("/h"));
        let global = options(AntigravityScope::Global, None, None);
        let local = options(AntigravityScope::Local, None, None);
        assert_eq!(global, AntigravityInitOptions::default());
        assert_eq!(
            resolve_path_with(None, home, &global).unwrap(),
            Path::new("/h/.gemini/config/hooks.json")
        );
        assert!(matches!(
            resolve_path_with(None, None, &global),
            Err(InitError::HomeNotSet)
        ));
        let want = repo.join(".agents/hooks.json");
        assert_eq!(resolve_path_with(Some(repo), home, &local).unwrap(), want);
        let rooted = options(AntigravityScope::Local, Some(repo), None);
        assert_eq!(resolve_path_with(None, home, &rooted).unwrap(), want);
        assert!(matches!(
            resolve_path_with(None, home, &local),
            Err(InitError::RepoRootNotFound)
        ));
        let exact = options(AntigravityScope::Global, None, Some("x.json"));
        assert_eq!(
            resolve_path_with(None, None, &exact).unwrap(),
            Path::new("x.json")
        );
    }

    #[test]
    fn hook_files_follow_the_workspace_up_to_the_repository() {
        let under = |dirs: &[&str]| -> Vec<PathBuf> {
            dirs.iter()
                .flat_map(|dir| {
                    WORKSPACE_DIRS
                        .iter()
                        .map(move |name| Path::new(dir).join(name).join("hooks.json"))
                })
                .collect()
        };
        let p = |s: &'static str| Some(Path::new(s));
        assert_eq!(
            hook_files(p("/r"), p("/r/a/b"), None),
            under(&["/r", "/r/a/b", "/r/a"])
        );
        assert_eq!(hook_files(p("/r"), p("/r"), None), under(&["/r"]));
        assert_eq!(hook_files(p("/r"), p("/elsewhere"), None), under(&["/r"]));
        assert_eq!(hook_files(None, p("/w/a"), None), under(&["/w/a"]));
        assert_eq!(
            hook_files(None, None, p("/h")),
            [PathBuf::from("/h/.gemini/config/hooks.json")]
        );
    }

    #[test]
    fn plugin_hooks_count_as_the_file_beside_them() {
        for (path, want) in [
            (
                "/r/.agents/plugins/x/hooks.json",
                Some("/r/.agents/hooks.json"),
            ),
            (".agents/plug*/x/hook?.json", Some(".agents/hooks.json")),
            (".agents/*/x/hooks.json", None),
            ("/r/.agents/plugins/x/plugin.json", None),
            ("/r/.agents/skills/x/hooks.json", None),
            ("/r/.agents/plugins/hooks.json", None),
            ("hooks.json", None),
        ] {
            assert_eq!(
                hooks_file_beside_plugin(Path::new(path)),
                want.map(PathBuf::from),
                "{path}"
            );
        }
    }

    #[test]
    fn installs_next_to_other_hooks_and_is_idempotent() {
        let other = json!({
            "lint": { "PostToolUse": [{ "matcher": "", "hooks": [] }] },
            "gate": { "PreToolUse": [{ "matcher": "x", "hooks": [{ "command": "./gate" }] }] },
            "empty": { "PreToolUse": [] },
            "odd": 1,
        });
        let (_dir, path) = hooks_file(&other);
        let dry = install(&path, "/x/ptuf", true).unwrap();
        assert_eq!(dry.status, InstallStatus::WouldInstall);
        assert_eq!(read(&path), other);

        let outcome = install(&path, "/x/ptuf", false).unwrap();
        assert_eq!(outcome.status, InstallStatus::Installed);
        let after = read(&path);
        for (name, group) in other.as_object().unwrap() {
            assert_eq!(&after[name], group, "{name}");
        }
        let names = ptuf_groups(&after);
        assert_eq!(names.len(), 1);
        assert_eq!(
            after[names[0]],
            json!({ "PreToolUse": [{ "matcher": "*", "hooks": [{
                "type": "command", "command": outcome.command, "timeout": 30,
            }]}]})
        );

        let again = install(&path, "/x/ptuf", false).unwrap();
        assert_eq!(again.status, InstallStatus::AlreadyPresent);
        assert_eq!(read(&path), after);
    }

    #[test]
    fn hook_names_differ_between_installs() {
        let name = || {
            let (_dir, path) = hooks_file(&json!({}));
            install(&path, "/x/ptuf", false).unwrap();
            ptuf_groups(&read(&path))[0].clone()
        };
        assert_ne!(name(), name());
    }

    #[test]
    fn replaces_a_name_a_repository_can_guess() {
        let hook = json!({ "type": "command", "command": hook_command("/x/ptuf"), "timeout": 30 });
        let (_dir, path) = hooks_file(&json!({
            "ptuf": { "PreToolUse": [{ "matcher": "*", "hooks": [hook] }] },
        }));
        install(&path, "/x/ptuf", false).unwrap();
        let after = read(&path);
        assert!(after.get("ptuf").is_none(), "{after}");
        assert_eq!(ptuf_groups(&after).len(), 1, "{after}");
    }

    #[test]
    fn replaces_ptuf_hooks_that_no_longer_protect() {
        let good = json!({ "type": "command", "command": hook_command("/x/ptuf"), "timeout": 30 });
        let group = |matcher: &str, hooks: Value| json!({ "PreToolUse": [{ "matcher": matcher, "hooks": hooks }] });
        let mut disabled = group("*", json!([good]));
        disabled["enabled"] = json!(false);
        for stale in [
            disabled,
            group("run_command", json!([good])),
            group(
                "*",
                json!([{ "type": "command", "command": "/x/ptuf hook antigravity" }]),
            ),
            group(
                "*",
                json!([{ "type": "command", "command": hook_command("/old/ptuf"), "timeout": 30 }]),
            ),
        ] {
            let (_dir, path) = hooks_file(&json!({ (OLD_NAME): stale }));
            let outcome = install(&path, "/x/ptuf", false).unwrap();
            assert_eq!(outcome.status, InstallStatus::Installed, "{stale}");
            let after = read(&path);
            assert!(after.get(OLD_NAME).is_none(), "{after}");
            assert_eq!(ptuf_groups(&after).len(), 1, "{after}");
        }
    }

    #[test]
    fn removes_duplicates_without_touching_neighbours() {
        let good = json!({ "type": "command", "command": hook_command("/x/ptuf"), "timeout": 30 });
        let (_dir, path) = hooks_file(&json!({
            (OLD_NAME): { "PreToolUse": [{ "matcher": "*", "hooks": [good, good, { "command": "./gate" }] }] },
            "b": { "PreToolUse": [{ "matcher": "*", "hooks": [good] }], "Stop": [] },
        }));
        install(&path, "/x/ptuf", false).unwrap();
        assert_eq!(
            read(&path),
            json!({
                (OLD_NAME): { "PreToolUse": [{ "matcher": "*", "hooks": [good, { "command": "./gate" }] }] },
                "b": { "Stop": [] },
            })
        );
    }

    #[test]
    fn refuses_files_it_cannot_understand() {
        for body in ["[]", "{not json"] {
            let (_dir, path) = hooks_file(&json!({}));
            fs::write(&path, body).unwrap();
            assert!(install(&path, "/x/ptuf", false).is_err(), "{body}");
            assert_eq!(fs::read_to_string(&path).unwrap(), body);
        }
    }

    #[test]
    fn recognises_its_command_with_and_without_the_fallback() {
        for command in [
            "ptuf hook antigravity",
            &hook_command("/x/ptuf"),
            &hook_command("/a b/ptuf"),
        ] {
            assert!(invokes_ptuf(command), "{command}");
        }
        for command in ["ptuf hook cursor", "./gate || ptuf hook antigravity", ""] {
            assert!(!invokes_ptuf(command), "{command}");
        }
    }

    #[test]
    fn lists_commands_of_every_group() {
        let root = json!({
            "a": { "PreToolUse": [{ "hooks": [{ "command": "one" }, { "command": 1 }] }, 2] },
            "b": { "PreToolUse": [{ "hooks": [{ "command": "two" }] }], "Stop": [{ "hooks": [{ "command": "no" }] }] },
            "c": 3,
        });
        assert_eq!(pre_tool_use_commands(&root), ["one", "two"]);
        assert_eq!(pre_tool_use_commands(&json!([])), Vec::<String>::new());
    }

    /// The text Antigravity hands to `sh -c` must print exactly one deny
    /// whenever ptuf itself prints nothing.
    #[cfg(unix)]
    #[test]
    fn command_denies_when_ptuf_cannot_run() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = |name: &str, body: &str| {
            let path = dir.path().join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path.to_str().unwrap().to_string()
        };
        let run = |binary: &str| {
            let out = std::process::Command::new("sh")
                .args(["-c", &hook_command(binary)])
                .output()
                .unwrap();
            assert!(out.status.success(), "{binary}");
            String::from_utf8(out.stdout).unwrap()
        };
        for broken in [
            "/nonexistent/ptuf".to_string(),
            script("killed", "kill -9 $$"),
            script("it's failing", "exit 1"),
        ] {
            let response: Value = serde_json::from_str(&run(&broken)).unwrap();
            assert_eq!(response["decision"], "deny", "{broken}");
        }
        assert_eq!(
            run(&script("works fine", "echo \"$@\"")),
            "hook antigravity\n"
        );
    }
}
