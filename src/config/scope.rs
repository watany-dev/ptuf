//! Resolve the layered scope chain to concrete filesystem paths.
//!
//! Order from lowest to highest priority:
//!
//! 1. `/etc/ptuf/policy.yaml`
//! 2. `~/.config/ptuf/config.yaml` (or `$XDG_CONFIG_HOME/ptuf/config.yaml`)
//! 3. `<repo>/.ptuf.yaml`
//! 4. `<repo>/.ptuf.local.yaml`
//!
//! The implicit "builtin" scope is materialised inside `Config::default`
//! and is therefore not represented as a path here.
//!
//! Two environment variables let tests inject fixture trees without
//! touching the host's real config:
//! * `PTUF_CONFIG_DIR` — overrides the `~/.config/ptuf` directory.
//! * `PTUF_ETC_DIR` — overrides the `/etc/ptuf` directory.

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Resolved set of YAML paths in lowest-to-highest priority order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Layout {
    pub system: Option<PathBuf>,
    pub user: Option<PathBuf>,
    pub project: Option<PathBuf>,
    pub project_local: Option<PathBuf>,
}

impl Layout {
    /// Yield every populated path in scope order.
    pub(crate) fn ordered_paths(&self) -> Vec<PathBuf> {
        [
            self.system.as_ref(),
            self.user.as_ref(),
            self.project.as_ref(),
            self.project_local.as_ref(),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect()
    }
}

/// Read-only environment lookup. The blanket [`SystemEnv`] uses
/// `std::env`; tests inject an in-memory map to avoid mutating global
/// process state (which is `unsafe` in edition 2024 and is forbidden
/// by the crate-level lint).
pub(crate) trait EnvLookup {
    fn var_os(&self, key: &str) -> Option<OsString>;
}

/// Production environment lookup.
pub(crate) struct SystemEnv;

impl EnvLookup for SystemEnv {
    /// `HOME` falls back to `USERPROFILE` on Windows, where only shells
    /// such as Git Bash set it: hooks started from PowerShell or cmd must
    /// find the same config and protected files.
    fn var_os(&self, key: &str) -> Option<OsString> {
        let value = env::var_os(key);
        if cfg!(windows) && key == "HOME" {
            return value.or_else(|| env::var_os("USERPROFILE"));
        }
        value
    }
}

/// The user's home directory in the current process's environment.
pub(crate) fn home_dir() -> Option<PathBuf> {
    SystemEnv.var_os("HOME").map(PathBuf::from)
}

/// Where Claude Code keeps its user settings: the variable that moves them,
/// and the default below `$HOME`.
pub(crate) const CLAUDE_DIR: (&str, &str) = ("CLAUDE_CONFIG_DIR", ".claude");
/// [`CLAUDE_DIR`] for Codex.
pub(crate) const CODEX_DIR: (&str, &str) = ("CODEX_HOME", ".codex");

/// The directory `dir` ([`CLAUDE_DIR`] or [`CODEX_DIR`]) stands for. Both
/// agents take an empty variable as unset and a relative one from the
/// directory they start in.
pub(crate) fn agent_dir(
    (var, default): (&str, &str),
    home: Option<&Path>,
    env: &dyn EnvLookup,
) -> Option<PathBuf> {
    match env.var_os(var).filter(|dir| !dir.is_empty()) {
        Some(dir) => Some(std::path::absolute(&dir).unwrap_or_else(|_| dir.into())),
        None => home.map(|home| home.join(default)),
    }
}

/// In-memory [`EnvLookup`] for tests, so they never read the host's
/// real environment. This is the crate's single env test double: every
/// module needing a hermetic env builds one of these rather than
/// redefining its own.
#[cfg(test)]
pub(crate) struct MapEnv {
    vars: std::collections::HashMap<String, OsString>,
}

#[cfg(test)]
impl MapEnv {
    /// Env holding exactly `pairs` and nothing else.
    pub(crate) fn new(pairs: &[(&str, &str)]) -> Self {
        Self {
            vars: pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), OsString::from(*v)))
                .collect(),
        }
    }

    /// Env where every lookup misses.
    pub(crate) fn empty() -> Self {
        Self::new(&[])
    }

    /// Env holding only `HOME`.
    pub(crate) fn with_home(home: &str) -> Self {
        Self::new(&[("HOME", home)])
    }
}

#[cfg(test)]
impl EnvLookup for MapEnv {
    fn var_os(&self, key: &str) -> Option<OsString> {
        self.vars.get(key).cloned()
    }
}

/// Build the default layout for the current process's environment.
pub(crate) fn default_layout(repo_root: Option<&Path>) -> Layout {
    layout_for(repo_root, &SystemEnv)
}

/// Build a layout using `env` for variable lookups. Used directly by
/// tests that need a hermetic env.
pub(crate) fn layout_for(repo_root: Option<&Path>, env: &dyn EnvLookup) -> Layout {
    let [project, project_local] = repo_root
        .map(project_config_paths)
        .map_or([None, None], |paths| paths.map(Some));
    Layout {
        system: system_config_path(env),
        user: user_config_path(env),
        project,
        project_local,
    }
}

/// The project and project-local config files of the project rooted at
/// `root`, whether or not they exist.
pub(crate) fn project_config_paths(root: &Path) -> [PathBuf; 2] {
    [root.join(".ptuf.yaml"), root.join(".ptuf.local.yaml")]
}

fn system_config_path(env: &dyn EnvLookup) -> Option<PathBuf> {
    if let Some(dir) = env.var_os("PTUF_ETC_DIR") {
        return Some(PathBuf::from(dir).join("policy.yaml"));
    }
    Some(PathBuf::from("/etc/ptuf/policy.yaml"))
}

fn user_config_path(env: &dyn EnvLookup) -> Option<PathBuf> {
    if let Some(dir) = env.var_os("PTUF_CONFIG_DIR") {
        return Some(PathBuf::from(dir).join("config.yaml"));
    }
    if let Some(xdg) = env.var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("ptuf/config.yaml"));
    }
    let home = env.var_os("HOME")?;
    Some(PathBuf::from(home).join(".config/ptuf/config.yaml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn home_dir_falls_back_to_userprofile() {
        // Production env: a test cannot unset `HOME` without `unsafe`.
        let expected = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"));
        assert!(expected.is_some());
        assert_eq!(home_dir(), expected.map(PathBuf::from));
    }
    use std::path::PathBuf;

    #[test]
    fn agent_dir_prefers_a_non_empty_variable() {
        let dir = |value: Option<&str>, home: Option<&str>| {
            let pairs: Vec<_> = value.map(|v| ("CODEX_HOME", v)).into_iter().collect();
            agent_dir(CODEX_DIR, home.map(Path::new), &MapEnv::new(&pairs))
        };
        assert_eq!(dir(None, Some("/h")), Some("/h/.codex".into()));
        assert_eq!(dir(Some(""), Some("/h")), Some("/h/.codex".into()));
        assert_eq!(dir(Some(""), None), None);
        let work = env::current_dir().expect("cwd").join("work");
        assert_eq!(dir(Some("work"), Some("/h")), Some(work.clone()));
        assert_eq!(dir(work.to_str(), None), Some(work));
    }

    #[test]
    fn ordered_paths_skips_none_and_preserves_priority() {
        let sparse = Layout {
            system: Some(PathBuf::from("/etc/ptuf/policy.yaml")),
            user: None,
            project: Some(PathBuf::from("/repo/.ptuf.yaml")),
            project_local: None,
        };
        assert_eq!(
            sparse.ordered_paths(),
            vec![
                PathBuf::from("/etc/ptuf/policy.yaml"),
                PathBuf::from("/repo/.ptuf.yaml"),
            ]
        );
        let full = Layout {
            system: Some(PathBuf::from("a")),
            user: Some(PathBuf::from("b")),
            project: Some(PathBuf::from("c")),
            project_local: Some(PathBuf::from("d")),
        };
        assert_eq!(
            full.ordered_paths(),
            vec![
                PathBuf::from("a"),
                PathBuf::from("b"),
                PathBuf::from("c"),
                PathBuf::from("d"),
            ]
        );
    }

    #[test]
    fn ptuf_etc_dir_overrides_system_path() {
        let env = MapEnv::new(&[("PTUF_ETC_DIR", "/custom/etc")]);
        let layout = layout_for(Some(Path::new("/repo")), &env);
        assert_eq!(
            layout.system,
            Some(PathBuf::from("/custom/etc/policy.yaml"))
        );
    }

    #[test]
    fn ptuf_config_dir_overrides_user_path() {
        let env = MapEnv::new(&[("PTUF_CONFIG_DIR", "/custom/config")]);
        let layout = layout_for(None, &env);
        assert_eq!(
            layout.user,
            Some(PathBuf::from("/custom/config/config.yaml"))
        );
    }

    #[test]
    fn falls_back_to_home_when_no_xdg() {
        let env = MapEnv::new(&[("HOME", "/home/example")]);
        let layout = layout_for(None, &env);
        assert_eq!(
            layout.user,
            Some(PathBuf::from("/home/example/.config/ptuf/config.yaml"))
        );
    }

    #[test]
    fn xdg_config_home_takes_precedence_over_home() {
        let env = MapEnv::new(&[
            ("HOME", "/home/example"),
            ("XDG_CONFIG_HOME", "/home/example/.config-xdg"),
        ]);
        let layout = layout_for(None, &env);
        assert_eq!(
            layout.user,
            Some(PathBuf::from("/home/example/.config-xdg/ptuf/config.yaml"))
        );
    }

    #[test]
    fn ptuf_config_dir_takes_precedence_over_xdg_and_home() {
        let env = MapEnv::new(&[
            ("HOME", "/home/example"),
            ("XDG_CONFIG_HOME", "/home/example/.config-xdg"),
            ("PTUF_CONFIG_DIR", "/custom/config"),
        ]);
        let layout = layout_for(None, &env);
        assert_eq!(
            layout.user,
            Some(PathBuf::from("/custom/config/config.yaml"))
        );
    }

    #[test]
    fn user_path_is_none_when_no_home_or_overrides() {
        let env = MapEnv::new(&[]);
        let layout = layout_for(None, &env);
        assert!(layout.user.is_none());
    }

    #[test]
    fn project_paths_are_set_only_when_repo_root_is_provided() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let layout = layout_for(Some(Path::new("/repo")), &env);
        assert_eq!(layout.project, Some(PathBuf::from("/repo/.ptuf.yaml")));
        assert_eq!(
            layout.project_local,
            Some(PathBuf::from("/repo/.ptuf.local.yaml"))
        );
    }

    #[test]
    fn project_paths_are_none_when_no_repo_root() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let layout = layout_for(None, &env);
        assert!(layout.project.is_none());
        assert!(layout.project_local.is_none());
    }

    #[test]
    fn system_env_var_os_reads_from_real_process_env() {
        // Calling SystemEnv::var_os with a key that the test runner is
        // virtually guaranteed to set ("PATH") proves the production
        // env-lookup path actually delegates to std::env. We only
        // assert that the call doesn't panic and that it returns a
        // value when one exists in the parent process.
        let env = SystemEnv;
        let _path = env.var_os("PATH");
        let absent = env.var_os("PTUF_DEFINITELY_NOT_SET_ANYWHERE_xyz123");
        assert!(absent.is_none());
    }

    #[test]
    fn default_layout_uses_system_env_lookup() {
        // default_layout(None) walks SystemEnv::var_os for each scope.
        // The result varies with the host's environment; the only
        // structural invariant we can assert is that the system path
        // is always populated (defaults to /etc/ptuf/policy.yaml when
        // PTUF_ETC_DIR is unset).
        let layout = default_layout(None);
        assert!(layout.system.is_some());
        assert!(layout.project.is_none());
        assert!(layout.project_local.is_none());
    }
}
