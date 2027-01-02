//! Decide which directory's configuration governs a call.
//!
//! [`discover`] is the plain `git`-like search for the closest `.git`.
//! It is not enough on its own: the agent can create a `.git` (`git init
//! sub`) and `cd` next to it, so [`active_root`] also looks at the
//! directories around the closest repository and at where the agent's
//! session started.

use std::path::{Path, PathBuf};

use super::scope::{EnvLookup, project_config_paths};
use crate::facts::path::canonicalize;

/// Search from `start` upwards for the first ancestor that contains a
/// `.git` entry (file or directory — git submodules use a file).
/// Returns `None` if no such ancestor exists.
pub(crate) fn discover(start: &Path) -> Option<PathBuf> {
    ancestor_where(start, |dir| dir.join(".git").exists())
}

/// The repository git itself would use from `start`: like [`discover`],
/// but a directory named `.git` that is no repository (`mkdir .git`) is
/// passed over, as git does, unless there is nothing else.
pub(crate) fn checkout(start: &Path) -> Option<PathBuf> {
    ancestor_where(start, |dir| {
        let git = dir.join(".git");
        git.is_file()
            || (git.join("objects").exists()
                && git.join("refs").exists()
                && read_head(&git).is_some())
    })
    .or_else(|| discover(start))
}

/// The content of `HEAD` in `git_dir`, if git would accept it: a branch or
/// a commit.
pub(crate) fn read_head(git_dir: &Path) -> Option<String> {
    let head = git_dir.join("HEAD");
    // Opening a FIFO would hang the hook.
    if !head.is_file() {
        return None;
    }
    let head = std::fs::read_to_string(head).ok()?.trim().to_string();
    let valid = head
        .strip_prefix("ref:")
        .is_some_and(|name| name.trim_start().starts_with("refs/"))
        || (head.len() >= 40 && head.bytes().all(|b| b.is_ascii_hexdigit()));
    valid.then_some(head)
}

fn ancestor_where(start: &Path, pred: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| pred(dir))
        .map(Path::to_path_buf)
}

/// The project root for a process running in `cwd`.
///
/// Claude Code runs hooks wherever the agent last `cd`ed to, but keeps
/// `CLAUDE_PROJECT_DIR` at the directory the session started in, so that
/// project wins over whatever surrounds `cwd`. A session started outside
/// any project (`~`, a folder of repositories) leaves the choice to `cwd`.
pub(crate) fn active_root(cwd: Option<&Path>, env: &dyn EnvLookup) -> Option<PathBuf> {
    let session = session_dir(env);
    let is_project = |dir: &PathBuf| config_dirs(dir, env).next().is_some();
    session
        .as_deref()
        .and_then(|dir| governing_root(dir, env))
        .filter(is_project)
        .or_else(|| cwd.and_then(|dir| governing_root(dir, env)))
        .or_else(|| session.filter(is_project))
}

/// Where the agent's session started, if the agent tells.
fn session_dir(env: &dyn EnvLookup) -> Option<PathBuf> {
    env.var_os("CLAUDE_PROJECT_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute() && dir.is_dir())
        .map(|dir| canonicalize(&dir).unwrap_or(dir))
}

/// The directory the agent works in when [`active_root`] finds no project:
/// unlike a project it may be `$HOME`.
pub(crate) fn start_dir(cwd: Option<&Path>, env: &dyn EnvLookup) -> Option<PathBuf> {
    session_dir(env).or_else(|| cwd.map(Path::to_path_buf))
}

/// The closest repository around `start`, unless a directory enclosing it
/// has a project config: then the outermost such directory. Outermost,
/// because the agent can write a config next to a `.git` it creates.
pub(crate) fn governing_root(start: &Path, env: &dyn EnvLookup) -> Option<PathBuf> {
    let nearest = discover(start);
    config_dirs(nearest.as_deref().unwrap_or(start), env)
        .filter(|dir| project_config_paths(dir).iter().any(|path| path.is_file()))
        .last()
        .map(Path::to_path_buf)
        .or(nearest)
}

/// The config files that would change the outcome of [`active_root`] if
/// they were created, given the `root` it returned for `cwd`.
pub(crate) fn config_slots(
    root: Option<&Path>,
    cwd: Option<&Path>,
    env: &dyn EnvLookup,
) -> Vec<PathBuf> {
    let around_cwd = cwd.map(|dir| governing_root(dir, env).unwrap_or_else(|| dir.to_path_buf()));
    [root, around_cwd.as_deref()]
        .into_iter()
        .flatten()
        .flat_map(|from| config_dirs(from, env))
        .flat_map(project_config_paths)
        .collect()
}

/// `from` and the directories above it whose project config
/// [`governing_root`] would read. Stops below `$HOME`: what lies there and
/// above belongs to no single project, and the user scope covers it.
fn config_dirs<'a>(from: &'a Path, env: &dyn EnvLookup) -> impl Iterator<Item = &'a Path> {
    let home = env
        .var_os("HOME")
        .map(PathBuf::from)
        .map(|home| canonicalize(&home).unwrap_or(home));
    from.ancestors().take_while(move |dir| {
        let dir = canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        !home.as_deref().is_some_and(|home| home.starts_with(&dir))
    })
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::config::scope::MapEnv;
    use std::env;
    use std::fs;

    /// Per-test unique directory. Sharing one parent across tests is
    /// racy under `cargo test`'s default thread pool, so each caller
    /// passes a unique label (typically `line!()`).
    fn unique_root(label: u32) -> PathBuf {
        let dir = env::temp_dir().join(format!("ptuf-repo-test-{}-{}", std::process::id(), label));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    #[test]
    fn discover_finds_git_dir_on_starting_path() {
        let base = unique_root(line!());
        let root = base.join("a");
        fs::create_dir_all(root.join(".git")).expect("git dir");
        let found = discover(&root).expect("should find");
        assert_eq!(found, root);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn discover_walks_upwards() {
        let base = unique_root(line!());
        let root = base.join("b");
        let nested = root.join("nested/deep");
        fs::create_dir_all(&nested).expect("dirs");
        fs::create_dir_all(root.join(".git")).expect("git dir");
        let found = discover(&nested).expect("should find");
        assert_eq!(found, root);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn discover_handles_git_file_for_submodules() {
        let base = unique_root(line!());
        let root = base.join("c");
        fs::create_dir_all(&root).expect("dirs");
        fs::write(root.join(".git"), "gitdir: ../parent/.git/modules/c").expect("git file");
        let found = discover(&root).expect("should find");
        assert_eq!(found, root);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn discover_returns_none_if_no_git_anywhere() {
        let base = unique_root(line!());
        let root = base.join("d/no-repo");
        fs::create_dir_all(&root).expect("dirs");
        // Walk up from this dir; we may eventually hit a real .git
        // somewhere on the host's filesystem (CI or /). To keep the
        // assertion deterministic, check that the discovered root, if
        // any, is NOT inside our test tree.
        if let Some(found) = discover(&root) {
            assert!(
                !found.starts_with(&base),
                "unexpected .git inside test tree at {found:?}"
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    /// `<tmp>/ws/sub`, returned as canonical paths.
    fn nested() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = canonicalize(dir.path()).expect("canonical").join("ws");
        let sub = ws.join("sub");
        fs::create_dir_all(&sub).expect("dirs");
        (dir, ws, sub)
    }

    fn git(dir: &Path) {
        fs::create_dir_all(dir.join(".git")).expect("git dir");
    }

    fn config(dir: &Path) {
        fs::write(dir.join(".ptuf.yaml"), "version: 1\n").expect("config");
    }

    #[test]
    fn governing_root_passes_nested_repositories_for_an_enclosing_config() {
        let (_dir, ws, sub) = nested();
        git(&ws);
        git(&sub);
        assert_eq!(governing_root(&sub, &MapEnv::empty()), Some(sub.clone()));
        fs::write(ws.join(".ptuf.local.yaml"), "version: 1\n").expect("config");
        assert_eq!(governing_root(&sub, &MapEnv::empty()), Some(ws.clone()));
        config(&sub);
        assert_eq!(governing_root(&sub, &MapEnv::empty()), Some(ws));
    }

    #[test]
    fn governing_root_ignores_a_config_below_the_closest_repository() {
        let (_dir, ws, sub) = nested();
        git(&ws);
        config(&sub);
        assert_eq!(governing_root(&sub, &MapEnv::empty()), Some(ws));
    }

    #[test]
    fn governing_root_finds_a_config_without_any_repository() {
        let (_dir, ws, sub) = nested();
        config(&ws);
        assert_eq!(governing_root(&sub, &MapEnv::empty()), Some(ws));
    }

    #[test]
    fn home_and_above_never_govern_a_project_below() {
        let (_dir, ws, sub) = nested();
        config(&ws);
        config(ws.parent().expect("parent"));
        git(&sub);
        let home = MapEnv::with_home(ws.to_str().expect("utf-8"));
        assert_eq!(governing_root(&sub, &home), Some(sub));
        // A repository at `$HOME` still governs itself.
        git(&ws);
        assert_eq!(governing_root(&ws, &home), Some(ws));
    }

    fn session_env(dir: &Path) -> MapEnv {
        MapEnv::new(&[("CLAUDE_PROJECT_DIR", dir.to_str().expect("utf-8"))])
    }

    #[test]
    fn active_root_prefers_the_session_project_over_cwd() {
        let (_dir, ws, sub) = nested();
        let other = ws.with_file_name("other");
        fs::create_dir_all(&other).expect("dirs");
        git(&ws);
        git(&other);
        config(&other);
        for start in [&ws, &sub] {
            assert_eq!(
                active_root(Some(&other), &session_env(start)),
                Some(ws.clone())
            );
        }
        assert_eq!(active_root(Some(&other), &MapEnv::empty()), Some(other));
    }

    #[test]
    fn active_root_follows_cwd_when_the_session_has_no_project() {
        let (_dir, ws, sub) = nested();
        let env = session_env(&ws);
        assert_eq!(active_root(Some(&sub), &env), Some(ws.clone()));
        git(&sub);
        assert_eq!(active_root(Some(&sub), &env), Some(sub.clone()));

        // A session in `$HOME` is no project, not even with dotfiles in git.
        let home = ws.to_str().expect("utf-8");
        let env = MapEnv::new(&[("CLAUDE_PROJECT_DIR", home), ("HOME", home)]);
        config(&ws);
        assert_eq!(active_root(Some(&ws), &env), None);
        git(&ws);
        assert_eq!(active_root(Some(&sub), &env), Some(sub));
    }

    #[test]
    fn config_slots_cover_every_place_the_next_search_reads() {
        let (_dir, ws, sub) = nested();
        let parent = ws.parent().expect("parent").to_path_buf();
        // No project anywhere: the session directory is the fallback root.
        let slots = config_slots(Some(&ws), Some(&sub), &MapEnv::empty());
        for dir in [&sub, &ws, &parent] {
            for slot in project_config_paths(dir) {
                assert!(slots.contains(&slot), "{slot:?}");
            }
        }
        // Inside a repository a config in a subdirectory is never read.
        git(&ws);
        let slots = config_slots(Some(&ws), Some(&sub), &MapEnv::empty());
        assert!(slots.contains(&parent.join(".ptuf.yaml")));
        assert!(!slots.contains(&sub.join(".ptuf.yaml")));
    }

    #[test]
    fn active_root_ignores_an_unusable_session_dir() {
        let (_dir, ws, _sub) = nested();
        git(&ws);
        for dir in ["", "relative", "/ptuf/no/such/dir"] {
            let env = session_env(Path::new(dir));
            assert_eq!(active_root(Some(&ws), &env), Some(ws.clone()), "{dir:?}");
        }
    }

    #[test]
    fn checkout_passes_over_a_git_dir_that_is_no_repository() {
        let (_dir, ws, sub) = nested();
        for dir in [&ws, &sub] {
            git(dir);
        }
        assert_eq!(checkout(&sub), Some(sub.clone()));
        for entry in ["objects", "refs"] {
            fs::create_dir(ws.join(".git").join(entry)).expect("dir");
        }
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        assert_eq!(checkout(&sub), Some(ws.clone()));

        for entry in ["objects", "refs"] {
            fs::create_dir(sub.join(".git").join(entry)).expect("dir");
        }
        let commit = "0123456789abcdef0123456789abcdef01234567";
        for (head, want) in [
            ("", &ws),
            ("ref: main", &ws),
            ("0123", &ws),
            ("not a commit, though it is longer than one", &ws),
            ("ref: refs/heads/x", &sub),
            (commit, &sub),
        ] {
            fs::write(sub.join(".git/HEAD"), head).expect("HEAD");
            assert_eq!(checkout(&sub).as_ref(), Some(want), "{head:?}");
        }
        fs::remove_dir_all(sub.join(".git")).expect("rmdir");
        fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").expect("git file");
        assert_eq!(checkout(&sub), Some(sub));
    }
}
