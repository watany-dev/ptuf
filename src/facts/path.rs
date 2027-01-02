//! `Read` / `Edit` / `Write` `file_path` extraction with `~` expansion.
//!
//! Expansion uses the `crate::config::scope::EnvLookup` trait so tests
//! can inject a hermetic `HOME` (and the production path delegates to
//! `crate::config::scope::SystemEnv`).

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use crate::config::scope::{EnvLookup, SystemEnv};
use crate::facts::payload;
use crate::facts::shell::{Bash, Redirect, RedirectOp};
use crate::hook_input::HookInput;

/// Tools whose payload exposes a `file_path` field that ptuf inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathTool {
    Read,
    Edit,
    Write,
    ApplyPatch,
    /// An MCP tool, or any other one whose schema ptuf does not know.
    /// Treated like a write-capable tool by self-protection rules so
    /// MCP-driven edits cannot bypass the file allowlist.
    Mcp,
}

/// Source carrier that produced a [`PathFact`].
///
/// Distinguishes top-level tool inputs (`file_path`, MCP `path`) from
/// nested inputs (`files[].path`, `paths[]`, `items[].path`),
/// `apply_patch` patch lines, and Bash redirect targets. Rules and
/// self-protection use this to decide whether a path is a write
/// destination (and therefore eligible for guardrail checks) or merely
/// a read reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathOrigin {
    /// Top-level `file_path` (Read/Edit/Write) or top-level MCP `path`.
    ToolInputDirect,
    /// Nested MCP carriers: `files[].path`, `items[].path`, `paths[]`.
    ToolInputNested,
    /// `apply_patch` `*** Add/Update/Delete/Move` lines, from the tool
    /// or from a shell-level `apply_patch` / `applypatch` invocation.
    ApplyPatch,
    /// Bash redirect operand (`>`, `>>`, `<`, `2>`, `&>`). Surfaced
    /// only by the engine — never emitted by `extract_all_with_env`.
    BashRedirect,
    /// File operand of a Bash reader / writer command (`cat FILE`,
    /// `cp SRC DST`). Surfaced only by `core.workspace.outside-access`.
    BashArgument,
}

/// File-path fact derived from a tool payload.
///
/// Preserves the source string (`raw`), the env-expanded form
/// (`expanded`), the absolutised form (`absolute`), and a best-effort
/// canonicalised form (`canonical_or_raw`) so self-protection,
/// file-tool, and Bash redirect classification all see the same view.
/// `canonical_or_raw` falls back to `absolute` for any I/O failure
/// (missing file, permission denied, symlink loop) so consumers never
/// have to handle `Option`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathFact {
    pub tool: PathTool,
    /// The string exactly as it appeared in the tool payload.
    pub raw: String,
    /// `~` / `$HOME` / `${HOME}` expanded against the supplied env.
    /// Falls back to `raw` when `HOME` is unset.
    pub expanded: PathBuf,
    /// `expanded` joined onto `base_dir` when relative; identical to
    /// `expanded` when already absolute or no `base_dir` is supplied.
    pub absolute: PathBuf,
    /// `absolute` through [`canonicalize`] on success, otherwise a clone of
    /// `absolute`. Symlinks are collapsed when filesystem state allows.
    pub canonical_or_raw: PathBuf,
    /// Source carrier this fact was extracted from.
    pub origin: PathOrigin,
}

/// Backward-compatible alias kept so call sites that reference the
/// historical `FilePath` name continue to compile. New code should
/// prefer [`PathFact`].
pub(crate) type FilePath = PathFact;

/// [`std::fs::canonicalize`], without the verbatim prefix it adds on
/// Windows. `\\?\C:\repo` and `C:\repo` have different [`Path`] prefixes,
/// so a canonical path would never equal, or start with, a path that
/// could not be canonicalised (a missing file, a glob).
pub(crate) fn canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    let resolved = std::fs::canonicalize(path)?;
    #[cfg(windows)]
    let resolved = without_verbatim_prefix(&resolved);
    Ok(resolved)
}

#[cfg(windows)]
fn without_verbatim_prefix(path: &Path) -> PathBuf {
    use std::path::Prefix;

    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return path.to_path_buf();
    };
    let mut root = std::ffi::OsString::new();
    match prefix.kind() {
        Prefix::VerbatimDisk(drive) => root.push(format!("{}:", char::from(drive))),
        Prefix::VerbatimUNC(server, share) => {
            root.push(r"\\");
            root.push(server);
            root.push(r"\");
            root.push(share);
        },
        _ => return path.to_path_buf(),
    }
    let mut out = PathBuf::from(root);
    out.extend(components);
    out
}

/// Expand `~` / `$HOME` forms and, when requested, resolve a relative
/// path against `base_dir`.
pub(crate) fn resolve_with_env(raw: &str, base_dir: Option<&Path>, env: &dyn EnvLookup) -> PathBuf {
    let expanded = expand_home(raw, env);
    if expanded.is_relative()
        && let Some(base) = base_dir
    {
        return base.join(expanded);
    }
    expanded
}

/// Build all visible [`PathFact`]s using the supplied env lookup. The
/// `facts::extract` default path uses [`SystemEnv`]; tests inject a
/// `MapEnv` to verify `~` expansion deterministically.
///
/// A tool without a case of its own, such as every MCP tool, is read by the
/// names of its arguments ([`payload::paths`]).
pub(crate) fn extract_all_with_env(input: &HookInput, env: &dyn EnvLookup) -> Vec<PathFact> {
    let (tool, tagged): (PathTool, Vec<(String, PathOrigin)>) = match input.tool_name.as_str() {
        // Claude Code's `Grep` returns matching lines of the file (or
        // tree) named by `path`, so it reads contents just like `Read`.
        "Read" | "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "Grep" => {
            let (tool, key) = match input.tool_name.as_str() {
                "Read" => (PathTool::Read, "file_path"),
                "Grep" => (PathTool::Read, "path"),
                "Edit" | "MultiEdit" => (PathTool::Edit, "file_path"),
                "NotebookEdit" => (PathTool::Edit, "notebook_path"),
                _ => (PathTool::Write, "file_path"),
            };
            let mut values: Vec<(String, PathOrigin)> = input
                .tool_input
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(|raw| (raw.to_owned(), PathOrigin::ToolInputDirect))
                .into_iter()
                .collect();
            // Adapters copy one path into `key`; every other spelling and
            // batch entry (Kiro `operations[]`, Cursor `paths[]`, Cline
            // `read_files`) may be the one the client acts on.
            let mut seen: HashSet<String> = values.iter().map(|(raw, _)| raw.clone()).collect();
            values.extend(
                collect_alias_paths(&input.tool_input)
                    .into_iter()
                    .chain(collect_batch_paths(&input.tool_input))
                    .filter(|(raw, _)| seen.insert(raw.clone())),
            );
            (tool, values)
        },
        name if search_kind(name) == Some(SearchKind::Names) => {
            (PathTool::Read, listed_dirs(&input.tool_input, env))
        },
        "apply_patch" => {
            let values = input
                .apply_patch_bodies()
                .into_iter()
                .flat_map(crate::facts::patch::paths)
                .map(|raw| (raw, PathOrigin::ApplyPatch))
                .collect();
            (PathTool::ApplyPatch, values)
        },
        "Bash" | "PowerShell" | "Monitor" => (PathTool::ApplyPatch, shell_patch_paths(input)),
        "WebFetch" => return Vec::new(),
        _ => {
            let mut values = named_paths(input, env);
            values.extend(shell_patch_paths(input));
            (PathTool::Mcp, values)
        },
    };
    tagged
        .into_iter()
        .map(|(raw, origin)| PathFact::from_raw(raw, tool, origin, None, env))
        .collect()
}

/// The files of a patch that the command line of `input` applies.
fn shell_patch_paths(input: &HookInput) -> Vec<(String, PathOrigin)> {
    let Some(cmd) = input
        .posix_command()
        .filter(|c| crate::facts::patch::may_invoke_from_shell(c))
    else {
        return Vec::new();
    };
    crate::facts::patch::bash_bodies(&crate::facts::shell::parse(&cmd))
        .iter()
        .flat_map(|body| crate::facts::patch::paths(body))
        .map(|raw| (raw, PathOrigin::ApplyPatch))
        .collect()
}

// Only the tests inject an env; production goes through `extract`.
#[cfg(test)]
/// Compatibility helper: extract the first visible path with the supplied env.
pub(crate) fn extract_with_env(input: &HookInput, env: &dyn EnvLookup) -> Option<FilePath> {
    extract_all_with_env(input, env).into_iter().next()
}

/// Convenience: extract the first visible path using the production
/// environment. Only the tests need the single-path shape; production
/// consumes the full list.
#[cfg(test)]
pub(crate) fn extract(input: &HookInput) -> Option<FilePath> {
    extract_with_env(input, &SystemEnv)
}

/// Convenience: extract every visible path using the production environment.
pub(crate) fn extract_all(input: &HookInput) -> Vec<FilePath> {
    extract_all_with_env(input, &SystemEnv)
}

/// What a file search hands back to the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchKind {
    /// Matching lines of the files it opens.
    Contents,
    /// File names only.
    Names,
}

/// How a canonical tool name searches files. `Read` is here because some
/// adapters turn a search of one path into a `Read`.
fn search_kind(tool: &str) -> Option<SearchKind> {
    match tool {
        "Grep" | "Read" | "mcp__opencode__grep" | "mcp__pi__grep" | "mcp__kiro__grep_search" => {
            Some(SearchKind::Contents)
        },
        "Glob" | "LS" | "mcp__opencode__glob" | "mcp__pi__find" => Some(SearchKind::Names),
        _ => None,
    }
}

/// True for a tool that returns lines of every file it searches.
pub(crate) fn searches_contents(tool: &str) -> bool {
    search_kind(tool) == Some(SearchKind::Contents)
}

/// Keys that pick which files a [`SearchKind::Contents`] search opens.
const CONTENT_GLOB_KEYS: &[&str] = &[
    "glob",
    "globs",
    "include",
    "includePattern",
    "include_pattern",
    "file_pattern",
];

/// Keys that hold the glob a [`SearchKind::Names`] search lists.
const NAME_GLOB_KEYS: &[&str] = &["pattern", "glob_pattern"];

/// Longest glob, most globs in one call, and most base × glob pairs ptuf
/// reads. Past these the hook could outlast its timeout.
const SEARCH_GLOB_MAX_BYTES: usize = 4096;
const SEARCH_GLOB_MAX_WORDS: usize = 256;
const SEARCH_MAX_PAIRS: usize = 1024;

/// The globs of a search of `kind`, braces expanded. `None` when one is
/// neither a string nor a list of strings, or there is too much to judge.
fn search_globs(tool_input: &serde_json::Value, kind: SearchKind) -> Option<Vec<String>> {
    let keys = match kind {
        SearchKind::Contents => CONTENT_GLOB_KEYS,
        SearchKind::Names => NAME_GLOB_KEYS,
    };
    let mut out = Vec::new();
    for value in keys.iter().filter_map(|key| tool_input.get(*key)) {
        if value.is_null() {
            continue;
        }
        let globs = value
            .as_array()
            .map_or_else(|| std::slice::from_ref(value), Vec::as_slice);
        for glob in globs {
            for word in expand_braces(glob.as_str()?)? {
                match kind {
                    SearchKind::Names => out.push(word),
                    // Some clients take several globs in one string.
                    SearchKind::Contents => out.extend(
                        word.split(|c: char| c == ',' || c.is_whitespace())
                            .filter(|glob| !glob.is_empty() && !glob.starts_with('!'))
                            .map(str::to_owned),
                    ),
                }
                if out.len() > SEARCH_GLOB_MAX_WORDS {
                    return None;
                }
            }
        }
    }
    Some(out)
}

/// Every alternative of `{a,b}` in `glob`. Unlike in bash, `{a}` is `a`.
fn expand_braces(glob: &str) -> Option<Vec<String>> {
    if glob.len() > SEARCH_GLOB_MAX_BYTES {
        return None;
    }
    let mut out = Vec::new();
    let mut pending = vec![glob.to_owned()];
    let mut steps = 0;
    while let Some(word) = pending.pop() {
        steps += 1;
        if steps > SEARCH_GLOB_MAX_WORDS {
            return None;
        }
        let Some((open, close)) = innermost_braces(&word) else {
            out.push(word);
            continue;
        };
        let (head, tail) = (&word[..open], &word[close + 1..]);
        let inner = &word[open + 1..close];
        if pending.len() + inner.split(',').count() > SEARCH_GLOB_MAX_WORDS {
            return None;
        }
        pending.extend(
            inner
                .split(',')
                .map(|alternative| format!("{head}{alternative}{tail}")),
        );
    }
    Some(out)
}

/// Byte positions of a `{` … `}` pair with no other brace inside.
fn innermost_braces(word: &str) -> Option<(usize, usize)> {
    let mut open = None;
    for (at, byte) in word.bytes().enumerate() {
        match (byte, open) {
            (b'{', _) => open = Some(at),
            (b'}', Some(open)) => return Some((open, at)),
            _ => {},
        }
    }
    None
}

/// True when a search carries globs ptuf cannot read.
pub(crate) fn has_unreadable_search_glob(input: &HookInput) -> bool {
    search_kind(&input.tool_name).is_some_and(|kind| {
        search_globs(&input.tool_input, kind).is_none_or(|globs| {
            globs.len() * search_bases(&input.tool_input).len() > SEARCH_MAX_PAIRS
        })
    })
}

/// The paths a search starts from.
fn search_bases(tool_input: &serde_json::Value) -> Vec<String> {
    let mut tagged = collect_alias_paths(tool_input);
    push_tagged(
        tool_input.get("target_directory"),
        PathOrigin::ToolInputDirect,
        &mut tagged,
    );
    tagged.extend(collect_batch_paths(tool_input));
    tagged
        .into_iter()
        .map(|(raw, _)| raw)
        .filter(|raw| !raw.is_empty())
        .collect()
}

/// Directories whose entries a [`SearchKind::Names`] call lists.
///
/// All of them carry [`PathOrigin::ToolInputDirect`], so that a call
/// reaching two places cannot use an allowlist entry written for one
/// ([`names_rival_files`]).
fn listed_dirs(tool_input: &serde_json::Value, env: &dyn EnvLookup) -> Vec<(String, PathOrigin)> {
    let bases = search_bases(tool_input);
    let dirs: Vec<String> = search_globs(tool_input, SearchKind::Names)
        .unwrap_or_default()
        .iter()
        .map(|glob| glob_dir(glob))
        .collect();
    let (absolute, relative): (Vec<String>, Vec<String>) = dirs
        .into_iter()
        .partition(|dir| expand_home(dir, env).has_root());

    let mut out: Vec<String> = Vec::new();
    // A relative glob already covers its base directory; an absolute one
    // replaces it in some clients and not in others.
    if relative.is_empty() {
        out.extend(bases.iter().cloned());
    }
    for dir in &relative {
        if bases.is_empty() {
            out.push(dir.clone());
        }
        for base in &bases {
            out.push(Path::new(base).join(dir).to_string_lossy().into_owned());
        }
    }
    out.extend(absolute);

    let mut seen = HashSet::new();
    out.into_iter()
        .filter(|raw| !raw.is_empty() && seen.insert(raw.clone()))
        .map(|raw| (raw, PathOrigin::ToolInputDirect))
        .collect()
}

/// The directory `glob` lists: everything before its last component.
///
/// Spelled with `/` on Windows too, where collecting components would turn
/// `~/b` into `~\b`, which [`expand_home`] does not know.
fn glob_dir(glob: &str) -> String {
    let path = Path::new(glob);
    let dir = without_globstar(path.parent().unwrap_or(path));
    super::forward_slashes(dir.to_string_lossy()).into_owned()
}

/// `**` can match no directory at all, and would otherwise absorb a `..`
/// after it (`**/../x`) or split a name pair (`.docker/**/config.json`).
fn without_globstar(path: &Path) -> PathBuf {
    path.components()
        .filter(|component| component.as_os_str() != "**")
        .collect()
}

/// The files the glob of a [`SearchKind::Contents`] call picks, under each
/// path it searches. Kept apart from [`extract_all`]: they narrow a path
/// that is already judged, and an allowlist entry for the narrow path must
/// not excuse the wide one.
pub(crate) fn searched_files(input: &HookInput, env: &dyn EnvLookup) -> Vec<String> {
    if !searches_contents(&input.tool_name) {
        return Vec::new();
    }
    let globs = search_globs(&input.tool_input, SearchKind::Contents).unwrap_or_default();
    if globs.is_empty() {
        return Vec::new();
    }
    let mut bases = search_bases(&input.tool_input);
    if bases.is_empty() {
        bases.push(".".to_owned());
    }
    let mut out = Vec::new();
    for base in bases {
        let fact = PathFact::from_raw(base, PathTool::Read, PathOrigin::ToolInputDirect, None, env);
        let mut forms = vec![
            PathBuf::from(&fact.raw),
            resolve_for_containment(&fact),
            fact.expanded,
        ];
        forms.dedup();
        for glob in &globs {
            // A leading `/` anchors the glob to the searched directory.
            let inside = without_globstar(Path::new(glob.trim_start_matches('/')));
            out.extend(
                forms
                    .iter()
                    .map(|form| form.join(&inside).to_string_lossy().into_owned()),
            );
        }
    }
    out
}

/// Keys a built-in file tool of some supported agent reads its path from.
const FILE_TOOL_PATH_KEYS: &[&str] = &[
    "file_path",
    "filePath",
    "path",
    "absolutePath",
    "relativePath",
    "targetFile",
    "absolute_path",
    "relative_path",
    "target_file",
    "notebook_path",
];

/// Non-empty values of every [`FILE_TOOL_PATH_KEYS`] entry. An empty one
/// names no file, and would resolve outside every workspace.
fn collect_alias_paths(value: &serde_json::Value) -> Vec<(String, PathOrigin)> {
    let mut out = Vec::new();
    for key in FILE_TOOL_PATH_KEYS {
        push_tagged(value.get(*key), PathOrigin::ToolInputDirect, &mut out);
    }
    out.retain(|(raw, _)| !raw.is_empty());
    out
}

/// Whether a built-in file tool call names two different files where the
/// tool takes one, so which of them the client opens is unknown.
pub(crate) fn names_rival_files(paths: &[PathFact]) -> bool {
    paths
        .iter()
        .filter(|p| p.origin == PathOrigin::ToolInputDirect && p.tool != PathTool::Mcp)
        .nth(1)
        .is_some()
}

/// What a call of a tool ptuf does not know names as files.
fn named_paths(input: &HookInput, env: &dyn EnvLookup) -> Vec<(String, PathOrigin)> {
    // `searched_files` reads the globs of the search tools.
    let reads_globs = search_kind(&input.tool_name).is_none();
    let mut out = Vec::new();
    for named in payload::paths(&input.tool_input) {
        let origin = if named.nested {
            PathOrigin::ToolInputNested
        } else {
            PathOrigin::ToolInputDirect
        };
        let raws = match named.kind {
            payload::Kind::Path => vec![named.raw],
            _ if !reads_globs => continue,
            kind => expand_braces(&named.raw)
                .unwrap_or_else(|| vec![named.raw])
                .iter()
                .filter_map(|glob| searched_dir(glob, kind, env))
                .collect(),
        };
        out.extend(raws.into_iter().map(|raw| (raw, origin)));
    }
    let mut seen = HashSet::new();
    out.retain(|(raw, _)| seen.insert(raw.clone()));
    out
}

/// Where `glob` looks, if that is not the directory the tool starts from.
///
/// A `pattern` is as often a regular expression (`/api/.*`), so it counts
/// only when it starts with a directory that exists.
fn searched_dir(glob: &str, kind: payload::Kind, env: &dyn EnvLookup) -> Option<String> {
    let is_glob = |text: &str| text.contains(['*', '?', '[']);
    if kind == payload::Kind::Pattern {
        let path = expand_home(glob, env);
        let fixed: PathBuf = path
            .components()
            .take_while(|c| !is_glob(&c.as_os_str().to_string_lossy()))
            .collect();
        if !is_glob(glob) || fixed.parent().is_none() || !fixed.is_dir() {
            return None;
        }
    }
    let dir = if is_glob(glob) {
        glob_dir(glob)
    } else {
        glob.to_owned()
    };
    (!dir.is_empty()).then_some(dir)
}

/// What an MCP call deletes or moves with everything under it.
pub(crate) fn removed_trees(input: &HookInput) -> Vec<String> {
    input
        .mcp_tool_name()
        .map(|tool| payload::removed_trees(tool, &input.tool_input))
        .unwrap_or_default()
}

/// Batch path carriers on built-in file tools. `image_paths` is a Kiro
/// image read; `file_paths` and `raw` (a `tool_input` that is not an
/// object) are shapes Cline's `read_files` accepts.
const BATCH_PATH_KEYS: &[&str] = &[
    "operations",
    "files",
    "items",
    "paths",
    "file_paths",
    "image_paths",
    "raw",
];

/// A batch carrier is a path, a list of entries, or one entry object.
fn batch_entries(value: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    BATCH_PATH_KEYS
        .iter()
        .filter_map(|key| value.get(*key))
        .flat_map(|carrier| {
            carrier
                .as_array()
                .map_or_else(|| std::slice::from_ref(carrier), Vec::as_slice)
        })
        .filter(|entry| !entry.is_null())
}

fn collect_batch_paths(value: &serde_json::Value) -> Vec<(String, PathOrigin)> {
    let mut out = Vec::new();
    for entry in batch_entries(value) {
        push_batch_entry(entry, &mut out);
    }
    out
}

/// True when some batch entry names no path. The readable entries next to
/// it must not make the call look fully judged.
pub(crate) fn has_unreadable_batch_entry(value: &serde_json::Value) -> bool {
    batch_entries(value).any(|entry| {
        let mut out = Vec::new();
        push_batch_entry(entry, &mut out);
        out.is_empty()
    })
}

fn push_batch_entry(entry: &serde_json::Value, out: &mut Vec<(String, PathOrigin)>) {
    push_tagged(Some(entry), PathOrigin::ToolInputNested, out);
    for key in ["path", "file_path", "filePath", "image_paths"] {
        push_tagged(entry.get(key), PathOrigin::ToolInputNested, out);
    }
    let images = entry
        .get("image_paths")
        .and_then(serde_json::Value::as_array);
    for image in images.into_iter().flatten() {
        push_tagged(Some(image), PathOrigin::ToolInputNested, out);
    }
}

fn push_tagged(
    value: Option<&serde_json::Value>,
    origin: PathOrigin,
    out: &mut Vec<(String, PathOrigin)>,
) {
    if let Some(s) = value.and_then(serde_json::Value::as_str) {
        out.push((s.to_owned(), origin));
    }
}

/// Resolve a [`PathFact`] to the form used by workspace-containment
/// checks. When [`PathFact::canonical_or_raw`] differs from
/// [`PathFact::absolute`] we trust the canonicalisation (symlinks
/// already resolved); otherwise we climb the path until an existing
/// ancestor canonicalises, reattach the missing tail, and resolve any
/// remaining `..` components manually.
pub(crate) fn resolve_for_containment(fact: &PathFact) -> PathBuf {
    if fact.canonical_or_raw != fact.absolute {
        return fact.canonical_or_raw.clone();
    }
    // Anchor a relative path first: climbing `new/x` up to nothing would
    // leave it relative, and so outside every workspace. That is where a
    // path we cannot read belongs, so only a plain one is anchored.
    if !fact.absolute.has_root()
        && (is_plain_relative(fact) || stays_below(fact))
        && let Ok(cwd) = std::env::current_dir()
    {
        return climb_and_canonicalize(&cwd.join(&fact.absolute));
    }
    climb_and_canonicalize(&fact.absolute)
}

/// True when the text of a relative path is the path itself, not something
/// the shell or the tool turns into another one (`$X`, `~bob/x`,
/// `file:///etc`, `@/etc`).
///
/// Lists what is safe rather than what is not: a spelling nobody thought of
/// then counts as outside the workspace.
fn is_plain_relative(fact: &PathFact) -> bool {
    // A shell glob can expand to a symlink, and `..` after one climbs from
    // wherever that points. A search tool's glob is judged as written.
    let globs_allowed = fact.origin == PathOrigin::ToolInputDirect;
    let in_shell = fact.origin == PathOrigin::BashArgument;
    let mut named = false;
    let mut globbed = false;
    for component in fact.absolute.components() {
        let name = match component {
            Component::CurDir => continue,
            Component::ParentDir if !globbed => continue,
            Component::Normal(name) => name.to_string_lossy(),
            _ => return false,
        };
        let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '*' | '?');
        if name.trim() != name
            || !name.chars().all(|c| {
                is_word(c) || " .-+,@#[]()".contains(c) || (!c.is_ascii() && !c.is_control())
            })
        {
            return false;
        }
        // `-x/etc`, `@/etc` and `[/]etc` carry an absolute path.
        if !named && (name.starts_with('-') || name.chars().all(|c| c.is_ascii() && !is_word(c))) {
            return false;
        }
        named = true;
        globbed |= name.contains(['*', '?']) || (in_shell && name.contains('['));
    }
    named && (globs_allowed || !globbed)
}

/// True when an argument of an MCP tool cannot lead out of the directory it
/// starts from, whatever it means: `10:30`, `https://example.com/a`.
///
/// No shell expands these, so without `..` only the start of one can make it
/// anything but relative (`$X/etc`, `~bob`, `@/etc`, `-f/etc`).
fn stays_below(fact: &PathFact) -> bool {
    // A tool that takes a list may expand its globs, which can match a link.
    let may_expand = fact.origin != PathOrigin::ToolInputDirect
        && fact.raw.contains(['*', '?', '[', '{'])
        && !fact.raw.contains("://");
    if fact.tool != PathTool::Mcp || may_expand {
        return false;
    }
    let mut parts = 0;
    for component in fact.absolute.components() {
        match component {
            Component::CurDir => {},
            Component::Normal(_) => parts += 1,
            _ => return false,
        }
    }
    let Some(first) = fact.raw.chars().next() else {
        return false;
    };
    if parts > 1 {
        first.is_alphanumeric() || matches!(first, '.' | '_')
    } else {
        !matches!(first, '$' | '~' | '"' | '\'' | '`')
    }
}

/// Resolve a policy prefix for [`Path::starts_with`] comparison.
///
/// Ancestor directory aliases (`/tmp` → `/private/tmp` on macOS) are
/// followed so the same prefix works across OS layouts. A final-component
/// symlink is followed only when the canonical last component still
/// matches (`/etc` → `/private/etc`). Retargeting symlinks
/// (`build-link` → `/`) stay lexical so replacing an allowlist prefix
/// directory with a link to `/` cannot match every path.
pub(crate) fn resolve_prefix_for_containment(prefix: &Path) -> PathBuf {
    let normalized = normalize_components(prefix);
    let Some(name) = normalized.file_name().map(std::ffi::OsStr::to_os_string) else {
        return climb_and_canonicalize(&normalized);
    };
    let parent = normalized.parent().filter(|p| !p.as_os_str().is_empty());
    let candidate = match parent {
        Some(parent) => climb_and_canonicalize(parent).join(&name),
        None => PathBuf::from(&name),
    };
    match canonicalize(&candidate) {
        Ok(canon) if canon.file_name() == Some(name.as_os_str()) => canon,
        Ok(_) => candidate,
        Err(_) => climb_and_canonicalize(&candidate),
    }
}

/// True iff `target` is identical to or a descendant (component-wise)
/// of any path in `workspaces`. Both sides are expected to be canonical
/// or normalised to the same form.
pub(crate) fn is_within_workspace(target: &Path, workspaces: &[PathBuf]) -> bool {
    workspaces.iter().any(|w| target.starts_with(w))
}

/// Build the canonical workspace boundary list consumed by
/// `core.workspace.outside-access`. `repo_root` becomes the first
/// boundary (resolved through `canonicalize` to follow symlinks);
/// `additional` entries are home-expanded against `env` then
/// canonicalised. Entries that fail to canonicalise are kept in their
/// unresolved form so the boundary is still enforceable. Duplicates are
/// dropped while preserving order.
pub(crate) fn canonical_workspaces(
    repo_root: Option<&Path>,
    additional: &[String],
    env: &dyn EnvLookup,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if let Some(root) = repo_root {
        push_canonical(root.to_path_buf(), &mut out);
    }
    for raw in additional {
        push_canonical(expand_home(raw, env), &mut out);
    }
    out
}

fn push_canonical(path: PathBuf, out: &mut Vec<PathBuf>) {
    let resolved = canonicalize(&path).unwrap_or(path);
    if !out.contains(&resolved) {
        out.push(resolved);
    }
}

/// Collapse spellings the kernel resolves identically without looking at
/// the filesystem: a run of `/` becomes one `/` and a `/./` becomes `/`
/// (`~/.config//gh/./hosts.yml` → `~/.config/gh/hosts.yml`). `..` is left
/// alone because `a/../b` depends on what `a` is. Works on any string, so
/// it can fold a path embedded in a larger token; returns the input
/// unchanged (borrowed) when there is nothing to fold.
pub(crate) fn fold_redundant_separators(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains("//") && !s.contains("/./") {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        out.push(ch);
        if out.ends_with("/./") {
            out.truncate(out.len() - 2);
        }
        if out.ends_with("//") {
            out.pop();
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Resolve `.` and `..` components without touching the filesystem.
/// Used as a final pass on paths whose tail does not exist on disk and
/// therefore cannot be canonicalised by the OS. `..` at the root or in
/// front of a `RootDir` component is a no-op (`PathBuf::pop` returns
/// false), matching POSIX semantics.
pub(crate) fn normalize_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {},
            Component::ParentDir => {
                let _ = out.pop();
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Symlinks followed before giving up, as in Linux path resolution.
pub(crate) const MAX_SYMLINKS: usize = 40;

/// Linux `PATH_MAX`, which counts the trailing NUL. The kernel rejects a
/// path this long, so walking one would only cost time.
pub(crate) const MAX_PATH_BYTES: usize = 4096;

/// [`canonicalize`] for paths that need not exist: a protected file is often
/// absent until someone creates it. Symlinks are followed (dangling ones
/// too, since writing through one creates its target), and `..` after a
/// missing directory drops that directory, because an earlier command may
/// have created it by the time the path is used.
pub(crate) fn resolve_physical(path: &Path) -> PathBuf {
    if let Ok(canonical) = canonicalize(path) {
        return canonical;
    }
    if path.as_os_str().len() >= MAX_PATH_BYTES {
        return normalize_components(path);
    }
    let mut out = PathBuf::new();
    let mut links = 0;
    // Components still to walk, last one first.
    let mut pending: Vec<PathBuf> = Vec::new();
    push_components(path, &mut pending);
    while let Some(part) = pending.pop() {
        if part == Path::new("..") {
            out.pop();
            continue;
        }
        let next = out.join(part);
        match std::fs::read_link(&next) {
            Ok(target) if links < MAX_SYMLINKS => {
                links += 1;
                push_components(&target, &mut pending);
            },
            _ => out = next,
        }
    }
    out
}

fn push_components(path: &Path, pending: &mut Vec<PathBuf>) {
    pending.extend(
        path.components()
            .rev()
            .filter(|c| !matches!(c, Component::CurDir))
            .map(|c| PathBuf::from(c.as_os_str())),
    );
}

pub(crate) fn climb_and_canonicalize(abs: &Path) -> PathBuf {
    let mut current = abs.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = canonicalize(&current) {
            let mut rebuilt = canon;
            for name in tail.iter().rev() {
                rebuilt.push(name);
            }
            return normalize_components(&rebuilt);
        }
        let Some(name) = current.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        tail.push(name);
        if !current.pop() {
            break;
        }
    }
    normalize_components(abs)
}

impl PathFact {
    /// Build a [`PathFact`] from a raw path string and its source
    /// metadata. Resolves expansion, absolutisation, and a best-effort
    /// canonicalisation in one pass. Public so the engine can produce
    /// [`PathOrigin::BashRedirect`] facts from parsed Bash pipelines.
    pub(crate) fn from_raw(
        raw: String,
        tool: PathTool,
        origin: PathOrigin,
        base_dir: Option<&Path>,
        env: &dyn EnvLookup,
    ) -> Self {
        let expanded = expand_home(&raw, env);
        let absolute = resolve_with_env(&raw, base_dir, env);
        let canonical_or_raw = canonicalize(&absolute).unwrap_or_else(|_| absolute.clone());
        Self {
            tool,
            raw,
            expanded,
            absolute,
            canonical_or_raw,
            origin,
        }
    }
}

/// Build [`PathFact`]s for every Bash redirect target that points at a
/// file (`>`, `>>`, `<`, `2>`, `&>`). Heredoc bodies are skipped because
/// the target carries the body text rather than a path. The facts are
/// tagged with [`PathOrigin::BashRedirect`] so self-protection can treat
/// them as write destinations without polluting `Facts.paths`, which the
/// plugin DSL relies on to mean "tool-input-derived path".
///
/// Relative redirect targets are resolved against `repo_root` when one
/// is known; `~` and `$HOME` are expanded against the production
/// environment so `> ~/.claude/settings.json` hits the `ClaudeSettings`
/// guardrail.
pub(crate) fn from_bash_redirects(bash: Option<&Bash>, repo_root: Option<&Path>) -> Vec<PathFact> {
    let Some(bash) = bash else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_bash_redirects(bash, repo_root, &mut out);
    out
}

fn collect_bash_redirects(bash: &Bash, repo_root: Option<&Path>, out: &mut Vec<PathFact>) {
    for pipeline in &bash.segments {
        for redirect in &pipeline.redirects {
            push_redirect_fact(redirect, repo_root, out);
        }
        for command in &pipeline.commands {
            collect_command_redirects(command, repo_root, out);
        }
    }
}

fn collect_command_redirects(
    command: &crate::facts::shell::Argv,
    repo_root: Option<&Path>,
    out: &mut Vec<PathFact>,
) {
    for redirect in &command.inner_redirects {
        push_redirect_fact(redirect, repo_root, out);
    }
    for nested in &command.inner_argv {
        collect_command_redirects(nested, repo_root, out);
    }
    for subst in &command.subst_argv {
        collect_command_redirects(subst, repo_root, out);
    }
}

fn push_redirect_fact(redirect: &Redirect, repo_root: Option<&Path>, out: &mut Vec<PathFact>) {
    if matches!(redirect.op, RedirectOp::Heredoc) {
        return;
    }
    if redirect.target.is_empty() {
        return;
    }
    out.push(PathFact::from_raw(
        redirect.target.clone(),
        PathTool::Write,
        PathOrigin::BashRedirect,
        repo_root,
        &SystemEnv,
    ));
}

/// `home.join(rest)`, except that extra leading separators in `rest` stay
/// under `home`: `~//.claude` is `$HOME/.claude`, whereas `Path::join`
/// with the absolute `/.claude` would replace `home` entirely.
fn join_home(home: &Path, rest: &str) -> PathBuf {
    home.join(rest.trim_start_matches('/'))
}

/// Expand `~` / `$HOME` / `${HOME}` prefixes against the supplied env
/// lookup. Falls back to the raw string when `HOME` is unset.
fn expand_home(raw: &str, env: &dyn EnvLookup) -> PathBuf {
    // An empty `HOME` counts as unset: `~` would become an empty path, and
    // an empty workspace boundary contains every path.
    let Some(home_os) = env.var_os("HOME").filter(|home| !home.is_empty()) else {
        return PathBuf::from(raw);
    };
    let home = PathBuf::from(home_os);
    if let Some(rest) = raw.strip_prefix("~/") {
        return join_home(&home, rest);
    }
    if raw == "~" {
        return home;
    }
    if let Some(rest) = raw.strip_prefix("$HOME/") {
        return join_home(&home, rest);
    }
    if raw == "$HOME" {
        return home;
    }
    if let Some(rest) = raw.strip_prefix("${HOME}/") {
        return join_home(&home, rest);
    }
    if raw == "${HOME}" {
        return home;
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::config::scope::MapEnv;

    fn input(tool: &str, file_path: serde_json::Value) -> HookInput {
        HookInput {
            tool_name: tool.into(),
            tool_input: serde_json::json!({ "file_path": file_path }),
        }
    }

    #[test]
    fn multiedit_and_notebookedit_extract_as_edit() {
        let multi = input("MultiEdit", serde_json::json!("/etc/hosts"));
        let p = extract_all(&multi);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].tool, PathTool::Edit);
        assert_eq!(p[0].raw, "/etc/hosts");
        let nb = HookInput {
            tool_name: "NotebookEdit".into(),
            tool_input: serde_json::json!({ "notebook_path": "/tmp/a.ipynb" }),
        };
        let p = extract_all(&nb);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].tool, PathTool::Edit);
        assert_eq!(p[0].raw, "/tmp/a.ipynb");
    }

    #[test]
    fn extracts_path_tool_from_read_edit_write() {
        let env = MapEnv::with_home("/h");
        let cases = [
            ("Read", "/tmp/x.txt", PathTool::Read, "/tmp/x.txt"),
            ("Edit", "/etc/hosts", PathTool::Edit, "/etc/hosts"),
            ("Write", "/etc/hosts", PathTool::Write, "/etc/hosts"),
        ];
        for (tool, raw, expect_tool, expect_abs) in cases {
            let i = input(tool, serde_json::json!(raw));
            let fp = extract_with_env(&i, &env).unwrap();
            assert_eq!(fp.tool, expect_tool, "tool={tool}");
            assert_eq!(fp.raw, raw, "tool={tool}");
            assert_eq!(fp.absolute, PathBuf::from(expect_abs), "tool={tool}");
        }
    }

    #[test]
    fn expands_tilde_and_home_envvar_forms() {
        let env = MapEnv::with_home("/home/me");
        let cases = [
            ("~/.ssh/id_rsa", "/home/me/.ssh/id_rsa"),
            ("~", "/home/me"),
            ("$HOME/.ssh/id", "/home/me/.ssh/id"),
            ("${HOME}/.ssh/id", "/home/me/.ssh/id"),
            ("$HOME", "/home/me"),
            ("${HOME}", "/home/me"),
        ];
        for (raw, expect_abs) in cases {
            let i = input("Read", serde_json::json!(raw));
            let fp = extract_with_env(&i, &env).unwrap();
            assert_eq!(fp.absolute, PathBuf::from(expect_abs), "raw={raw:?}");
        }
    }

    #[test]
    fn batch_read_payloads_surface_every_path() {
        let env = MapEnv::with_home("/h");
        for tool_input in [
            serde_json::json!({"file_path": "/a", "paths": ["/a", "/b"]}),
            serde_json::json!({"file_path": "/a", "operations": [{"path": "/a"}, {"path": "/b"}]}),
            serde_json::json!({"files": [{"path": "/a"}, {"path": "/b"}]}),
            serde_json::json!({"items": [{"path": "/a"}, {"path": "/b"}]}),
        ] {
            let i = HookInput {
                tool_name: "Read".into(),
                tool_input: tool_input.clone(),
            };
            let raws: Vec<String> = extract_all_with_env(&i, &env)
                .into_iter()
                .map(|f| f.raw)
                .collect();
            assert_eq!(raws, vec!["/a", "/b"], "{tool_input}");
        }
    }

    #[test]
    fn file_tools_surface_every_path_spelling() {
        let env = MapEnv::with_home("/h");
        for tool in ["Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Grep"] {
            let primary = match tool {
                "Grep" => "path",
                "NotebookEdit" => "notebook_path",
                _ => "file_path",
            };
            for key in [
                "file_path",
                "filePath",
                "path",
                "absolutePath",
                "relativePath",
                "targetFile",
                "absolute_path",
                "relative_path",
                "target_file",
                "notebook_path",
            ] {
                if key == primary {
                    continue;
                }
                let i = HookInput {
                    tool_name: tool.into(),
                    tool_input: serde_json::json!({ primary: "/a", key: "/b" }),
                };
                let raws: Vec<String> = extract_all_with_env(&i, &env)
                    .into_iter()
                    .map(|f| f.raw)
                    .collect();
                assert_eq!(raws, vec!["/a", "/b"], "{tool} {key}");
            }
        }
        // An unused spelling left empty names no file.
        let i = HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({ "file_path": "/a", "path": "", "filePath": "/a" }),
        };
        assert_eq!(extract_all_with_env(&i, &env).len(), 1);
    }

    fn raws(tool: &str, tool_input: serde_json::Value) -> Vec<String> {
        let i = HookInput {
            tool_name: tool.into(),
            tool_input,
        };
        extract_all_with_env(&i, &MapEnv::with_home("/h"))
            .into_iter()
            .map(|f| f.raw.replace('\\', "/").trim_end_matches('/').to_owned())
            .collect()
    }

    #[test]
    fn name_searches_surface_the_directories_they_list() {
        for (tool_input, want) in [
            (serde_json::json!({}), vec![]),
            (
                serde_json::json!({ "pattern": null, "path": "a" }),
                vec!["a"],
            ),
            (
                serde_json::json!({ "path": "a", "paths": ["b"] }),
                vec!["a", "b"],
            ),
            (serde_json::json!({ "target_directory": "a" }), vec!["a"]),
            (serde_json::json!({ "pattern": "**/*.rs" }), vec![]),
            (
                serde_json::json!({ "pattern": "**/*.rs", "path": "a" }),
                vec!["a"],
            ),
            (
                serde_json::json!({ "pattern": "*.rs", "path": "a" }),
                vec!["a"],
            ),
            (
                serde_json::json!({ "pattern": "b/*.rs", "path": "a" }),
                vec!["a/b"],
            ),
            (
                serde_json::json!({ "pattern": "/b/*", "path": "a" }),
                vec!["a", "/b"],
            ),
            (
                serde_json::json!({ "pattern": "~/b/*", "path": "a" }),
                vec!["a", "~/b"],
            ),
            (
                serde_json::json!({ "glob_pattern": "b/**/c/*" }),
                vec!["b/c"],
            ),
            (serde_json::json!({ "pattern": "**/../*" }), vec![".."]),
            (
                serde_json::json!({ "pattern": "{b,c/{d,e}}/*" }),
                vec!["c/e", "c/d", "b"],
            ),
            (serde_json::json!({ "pattern": "{/b}/*" }), vec!["/b"]),
            (serde_json::json!({ "pattern": "a}{b/*" }), vec!["a}{b"]),
        ] {
            let mut got = raws("Glob", tool_input.clone());
            let mut want = want;
            got.sort_unstable();
            want.sort_unstable();
            assert_eq!(got, want, "{tool_input}");
        }
        for tool in ["LS", "mcp__opencode__glob", "mcp__pi__find"] {
            let input = serde_json::json!({ "pattern": "b/*", "path": "a" });
            assert_eq!(raws(tool, input), vec!["a/b"], "{tool}");
        }
    }

    #[test]
    fn a_glob_reaching_two_places_names_rival_files() {
        let env = MapEnv::with_home("/h");
        for (tool_input, rival) in [
            (serde_json::json!({ "path": "/a", "pattern": "b/*" }), false),
            (serde_json::json!({ "path": "/a", "pattern": "/b/*" }), true),
            (serde_json::json!({ "pattern": "{/a,/b}/*" }), true),
        ] {
            let i = HookInput {
                tool_name: "Glob".into(),
                tool_input: tool_input.clone(),
            };
            let paths = extract_all_with_env(&i, &env);
            assert_eq!(names_rival_files(&paths), rival, "{tool_input}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn content_searches_surface_the_files_their_glob_picks() {
        for (tool, tool_input, want) in [
            ("Grep", serde_json::json!({ "pattern": ".env" }), vec![]),
            ("Glob", serde_json::json!({ "glob": ".env" }), vec![]),
            (
                "Grep",
                serde_json::json!({ "glob": ".env" }),
                vec!["./.env"],
            ),
            (
                "Grep",
                serde_json::json!({ "glob": "/b", "path": "/a" }),
                vec!["/a/b"],
            ),
            (
                "Grep",
                serde_json::json!({ "glob": "**/b/**/c", "path": "/a" }),
                vec!["/a/b/c"],
            ),
            (
                "Grep",
                serde_json::json!({ "glob": "b", "path": "~/a" }),
                vec!["/h/a/b", "~/a/b"],
            ),
            (
                "Grep",
                serde_json::json!({ "glob": "b", "path": "/no/x/.." }),
                vec!["/no/b"],
            ),
            (
                "Grep",
                serde_json::json!({ "glob": "!a b,c", "path": "/a" }),
                vec!["/a/b", "/a/c"],
            ),
            ("Grep", serde_json::json!({ "glob": "!{a,b}" }), vec![]),
            (
                "Read",
                serde_json::json!({ "file_pattern": "a" }),
                vec!["./a"],
            ),
            (
                "mcp__pi__grep",
                serde_json::json!({ "globs": ["a", "b"] }),
                vec!["./a", "./b"],
            ),
            (
                "mcp__opencode__grep",
                serde_json::json!({ "include": "a" }),
                vec!["./a"],
            ),
            (
                "mcp__kiro__grep_search",
                serde_json::json!({ "includePattern": "a" }),
                vec!["./a"],
            ),
        ] {
            let i = HookInput {
                tool_name: tool.into(),
                tool_input: tool_input.clone(),
            };
            let got = searched_files(&i, &MapEnv::with_home("/h"));
            for file in &want {
                assert!(
                    got.iter().any(|f| f == file),
                    "{tool} {tool_input}: {got:?}"
                );
            }
            assert_eq!(
                got.is_empty(),
                want.is_empty(),
                "{tool} {tool_input}: {got:?}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn content_search_globs_are_joined_to_the_link_target() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonicalize(dir.path()).unwrap();
        std::fs::create_dir(root.join(".docker")).unwrap();
        std::os::unix::fs::symlink(root.join(".docker"), root.join("d")).unwrap();
        let i = HookInput {
            tool_name: "Grep".into(),
            tool_input: serde_json::json!({ "glob": "config.json", "path": root.join("d") }),
        };
        let want = root.join(".docker/config.json");
        let got = searched_files(&i, &MapEnv::with_home("/h"));
        assert!(got.iter().any(|f| Path::new(f) == want), "{got:?}");
    }

    #[test]
    fn search_globs_too_large_or_not_text_are_unreadable() {
        let max = "a".repeat(SEARCH_GLOB_MAX_BYTES);
        let many = |groups: usize| "{a,b}".repeat(groups);
        for (tool, glob, unreadable) in [
            ("Grep", serde_json::json!(max), false),
            ("Grep", serde_json::json!(format!("{max}a")), true),
            ("Grep", serde_json::json!(many(7)), false),
            ("Grep", serde_json::json!(many(8)), true),
            (
                "Grep",
                serde_json::json!(format!("{{{}}}", ",".repeat(255))),
                true,
            ),
            ("Grep", serde_json::json!(1), true),
            ("Grep", serde_json::json!(["a", 1]), true),
            ("Grep", serde_json::json!(null), false),
            ("Glob", serde_json::json!(1), false),
            ("Write", serde_json::json!(1), false),
        ] {
            let i = HookInput {
                tool_name: tool.into(),
                tool_input: serde_json::json!({ "glob": glob }),
            };
            assert_eq!(has_unreadable_search_glob(&i), unreadable, "{tool} {glob}");
        }
        let list = |n: usize| vec!["a"; n];
        for (tool, tool_input, unreadable) in [
            ("Glob", serde_json::json!({ "pattern": 1 }), true),
            ("Grep", serde_json::json!({ "globs": list(256) }), false),
            ("Grep", serde_json::json!({ "globs": list(257) }), true),
            (
                "Grep",
                serde_json::json!({ "glob": list(257).join(",") }),
                true,
            ),
            (
                "Grep",
                serde_json::json!({ "globs": list(2), "paths": list(512) }),
                false,
            ),
            (
                "Grep",
                serde_json::json!({ "globs": list(2), "paths": list(513) }),
                true,
            ),
            ("Grep", serde_json::json!({ "paths": list(2000) }), false),
        ] {
            let i = HookInput {
                tool_name: tool.into(),
                tool_input,
            };
            assert_eq!(has_unreadable_search_glob(&i), unreadable, "{tool}");
        }
    }

    #[test]
    fn returns_none_for_unknown_tool() {
        let i = input("Bash", serde_json::json!("/x"));
        assert!(extract_with_env(&i, &MapEnv::with_home("/h")).is_none());
    }

    #[test]
    fn returns_none_when_field_missing_or_non_string() {
        let i = HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({}),
        };
        assert!(extract_with_env(&i, &MapEnv::with_home("/h")).is_none());
        let j = input("Read", serde_json::json!(123));
        assert!(extract_with_env(&j, &MapEnv::with_home("/h")).is_none());
    }

    #[test]
    fn an_empty_home_does_not_open_the_workspace_boundary() {
        let additional = ["~", "$HOME", "${HOME}"].map(str::to_owned);
        assert_eq!(
            canonical_workspaces(None, &additional, &MapEnv::with_home("")),
            ["~", "$HOME", "${HOME}"].map(PathBuf::from)
        );
    }

    #[test]
    fn falls_back_to_raw_when_home_unset() {
        let i = input("Read", serde_json::json!("~/.ssh/id"));
        let fp = extract_with_env(&i, &MapEnv::empty()).unwrap();
        assert_eq!(fp.absolute, PathBuf::from("~/.ssh/id"));
    }

    #[test]
    fn path_fact_canonical_falls_back_to_absolute_when_missing() {
        // `canonical_or_raw` is total: for any absolute path that does
        // not exist on disk it equals `absolute` rather than panicking
        // or yielding an empty `PathBuf`.
        let i = input(
            "Read",
            serde_json::json!("/ptuf-nonexistent-path/most-likely-missing"),
        );
        let fp = extract_with_env(&i, &MapEnv::with_home("/h")).expect("path");
        assert_eq!(fp.canonical_or_raw, fp.absolute);
        assert_eq!(
            fp.canonical_or_raw,
            PathBuf::from("/ptuf-nonexistent-path/most-likely-missing")
        );
    }

    #[test]
    fn path_fact_origin_distinguishes_apply_patch_from_direct() {
        let direct = input("Edit", serde_json::json!("/tmp/x"));
        let direct_fp = extract_with_env(&direct, &MapEnv::with_home("/h")).expect("path");
        assert_eq!(direct_fp.origin, PathOrigin::ToolInputDirect);

        let patched = HookInput {
            tool_name: "apply_patch".into(),
            tool_input: serde_json::json!({
                "command": "*** Begin Patch\n*** Add File: x\n*** End Patch\n"
            }),
        };
        let patch_fp = extract_with_env(&patched, &MapEnv::with_home("/h")).expect("path");
        assert_eq!(patch_fp.origin, PathOrigin::ApplyPatch);
    }

    #[test]
    fn path_fact_mcp_nested_origin_is_nested() {
        let i = HookInput {
            tool_name: "mcp__github__push_files".into(),
            tool_input: serde_json::json!({
                "files": [{"path": "/tmp/nested"}],
            }),
        };
        let paths = extract_all_with_env(&i, &MapEnv::with_home("/h"));
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].origin, PathOrigin::ToolInputNested);
    }

    #[test]
    fn extract_mcp_tool_uses_top_level_path_key() {
        let i = HookInput {
            tool_name: "mcp__github__create_or_update_file".into(),
            tool_input: serde_json::json!({"path": ".claude/settings.json"}),
        };
        let fp = extract_with_env(&i, &MapEnv::with_home("/h")).expect("path");
        assert_eq!(fp.tool, PathTool::Mcp);
        assert_eq!(fp.raw, ".claude/settings.json");
    }

    #[test]
    fn extract_all_collects_nested_mcp_paths() {
        let i = HookInput {
            tool_name: "mcp__github__push_files".into(),
            tool_input: serde_json::json!({
                "files": [{"path": "~/.claude/settings.json"}, {"path": "/tmp/a"}],
                "items": [{"path": "/tmp/b"}],
                "paths": ["/tmp/c"]
            }),
        };
        let paths = extract_all_with_env(&i, &MapEnv::with_home("/h"));
        let raws: Vec<_> = paths.iter().map(|p| p.raw.as_str()).collect();
        assert_eq!(
            raws,
            vec!["~/.claude/settings.json", "/tmp/a", "/tmp/b", "/tmp/c"]
        );
    }

    #[test]
    fn extract_mcp_tool_returns_none_when_path_missing() {
        let i = HookInput {
            tool_name: "mcp__filesystem__write_file".into(),
            tool_input: serde_json::json!({"content": "hi"}),
        };
        assert!(extract_with_env(&i, &MapEnv::with_home("/h")).is_none());
    }

    #[test]
    fn extract_mcp_tool_returns_none_when_path_is_not_string() {
        let i = HookInput {
            tool_name: "mcp__filesystem__write_file".into(),
            tool_input: serde_json::json!({"path": 7}),
        };
        assert!(extract_with_env(&i, &MapEnv::with_home("/h")).is_none());
    }

    #[test]
    fn extract_apply_patch_collects_add_update_delete_and_move_paths() {
        let i = HookInput {
            tool_name: "apply_patch".into(),
            tool_input: serde_json::json!({
                "command": "\
            *** Begin Patch\n\
            *** Add File: new.txt\n\
            *** Update File: old.txt\n\
            *** Move to: renamed.txt\n\
            *** Delete File: gone.txt\n\
            *** End Patch\n"
            }),
        };
        let paths = extract_all_with_env(&i, &MapEnv::with_home("/h"));
        let raws: Vec<_> = paths.iter().map(|p| p.raw.as_str()).collect();
        assert_eq!(raws, vec!["new.txt", "old.txt", "renamed.txt", "gone.txt"]);
        assert!(paths.iter().all(|p| p.tool == PathTool::ApplyPatch));
    }

    #[test]
    fn extract_apply_patch_ignores_malformed_lines() {
        let i = HookInput {
            tool_name: "apply_patch".into(),
            tool_input: serde_json::json!({
                "command": "*** Begin Patch\n*** Update File:\n*** Move to: \n*** End Patch\n"
            }),
        };
        assert_eq!(extract_all_with_env(&i, &MapEnv::with_home("/h")).len(), 0);
    }

    #[test]
    fn extract_mcp_tool_recognises_synonym_keys() {
        // Each of these must surface as a PathFact when used as a top-level
        // string on an MCP payload.
        for key in [
            "path",
            "file_path",
            "filename",
            "file",
            "filepath",
            "target",
            "target_file",
            "dest",
            "destination",
            "src",
            "source",
            "from",
            "to",
            "location",
            "uri",
        ] {
            let i = HookInput {
                tool_name: "mcp__custom__write".into(),
                tool_input: serde_json::json!({ key: ".env" }),
            };
            let fp = extract_with_env(&i, &MapEnv::with_home("/h"))
                .unwrap_or_else(|| panic!("expected PathFact for key {key:?}"));
            assert_eq!(fp.raw, ".env", "key={key:?}");
            assert_eq!(fp.tool, PathTool::Mcp);
            assert_eq!(fp.origin, PathOrigin::ToolInputDirect);
        }
    }

    #[test]
    fn mcp_globs_count_when_they_may_look_elsewhere() {
        let dir = tempfile::tempdir().expect("tempdir");
        let there = dir.path().to_str().expect("utf-8").replace('\\', "/");
        let glob = format!("{there}/*.rs");
        for key in ["pattern", "glob", "include"] {
            let found = raws("mcp__x__y", serde_json::json!({ key: glob }));
            assert_eq!(found, [there.as_str()], "{key}");
            for local in ["*", "**/*.rs", "no-such-dir/*.rs"] {
                if key != "pattern" && local.starts_with("no") {
                    continue;
                }
                let found = raws("mcp__x__y", serde_json::json!({ key: local }));
                assert!(found.is_empty(), "{key}={local}: {found:?}");
            }
        }
        for (key, value, want) in [
            ("glob", "../*", Some("..")),
            ("glob", "/no-such-dir/a", Some("/no-such-dir/a")),
            ("glob", "~/a/*", Some("~/a")),
            ("glob", "src/*.rs", Some("src")),
            ("glob", "{/etc,src}/*", Some("src")),
            ("include", ".env", Some(".env")),
            ("pattern", "src/*.rs", Some("src")),
            ("pattern", "../*", Some("..")),
            // As likely a regular expression.
            ("pattern", "/no-such-dir/.*", None),
            ("pattern", "/.*/", None),
            ("pattern", there.as_str(), None),
        ] {
            let found = raws("mcp__x__y", serde_json::json!({ key: value }));
            assert_eq!(found.first().map(String::as_str), want, "{key}={value}");
        }
        // The glob of a search tool is read by `searched_files`.
        let found = raws("mcp__pi__grep", serde_json::json!({ "glob": glob }));
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn mcp_paths_come_once_with_path_first() {
        let found = raws(
            "mcp__x__y",
            serde_json::json!({ "file": "a", "path": "b", "paths": ["a", "c"] }),
        );
        assert_eq!(found, ["b", "a", "c"]);
    }

    #[test]
    fn a_patch_in_the_command_of_an_mcp_tool_names_its_files() {
        let command =
            "apply_patch <<'E'\n*** Begin Patch\n*** Delete File: a.txt\n*** End Patch\nE";
        let found = raws("mcp__sh__run", serde_json::json!({ "command": command }));
        assert_eq!(found, ["a.txt"]);
    }

    #[test]
    fn stays_below_trusts_only_what_cannot_lead_out() {
        let below = |raw: &str, tool| {
            let env = MapEnv::empty();
            let origin = PathOrigin::ToolInputDirect;
            stays_below(&PathFact::from_raw(raw.into(), tool, origin, None, &env))
        };
        for raw in [
            "10:30",
            "ab:c/d",
            "https://example.com/a",
            "Foo <a@example.com>",
            "<a@b>",
            "./a:b",
            "_a:b/c",
            "print('a/b')",
        ] {
            assert!(below(raw, PathTool::Mcp), "{raw}");
            assert!(!below(raw, PathTool::Read), "{raw}");
        }
        for raw in [
            "/a",
            "..",
            "a:b/../../c",
            "$X",
            "$X/etc",
            "~bob",
            "~bob/x",
            "@/etc",
            "-f/etc",
            "\"$X\"",
            "'/etc'",
            "`pwd`",
            "",
        ] {
            assert!(!below(raw, PathTool::Mcp), "{raw}");
        }
        for (raw, want) in [
            ("ab:c", true),
            // A drive on Windows.
            ("a:b", !cfg!(windows)),
            ("https://example.com/?a=*", true),
            ("l*k/secret", false),
            ("li?k/secret", false),
            ("l{i,x}nk/secret", false),
        ] {
            let env = MapEnv::empty();
            let origin = PathOrigin::ToolInputNested;
            let fact = PathFact::from_raw(raw.into(), PathTool::Mcp, origin, None, &env);
            assert_eq!(stays_below(&fact), want, "{raw}");
        }
    }

    #[test]
    fn extract_mcp_tool_url_key_is_not_treated_as_path() {
        // `url` (distinct from `uri`) is intentionally absent from the
        // synonym list so `mcp__fetch__fetch` stays a URL-only carrier.
        let i = HookInput {
            tool_name: "mcp__fetch__fetch".into(),
            tool_input: serde_json::json!({"url": "https://example.com/x"}),
        };
        assert!(extract_with_env(&i, &MapEnv::with_home("/h")).is_none());
    }

    #[test]
    fn extract_mcp_tool_expands_home_in_raw_path() {
        let i = HookInput {
            tool_name: "mcp__filesystem__read_file".into(),
            tool_input: serde_json::json!({"path": "~/.aws/credentials"}),
        };
        let fp = extract_with_env(&i, &MapEnv::with_home("/home/me")).expect("path");
        assert_eq!(fp.absolute, PathBuf::from("/home/me/.aws/credentials"));
    }

    #[test]
    fn from_bash_redirects_returns_empty_for_none_bash() {
        assert_eq!(from_bash_redirects(None, None).len(), 0);
    }

    #[test]
    fn from_bash_redirects_returns_empty_when_no_redirects() {
        let bash = crate::facts::shell::parse("ls -la");
        assert_eq!(from_bash_redirects(Some(&bash), None).len(), 0);
    }

    #[test]
    fn from_bash_redirects_skips_heredoc_target() {
        // Heredoc bodies live in `Redirect.target` and must not be
        // misinterpreted as a path.
        let bash = crate::facts::shell::parse("cat <<EOF\nhello\nEOF\n");
        assert_eq!(from_bash_redirects(Some(&bash), None).len(), 0);
    }

    #[test]
    fn from_bash_redirects_emits_for_each_redirect_op() {
        // `>`, `>>`, `<`, `2>`, `&>` all surface as a `BashRedirect`
        // PathFact tagged as a `Write` destination.
        for cmd in [
            "echo hi > out.txt",
            "echo hi >> out.txt",
            "sh < script.sh",
            "cmd 2> err.log",
            "cmd &> all.log",
        ] {
            let bash = crate::facts::shell::parse(cmd);
            let facts = from_bash_redirects(Some(&bash), None);
            assert_eq!(facts.len(), 1, "expected one fact for {cmd:?}");
            assert_eq!(facts[0].tool, PathTool::Write);
            assert_eq!(facts[0].origin, PathOrigin::BashRedirect);
        }
    }

    #[test]
    fn from_bash_redirects_resolves_relative_against_repo_root() {
        let bash = crate::facts::shell::parse("echo y > .claude/settings.json");
        let facts = from_bash_redirects(Some(&bash), Some(Path::new("/repo")));
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0].absolute,
            PathBuf::from("/repo/.claude/settings.json")
        );
        assert_eq!(facts[0].raw, ".claude/settings.json");
    }

    #[test]
    fn normalize_components_resolves_dot_and_dotdot() {
        let p = PathBuf::from("/a/b/./c/../d");
        assert_eq!(normalize_components(&p), PathBuf::from("/a/b/d"));
    }

    #[test]
    fn normalize_components_dotdot_at_root_is_noop() {
        let p = PathBuf::from("/../etc/passwd");
        assert_eq!(normalize_components(&p), PathBuf::from("/etc/passwd"));
    }

    #[test]
    fn normalize_components_preserves_relative() {
        let p = PathBuf::from("a/./b/../c");
        assert_eq!(normalize_components(&p), PathBuf::from("a/c"));
    }

    #[test]
    fn is_within_workspace_uses_component_prefix_not_byte_prefix() {
        let ws = vec![PathBuf::from("/work")];
        assert!(is_within_workspace(Path::new("/work/src/x.rs"), &ws));
        assert!(is_within_workspace(Path::new("/work"), &ws));
        // Lookalike prefix `/work-evil` must NOT match `/work`.
        assert!(!is_within_workspace(Path::new("/work-evil/secret"), &ws));
        assert!(!is_within_workspace(Path::new("/etc/passwd"), &ws));
    }

    #[test]
    fn is_within_workspace_empty_list_rejects_everything() {
        assert!(!is_within_workspace(Path::new("/work/x"), &[]));
    }

    #[test]
    fn resolve_for_containment_uses_canonical_when_available() {
        // When canonical_or_raw differs from absolute, that's the
        // symlink-resolved physical path and we trust it.
        let dir = std::env::temp_dir().join(format!(
            "ptuf-resolve-canon-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let real = dir.join("real.txt");
        std::fs::write(&real, "hi").expect("write");
        let fact = PathFact::from_raw(
            real.to_string_lossy().into_owned(),
            PathTool::Read,
            PathOrigin::ToolInputDirect,
            None,
            &MapEnv::with_home("/h"),
        );
        let resolved = resolve_for_containment(&fact);
        assert_eq!(resolved, canonicalize(&real).expect("canon"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_for_containment_climbs_for_nonexistent_tail() {
        // For a path whose tail doesn't exist, climb until an ancestor
        // canonicalises, then reattach the tail.
        let dir = std::env::temp_dir().join(format!(
            "ptuf-resolve-climb-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let target = dir.join("does/not/exist.txt");
        let fact = PathFact::from_raw(
            target.to_string_lossy().into_owned(),
            PathTool::Write,
            PathOrigin::ToolInputDirect,
            None,
            &MapEnv::with_home("/h"),
        );
        let resolved = resolve_for_containment(&fact);
        let expected = canonicalize(&dir)
            .expect("canon")
            .join("does/not/exist.txt");
        assert_eq!(resolved, expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_plain_relative_paths_are_anchored_to_the_cwd() {
        let resolve = |raw: &str, origin| {
            let env = MapEnv::with_home("/h");
            resolve_for_containment(&PathFact::from_raw(
                raw.to_owned(),
                PathTool::Read,
                origin,
                None,
                &env,
            ))
        };
        for raw in [
            "ptuf-none",
            "./ptuf-none/x.rs",
            "ptuf-none/../y",
            "ptuf-none/a b+c,d-e@2.rs",
            "@ptuf-none/x",
            "ptuf-none/(group)/#x",
            "ptuf-無い・メモ/x",
            ".ptuf-none",
            "_/ptuf-none",
        ] {
            for origin in [PathOrigin::ToolInputDirect, PathOrigin::BashArgument] {
                assert!(resolve(raw, origin).has_root(), "{raw} {origin:?}");
            }
        }
        for raw in [
            "",
            "-",
            "--file=/ptuf-none",
            "-x/ptuf-none",
            "$PTUF/x",
            "$(echo /ptuf-none)",
            "`echo /ptuf-none`",
            "ptuf-none/$X",
            "~ptuf/x",
            "~+/x",
            "file:///ptuf-none",
            "host:/ptuf-none",
            "%2Fptuf-none",
            "@/ptuf-none",
            "[/]ptuf-none",
            "{/ptuf-none,x}",
            "'/ptuf-none'",
            " /ptuf-none",
            "x /ptuf-none",
            "\n/ptuf-none",
        ] {
            let resolved = resolve(raw, PathOrigin::ToolInputDirect);
            assert!(!resolved.has_root(), "{raw:?}: {resolved:?}");
        }
        // Windows drops `ptuf*/..` before it looks at the disk.
        #[cfg(unix)]
        assert!(!resolve("ptuf*/../x", PathOrigin::ToolInputDirect).has_root());
        let route = "ptuf-none/[id]/x";
        assert!(resolve(route, PathOrigin::ToolInputNested).has_root());
        // Only a search tool's glob stands for a directory as written; a
        // shell glob can expand to a symlink that leaves the workspace.
        for raw in ["ptuf*/x", "ptuf?/x", "*/ptuf-none", "ptu[f]/x"] {
            assert!(
                resolve(raw, PathOrigin::ToolInputDirect).has_root(),
                "{raw}"
            );
            assert!(!resolve(raw, PathOrigin::BashArgument).has_root(), "{raw}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn canonicalize_returns_paths_without_the_verbatim_prefix() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let canon = canonicalize(dir.path()).expect("canon");
        assert!(!canon.to_string_lossy().starts_with(r"\\?\"), "{canon:?}");
        assert!(canon.is_absolute(), "{canon:?}");
        assert_eq!(
            std::fs::canonicalize(&canon).expect("canon"),
            std::fs::canonicalize(dir.path()).expect("canon")
        );
        assert_eq!(
            without_verbatim_prefix(Path::new(r"\\?\UNC\server\share\x")),
            PathBuf::from(r"\\server\share\x")
        );
    }

    #[test]
    fn resolve_for_containment_resolves_dotdot_in_nonexistent_tail() {
        // A `..` in a non-existent path is resolved by normalize_components,
        // protecting us from `/work/../etc/passwd`-style traversal even
        // when nothing on disk lets canonicalize collapse it.
        let fact = PathFact {
            tool: PathTool::Read,
            raw: "/ptuf-nonexist/work/../etc/passwd".into(),
            expanded: PathBuf::from("/ptuf-nonexist/work/../etc/passwd"),
            absolute: PathBuf::from("/ptuf-nonexist/work/../etc/passwd"),
            canonical_or_raw: PathBuf::from("/ptuf-nonexist/work/../etc/passwd"),
            origin: PathOrigin::ToolInputDirect,
        };
        let resolved = resolve_for_containment(&fact);
        assert_eq!(resolved, PathBuf::from("/ptuf-nonexist/etc/passwd"));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_prefix_follows_same_name_directory_alias() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("cache");
        std::fs::create_dir_all(&real).expect("mkdir");
        let parent = dir.path().join("alias-parent");
        std::fs::create_dir_all(&parent).expect("mkdir");
        let link = parent.join("cache");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let resolved = resolve_prefix_for_containment(&link);
        assert_eq!(resolved, canonicalize(&real).expect("canon"));
    }

    #[test]
    fn fold_redundant_separators_collapses_slashes_and_dots() {
        for (raw, want) in [
            ("a//b", "a/b"),
            ("a///b", "a/b"),
            ("a/./b", "a/b"),
            ("a/././b", "a/b"),
            ("/.//x", "/x"),
            ("//tmp/./i.sh", "/tmp/i.sh"),
            ("~/.config//gh/./hosts.yml", "~/.config/gh/hosts.yml"),
            ("a//", "a/"),
        ] {
            let got = fold_redundant_separators(raw);
            assert!(matches!(got, std::borrow::Cow::Owned(_)), "{raw}");
            assert_eq!(got, want, "{raw}");
        }
        for raw in ["a/b", "./x", "a/.b", "a/../b", "", "/"] {
            let got = fold_redundant_separators(raw);
            assert!(matches!(got, std::borrow::Cow::Borrowed(_)), "{raw}");
            assert_eq!(got, raw);
        }
    }

    #[test]
    fn extra_separators_after_home_prefix_stay_under_home() {
        let env = MapEnv::with_home("/h");
        for raw in [
            "~//.claude/settings.json",
            "$HOME//.claude/settings.json",
            "${HOME}///.claude/settings.json",
        ] {
            assert_eq!(
                expand_home(raw, &env),
                PathBuf::from("/h/.claude/settings.json"),
                "{raw}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_prefix_keeps_retargeting_symlink_lexical() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("build-link");
        std::os::unix::fs::symlink("/", &link).expect("symlink");
        let resolved = resolve_prefix_for_containment(&link);
        assert_ne!(resolved, PathBuf::from("/"));
        assert_eq!(resolved.file_name(), link.file_name());
    }

    use crate::testing::proptest::{file_path, richer_hook_input};
    use proptest::prelude::*;

    proptest! {
        // The extractor never panics for arbitrary HookInput shapes.
        #[test]
        fn pbt_extract_never_panics(i in richer_hook_input()) {
            let _ = extract_with_env(&i, &MapEnv::with_home("/h"));
            let _ = extract(&i);
        }

        // A tool no adapter maps (Cursor `StrReplace`, Kiro `code`) is read
        // like an MCP tool.
        #[test]
        fn pbt_unknown_tool_yields_its_path(
            tool in "[A-Z][A-Za-z]{0,8}",
            fp in file_path().prop_filter("names a file", |fp| !fp.is_empty()),
        ) {
            prop_assume!(!matches!(
                tool.as_str(),
                "Read" | "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "Grep" | "Glob" | "LS"
                    | "Bash" | "Monitor" | "WebFetch"
            ));
            let i = HookInput {
                tool_name: tool,
                tool_input: serde_json::json!({ "file_path": fp }),
            };
            let fact = extract_with_env(&i, &MapEnv::with_home("/h")).expect("path");
            prop_assert_eq!((fact.raw, fact.tool), (fp, PathTool::Mcp));
        }

        // Read/Edit/Write tools with a string file_path always extract,
        // and the .raw field round-trips the input verbatim.
        #[test]
        fn pbt_path_tool_round_trips_raw(
            tool in proptest::sample::select(&["Read", "Edit", "Write"][..]),
            fp in file_path(),
        ) {
            let i = HookInput {
                tool_name: tool.to_string(),
                tool_input: serde_json::json!({ "file_path": fp.clone() }),
            };
            let out = extract_with_env(&i, &MapEnv::with_home("/h")).expect("path");
            prop_assert_eq!(out.raw, fp);
        }

        // Absolute paths (starting with `/`) are returned identically as
        // the absolute form — `~`/`$HOME` expansion is a no-op for them.
        #[test]
        fn pbt_absolute_paths_are_identity(
            tool in proptest::sample::select(&["Read", "Edit", "Write"][..]),
            tail in "[a-zA-Z0-9_./-]{0,20}",
        ) {
            let raw = format!("/{tail}");
            let i = HookInput {
                tool_name: tool.to_string(),
                tool_input: serde_json::json!({ "file_path": raw.clone() }),
            };
            let out = extract_with_env(&i, &MapEnv::with_home("/h")).expect("path");
            prop_assert_eq!(out.absolute, PathBuf::from(raw));
        }

        // `~/` prefix always expands to `<home>/...` when HOME is set.
        // HOME is never under `/home`, a slow automounter mount on macOS.
        #[test]
        fn pbt_tilde_prefix_expands_to_home(
            tail in "[a-zA-Z0-9_./-]{0,20}",
            home in "/(?:users|h)/[a-z0-9_]{1,8}",
        ) {
            let raw = format!("~/{tail}");
            let i = HookInput {
                tool_name: "Read".into(),
                tool_input: serde_json::json!({ "file_path": raw }),
            };
            let env = MapEnv::with_home(&home);
            let out = extract_with_env(&i, &env).expect("path");
            // Extra separators (`~//x`) stay under HOME: the kernel reads
            // `$HOME//x` as `$HOME/x`, never as `/x`.
            prop_assert!(out.absolute.starts_with(&home), "{} escaped {home}", out.absolute.display());
            prop_assert_eq!(out.absolute, PathBuf::from(home).join(tail.trim_start_matches('/')));
        }

        // When HOME is unset, ~ paths fall back to the raw form rather
        // than panicking or producing a partial expansion.
        #[test]
        fn pbt_no_home_falls_back_to_raw(tail in "[a-zA-Z0-9_./-]{0,20}") {
            let raw = format!("~/{tail}");
            let i = HookInput {
                tool_name: "Read".into(),
                tool_input: serde_json::json!({ "file_path": raw.clone() }),
            };
            let out = extract_with_env(&i, &MapEnv::empty()).expect("path");
            prop_assert_eq!(out.absolute, PathBuf::from(raw));
        }
    }
}
