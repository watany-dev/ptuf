use std::path::{Path, PathBuf};

use crate::config::scope::SystemEnv;
use crate::decision::{Decision, DecisionKind, Severity};
use crate::engine::WORKDIR_KEYS;
use crate::facts::output::{CLIMBED, NAME, UNKNOWN, readings};
use crate::facts::path::{normalize_components, resolve_physical, resolve_with_env};
use crate::facts::shell::{
    Argv, Bash, FIND_HEADS, find_action_command, find_start_paths, find_unfiltered_actions,
    is_long_prefix, long_flag_matches, short_flag_cluster_contains, unwrap_all_prefix_wrappers,
};
use crate::facts::workdir::{self, Place, Visit, VisitedCommand, expand_cwd_references};
use crate::facts::{Facts, forward_slashes};
use crate::hook_input::HookInput;
use crate::reason;

use super::ConfigRule;

pub(crate) struct DestructiveRm;

const RULE_ID: &str = "core.filesystem.destructive-rm";

// Heads are compared by basename, so absolute and relative invocation
// paths (`/bin/rm`, `/usr/local/bin/rm`, `./rm`) match without enumeration.
const RM_HEADS: &[&str] = &["rm"];

/// Roots whose whole subtree is protected.
const SYSTEM_ROOTS: &[&str] = &[
    "/etc",
    "/usr",
    "/var",
    "/bin",
    "/boot",
    "/lib",
    "/lib32",
    "/lib64",
    "/sbin",
    "/opt",
    "/root",
    "/sys",
    "/proc",
    "/System",
    "/private/etc",
];

/// Roots protected only as a whole: their children are routine targets
/// (`/mnt/scratch/build`, `/private/var/folders/...` on macOS), but
/// removing the root itself wipes mounts, devices, or every user.
const EXACT_ROOTS: &[&str] = &[
    "/home",
    "/Users",
    "/srv",
    "/mnt",
    "/media",
    "/run",
    "/dev",
    "/Library",
    "/Applications",
    "/private",
    "/private/var",
    "/Volumes",
];

/// Parents of per-user homes: `/home/alice` (or a glob over the user
/// segment) is a whole home directory.
const HOME_PARENTS: &[&str] = &["/home", "/Users"];

/// Spellings of the invoking user's home. `~NAME` / `~+` / `~-` are
/// handled separately in [`home_rest`].
const HOME_PREFIXES: &[&str] = &["$HOME", "${HOME}"];

impl ConfigRule for DestructiveRm {
    fn id(&self) -> &str {
        RULE_ID
    }

    fn severity(&self) -> Severity {
        Severity::Critical
    }

    fn hard_deny(&self) -> bool {
        true
    }

    fn evaluate(&self, facts: &Facts, input: &HookInput) -> Option<Decision> {
        let bash = facts.bash.as_ref()?;
        let commands = bash.commands();
        let deletes = |is_protected: fn(&str) -> bool| {
            commands.iter().any(|argv| deletes_tree(argv, is_protected))
        };
        let named = names_protected(bash, facts, input);
        let reached = if named {
            None
        } else {
            after_moving(facts, input)
        };
        if named || reached == Some(Reached::Protected) {
            let reason = reason::build(
                RULE_ID,
                "The command recursively deletes a system, home, or root path. \
                 This operation is unrecoverable and would destroy critical data.",
                &[
                    "Target only specific subdirectories you intend to remove.",
                    "Use a relative path scoped to the project tree.",
                    "Ask the user to confirm before any recursive deletion.",
                ],
            );
            return Some(Decision::Deny {
                rule_id: RULE_ID.into(),
                reason,
            });
        }
        if reached == Some(Reached::SharedRoot) || deletes(empties_exact_root) {
            let reason = reason::build(
                RULE_ID,
                "The command recursively deletes everything under a shared root \
                 such as `/mnt` or `/srv`. This operation is unrecoverable and \
                 may reach mounted disks.",
                &["Name the specific subdirectories you intend to remove."],
            );
            return Some(Decision::Ask {
                rule_id: RULE_ID.into(),
                reason,
            });
        }
        None
    }
}

/// Asks when the directory a relative deletion runs in cannot be read from
/// the line (`cd "$DIR" && rm -rf lib`). Apart from [`DestructiveRm`]
/// because that one cannot be allowlisted.
pub(crate) struct RmUnknownDirectory;

const UNKNOWN_DIRECTORY_ID: &str = "core.filesystem.rm-unknown-directory";

impl ConfigRule for RmUnknownDirectory {
    fn id(&self) -> &str {
        UNKNOWN_DIRECTORY_ID
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Ask
    }

    fn evaluate(&self, facts: &Facts, input: &HookInput) -> Option<Decision> {
        if after_moving(facts, input) != Some(Reached::Unknown) {
            return None;
        }
        Some(Decision::Ask {
            rule_id: UNKNOWN_DIRECTORY_ID.into(),
            reason: reason::build(
                UNKNOWN_DIRECTORY_ID,
                "The command recursively deletes a relative path after moving to a \
                 directory that is only known at run time, so the files it removes \
                 cannot be checked.",
                &[
                    "Write the directory out instead of using a variable or substitution.",
                    "Ask the user to confirm which directory is deleted from.",
                ],
            ),
        })
    }
}

/// Whether a command names a protected path, wherever the shell is.
fn names_protected(bash: &Bash, facts: &Facts, input: &HookInput) -> bool {
    let named = |argv: &Argv| deletes_tree(argv, is_destructive_literal);
    if !bash.commands().into_iter().any(named) {
        return false;
    }
    let Some(start) = settled_start(bash, input) else {
        return true;
    };
    let projects = projects(facts, Some(&start));
    let spared = |path: &str| is_below_climbed(path, &start, projects);
    let mut commands = bash.segments.iter().flat_map(|pipe| &pipe.commands);
    commands.any(|argv| names_unspared(argv, &spared))
}

/// Whether `argv` or a command in it names a protected path. `spared` ones do
/// not count where the shell of the line itself expands the words, as it does
/// for `find -exec` and a function. Code that a command carries may run as
/// another user or on another host, and a substitution may have moved.
fn names_unspared(argv: &Argv, spared: &dyn Fn(&str) -> bool) -> bool {
    let within = if argv.inner_code.is_empty() {
        spared
    } else {
        &|_: &str| false
    };
    deletes_tree(argv, |path| is_destructive_literal(path) && !spared(path))
        || argv.inner_argv.iter().any(|c| names_unspared(c, within))
        || argv
            .subst_argv
            .iter()
            .any(|c| names_unspared(c, &|_| false))
}

/// The directory that every `$(cd .. && pwd)` of the line starts in.
fn settled_start(bash: &Bash, input: &HookInput) -> Option<PathBuf> {
    let elsewhere = WORKDIR_KEYS
        .iter()
        .any(|key| input.tool_input.get(key).is_some());
    if elsewhere || input.tool_name == "PowerShell" || !workdir::stays(input.bash_command()?, bash)
    {
        return None;
    }
    std::env::current_dir().ok()
}

/// Whether `path` is an ordinary entry below the directory that a
/// `$(cd ../.. && pwd)` names, as in `"$ROOT/build"`. It is judged like
/// `cd ../.. && rm -rf build`, but stricter: the caller denies every other `..`,
/// so whatever is not plainly harmless stays one.
fn is_below_climbed(path: &str, start: &Path, projects: &[PathBuf]) -> bool {
    let marked = path.strip_prefix(CLIMBED);
    let Some((climbed, below)) = marked.and_then(|p| p.split_once(CLIMBED)) else {
        return false;
    };
    let names = normalize_rm_target(below);
    let Some(names) = names.strip_prefix('/').filter(|n| !n.is_empty()) else {
        return false;
    };
    // `cd` may fail and leave `/usr`. Hidden names hold settings and keys.
    // What a variable or command adds may lead anywhere.
    if names.contains("..")
        || names.contains(['$', '`', '{', '(', NAME, UNKNOWN])
        || names.split('/').any(|name| name.starts_with('.'))
        || is_protected_path(&format!("/{names}"))
    {
        return false;
    }
    let dir = normalize_components(&start.join(climbed));
    // Quotes are not recorded: `$(…)/x` is split at blanks and globbed.
    let splits = |c: char| c.is_whitespace() || "*?[".contains(c);
    // Nobody builds in `/`, and what is there belongs to the system.
    if dir.parent().is_none() || !dir.is_dir() || dir.to_string_lossy().contains(splits) {
        return false;
    }
    let is_literal = |name: &&str| !name.contains(['*', '?', '[']);
    let literal: PathBuf = names.split('/').take_while(is_literal).collect();
    let rest: PathBuf = names.split('/').skip_while(is_literal).collect();
    let tree = dir.join(&literal);
    let physical = resolve_physical(&tree);
    let home = resolve_with_env("~", None, &SystemEnv);
    let holds = |tree: &Path| {
        let mut kept = projects.iter().map(PathBuf::as_path).chain([start, &home]);
        kept.any(|kept| kept.starts_with(tree) || resolve_physical(kept).starts_with(tree))
    };
    let harmless = |tree: &Path| {
        let (Some(parent), Some(name)) = (tree.parent(), tree.file_name()) else {
            return false;
        };
        let place = Place::moved_to(parent.to_path_buf());
        let target = shell_text(&Path::new(name).join(&rest));
        !holds(tree) && reached_from(&place, &target, projects).is_none()
    };
    !literal.as_os_str().is_empty() && harmless(&tree) && harmless(&physical)
}

/// The workspaces, or where the line starts if there are none.
fn projects<'a>(facts: &'a Facts, start: Option<&'a PathBuf>) -> &'a [PathBuf] {
    if facts.workspaces.is_empty() {
        start.map_or(&[], std::slice::from_ref)
    } else {
        &facts.workspaces
    }
}

/// Whether `argv` is a recursive deletion that [`DestructiveRm`] stops.
pub(super) fn deletes_protected_tree(argv: &Argv) -> bool {
    deletes_tree(argv, is_destructive_literal) || deletes_tree(argv, empties_exact_root)
}

fn deletes_tree(argv: &Argv, is_protected: impl Fn(&str) -> bool) -> bool {
    deletes_any(argv, |path| may_expand_to(path, &is_protected))
}

/// Whether `argv` recursively deletes a path that `matters`.
pub(super) fn deletes_any(argv: &Argv, matters: impl Fn(&str) -> bool) -> bool {
    !deleted_trees(&unwrap_all_prefix_wrappers(argv), matters).is_empty()
}

/// The trees `argv`, a command without its prefix wrappers, deletes: those
/// of `rm -r PATH`, or of `find PATH -delete` / `find PATH -exec rm … {} +`
/// with no test that narrows the deletion, which removes every entry under
/// `PATH`, `PATH` itself included. A test that narrows (`-name x`,
/// `-mtime +30`, `-empty`, …) before the deletion keeps the call out of this
/// rule; one after it, or one that is always true, does not. Only trees that
/// `matter` are returned, and the tests are read for those.
fn deleted_trees(argv: &Argv, matter: impl Fn(&str) -> bool) -> Vec<&str> {
    let head = argv.head_basename();
    if is_rm_head(head) && deletes_recursively_unasked(argv) {
        return argv.positional().filter(|path| matter(path)).collect();
    }
    if !FIND_HEADS.contains(&head) {
        return Vec::new();
    }
    let mut targets = find_start_paths(argv);
    targets.retain(|path| matter(path));
    let deletes = !targets.is_empty()
        && find_unfiltered_actions(argv, &targets)
            .iter()
            .any(|action| {
                action[0] == "-delete"
                    || find_action_command(action).is_some_and(|c| removes_found_entry(&c))
            });
    if !deletes {
        targets.clear();
    }
    targets
}

/// Whether a command that `find` runs on each entry (`{}`) loses it.
/// `shred` counts without `-u`: it overwrites the contents either way.
fn removes_found_entry(command: &Argv) -> bool {
    match command.head_basename() {
        "mv" => moves_found_entry(command),
        "unlink" | "shred" => true,
        head => is_rm_head(head) && removes_unasked(&command.flags().collect::<Vec<_>>()),
    }
}

/// Whether `{}` is a source of this `mv`, not its destination.
fn moves_found_entry(command: &Argv) -> bool {
    let mut operands = Vec::new();
    let mut to_directory = false;
    let mut words = command.args.iter();
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            operands.push(word);
        } else if short_flag_cluster_contains(word, 't')
            || long_flag_matches(word, "target-directory")
        {
            to_directory = true;
            let takes_next = if word.starts_with("--") {
                !word.contains('=')
            } else {
                word.find('t') == Some(word.len() - 1)
            };
            if takes_next {
                words.next();
            }
        }
    }
    // The last operand is the destination, unless `{}` is the only one:
    // `mv {} +` moves all but the last entry into that one.
    if !to_directory && operands.len() > 1 {
        operands.pop();
    }
    operands.iter().any(|o| o.contains("{}"))
}

/// What a relative deletion reaches once the line has changed directory,
/// worst last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reached {
    Unknown,
    /// See [`empties_exact_root`].
    SharedRoot,
    Protected,
}

fn after_moving(facts: &Facts, input: &HookInput) -> Option<Reached> {
    let bash = facts.bash.as_ref()?;
    // Cheap checks first: most lines delete nothing.
    let deletes =
        |argv: &&Argv| !deleted_trees(&unwrap_all_prefix_wrappers(argv), |_| true).is_empty();
    if !bash.commands().iter().any(deletes) || !workdir::moves(bash) {
        return None;
    }
    let start = std::env::current_dir().ok();
    let projects = projects(facts, start.as_ref());
    let mut worst = None;
    workdir::walk(&input.posix_command()?, bash, start.clone(), &mut |visit| {
        if let Visit::Command(VisitedCommand { argv, places, .. }) = visit {
            let moved = places.iter().any(|place| place.moved);
            for target in deleted_trees(argv, |_| moved) {
                // What `$(mktemp -d)` or `$(cat list)` prints may be absolute.
                let readings = readings(target);
                let known = readings
                    .iter()
                    .filter(|reading| !reading.starts_with([NAME, UNKNOWN]));
                for target in known {
                    for place in places {
                        worst = worst.max(reached_from(place, target, projects));
                    }
                }
            }
        }
    });
    worst
}

/// What `target` names in `place`, if the line moved there and that decides
/// it. Inside a project it does not: `cd /root/app && rm -rf build` is as
/// ordinary as `rm -rf build`, even though `/root` is protected.
fn reached_from(place: &Place, target: &str, projects: &[PathBuf]) -> Option<Reached> {
    let cwd = place.cwd.as_deref().filter(|_| place.moved && !place.lost);
    let names_cwd = expand_cwd_references(target, Some(Path::new("/"))) != target;
    if !place.moved || (!names_cwd && target.starts_with(['/', '~', '$', '`'])) {
        return None;
    }
    // `$PWD/lib` is as unknown as `lib`.
    let Some(cwd) = cwd else {
        return Some(Reached::Unknown);
    };
    let text = shell_text(cwd);
    let expanded = expand_cwd_references(target, Some(Path::new(&text)));
    let path = if expanded == target {
        format!("{text}/{target}")
    } else {
        expanded
    };
    let home = shell_text(&resolve_with_env("~", None, &SystemEnv));
    let path = abbreviate_home(&path, &home);
    let reached = if is_protected_path(&path) {
        Reached::Protected
    } else if empties_exact_root(&path) {
        Reached::SharedRoot
    } else if text.contains(['$', '`']) {
        Reached::Unknown
    } else {
        return None;
    };
    // Last, because it reads the disk.
    let physical = resolve_physical(cwd);
    let in_project = projects
        .iter()
        .any(|root| physical.starts_with(root) && !is_shared_root(&shell_text(root)));
    (!in_project).then_some(reached)
}

/// `path` with a leading `home` spelled `~`.
fn abbreviate_home(path: &str, home: &str) -> String {
    path.strip_prefix(home)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .map_or_else(|| path.to_owned(), |rest| format!("~{rest}"))
}

/// `path` the way a shell command spells it, without a Windows drive.
fn shell_text(path: &Path) -> String {
    let text = forward_slashes(path.to_string_lossy());
    match text.split_once(':') {
        Some((_, rest)) if cfg!(windows) => rest.to_owned(),
        _ => text.into_owned(),
    }
}

/// Whether `path` is a directory nobody keeps a single project in, such as
/// a home that is a repository itself.
fn is_shared_root(path: &str) -> bool {
    path == "/"
        || EXACT_ROOTS.contains(&path)
        || SYSTEM_ROOTS.contains(&path)
        || path == shell_text(&resolve_with_env("~", None, &SystemEnv))
        || HOME_PARENTS
            .iter()
            .any(|p| Path::new(path).parent() == Some(Path::new(p)))
}

fn is_rm_head(head: &str) -> bool {
    RM_HEADS.contains(&head)
}

/// `-f` is not required: `rm` asks by itself only when stdin is a terminal,
/// and a command run from a hook has none. Only a requested prompt (`-i`,
/// `-I`) stops the deletion, and only if no `-f` takes it back.
fn deletes_recursively_unasked(argv: &Argv) -> bool {
    let flags: Vec<&str> = argv.flags().collect();
    has_recursive(&flags) && removes_unasked(&flags)
}

fn removes_unasked(flags: &[&str]) -> bool {
    has_force(flags) || !has_prompt(flags)
}

fn has_prompt(flags: &[&str]) -> bool {
    flags.iter().any(|flag| {
        flag.strip_prefix("--").map_or_else(
            || flag[1..].contains(['i', 'I']),
            |long| is_long_prefix(long.split('=').next().unwrap_or(long), "interactive"),
        )
    })
}

fn has_recursive(flags: &[&str]) -> bool {
    flags.iter().any(|flag| {
        if let Some(long) = flag.strip_prefix("--") {
            return is_long_prefix(long, "recursive");
        }
        flag[1..].chars().any(|c| c == 'r' || c == 'R')
    })
}

fn has_force(flags: &[&str]) -> bool {
    flags.iter().any(|flag| {
        if let Some(long) = flag.strip_prefix("--") {
            if let Some((name, value)) = long.split_once('=') {
                // `--interactive=never` suppresses prompts like `-f`.
                return is_long_prefix(name, "interactive")
                    && matches!(value, "never" | "no" | "none");
            }
            return is_long_prefix(long, "force");
        }
        flag[1..].contains('f')
    })
}

fn may_expand_to(arg: &str, is_protected: impl Fn(&str) -> bool) -> bool {
    readings(arg)
        .iter()
        .flat_map(|reading| expansion_candidates(reading))
        .any(|candidate| is_protected(&candidate))
}

pub(super) fn is_destructive_literal(arg: &str) -> bool {
    arg.contains("..") || is_protected_path(arg)
}

fn is_protected_path(arg: &str) -> bool {
    let normalized = normalize_rm_target(arg);
    // Shell glob expansion cannot be resolved pre-execution; a glob in the
    // first path segment can match `/`, system roots, or their children.
    if first_segment_has_glob(&normalized) {
        return true;
    }
    if let Some(rest) = home_rest(&normalized) {
        // The home itself, or a glob over its direct children (`~/*`,
        // `~/.*`), empties the whole home directory.
        return rest.is_empty() || leading_segment_has_glob(rest);
    }
    if let Some(below) = HOME_PARENTS.iter().find_map(|p| below_root(&normalized, p)) {
        let (user, rest) = below.split_once('/').unwrap_or((below, ""));
        return rest.is_empty() || segment_has_glob(user) || selects_every_entry(rest);
    }
    normalized == "/"
        || normalized == "/*"
        || EXACT_ROOTS.contains(&normalized.as_str())
        || SYSTEM_ROOTS
            .iter()
            .any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
}

/// `/mnt/*`: every entry of a root that is protected only as a whole.
fn empties_exact_root(arg: &str) -> bool {
    let normalized = normalize_rm_target(arg);
    EXACT_ROOTS
        .iter()
        .filter_map(|root| below_root(&normalized, root))
        .any(selects_every_entry)
}

/// The part of `path` below `root`, or `None` when it is not below it.
fn below_root<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    path.strip_prefix(root)?.strip_prefix('/')
}

/// Whether a relative path picks everything there is at its depth (`*`,
/// `.*`, `*/*`), as opposed to entries named in part (`foo*`) or one name
/// in every directory (`*/node_modules`).
fn selects_every_entry(path: &str) -> bool {
    path.split('/').all(is_catch_all)
}

const WHOLE_ALPHABETS: &[&str] = &["a-z", "A-Z", "[:alnum:]", "[:alpha:]", "[:lower:]"];

/// Whether a path segment is a glob with no literal character but `.`.
/// A bracket expression counts as literal unless it is negated or holds a
/// whole alphabet: `[Bb]*` and `[0-9]*` name something, `[!.]*` and
/// `[a-z]*` do not.
fn is_catch_all(segment: &str) -> bool {
    let mut has_star = false;
    let mut rest = segment;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '*' => has_star = true,
            '?' | '.' => {},
            '[' => {
                let Some(len) = bracket_len(rest) else {
                    return false;
                };
                let (set, after) = rest.split_at(len);
                if !set.starts_with(['!', '^'])
                    && !WHOLE_ALPHABETS.iter().any(|all| set.contains(all))
                {
                    return false;
                }
                rest = after;
            },
            _ => return false,
        }
    }
    has_star
}

/// Length of a bracket expression through its `]`, given the text after
/// `[`. A `]` right at the start or closing a `[:class:]` does not end it.
fn bracket_len(text: &str) -> Option<usize> {
    let mut len = 0;
    for part in text.split_inclusive(']') {
        len += part.len();
        let leads = matches!(&text[..len], "]" | "!]" | "^]");
        let ends_class = part.contains("[:") && part.ends_with(":]");
        if part.ends_with(']') && !leads && !ends_class {
            return Some(len);
        }
    }
    None
}

/// When `path` names a home directory (`~`, `~NAME`, `~+`, `~-`,
/// `$HOME`, `${HOME}`), the remainder after that prefix with its
/// leading `/` stripped (empty for the home itself).
fn home_rest(path: &str) -> Option<&str> {
    let rest = if let Some(after) = path.strip_prefix('~') {
        // `~NAME` is NAME's home; `~+` / `~-` are `$PWD` / `$OLDPWD`.
        let end = after.find('/').unwrap_or(after.len());
        let name = &after[..end];
        // (`-` is covered by the user-name character set.)
        let valid = name.is_empty()
            || name == "+"
            || name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if !valid {
            return None;
        }
        &after[end..]
    } else {
        HOME_PREFIXES.iter().find_map(|p| {
            path.strip_prefix(p)
                .filter(|r| r.is_empty() || r.starts_with('/'))
        })?
    };
    Some(rest.strip_prefix('/').unwrap_or(rest))
}

/// Literal targets a word may expand to once `${NAME<op>WORD}` runs:
/// the bare `${NAME}` form, plus `WORD` itself for the operators that
/// can substitute it (`-`, `=`, `+`, with or without `:`). `${HOME:?}`
/// and friends therefore compare as `${HOME}`.
pub(super) fn expansion_candidates(arg: &str) -> Vec<String> {
    if !arg.contains("${") {
        return vec![arg.to_owned()];
    }
    let mut out = vec![String::new()];
    let mut rest = arg;
    while let Some(start) = rest.find("${") {
        let (lit, after) = rest.split_at(start);
        for c in &mut out {
            c.push_str(lit);
        }
        let body_start = &after[2..];
        let Some(close) = body_start.find('}') else {
            rest = after;
            break;
        };
        let body = &body_start[..close];
        rest = &body_start[close + 1..];
        let name_len = body
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(body.len());
        let (name, op) = body.split_at(name_len);
        let base = format!("${{{name}}}");
        let op = op.strip_prefix(':').unwrap_or(op);
        let word = ['-', '=', '+'].iter().find_map(|c| op.strip_prefix(*c));
        let mut next = Vec::with_capacity(out.len() * 2);
        for c in &out {
            next.push(format!("{c}{base}"));
            if let Some(w) = word {
                next.push(format!("{c}{w}"));
            }
        }
        // Bound the fan-out for adversarial inputs; the first
        // candidates already cover the bare and substituted forms.
        next.truncate(16);
        out = next;
    }
    for c in &mut out {
        c.push_str(rest);
    }
    out
}

/// Returns true when `path` is absolute and its first segment contains shell
/// glob metacharacters (`*`, `?`, `[`). Second-segment globs such as `/tmp/*`
/// are excluded because they cannot expand to `/` or a system root prefix.
/// `/private` holds `/etc`, `/var` and `/tmp` on macOS, so its children
/// count as first segments too.
pub(super) fn first_segment_has_glob(path: &str) -> bool {
    let path = path
        .strip_prefix("/private")
        .filter(|below| below.starts_with('/'))
        .unwrap_or(path);
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    leading_segment_has_glob(rest)
}

/// Whether the first `/`-separated segment of a relative path globs.
fn leading_segment_has_glob(path: &str) -> bool {
    segment_has_glob(path.split('/').next().unwrap_or(""))
}

fn segment_has_glob(segment: &str) -> bool {
    segment.contains(['*', '?', '['])
}

/// Collapse POSIX duplicate slashes, drop `.` segments (`/./etc` is
/// `/etc`), and trim a trailing `/` before comparing rm targets.
/// Parent-segment tokens are handled pessimistically by the caller
/// because the resolved path cannot be known pre-shell.
pub(super) fn normalize_rm_target(arg: &str) -> String {
    let absolute = arg.starts_with('/');
    let segments: Vec<&str> = arg
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let joined = segments.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        // `.` / `./` stays the current directory.
        arg.chars().take(1).collect()
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::facts::path::canonicalize;
    use crate::hook_input::HookInput;

    fn bash(cmd: &str) -> HookInput {
        HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        }
    }

    fn assert_deny(cmd: &str) {
        let input = bash(cmd);
        let facts = crate::facts::extract(&input);
        let result = DestructiveRm.evaluate(&facts, &input);
        assert!(
            matches!(&result, Some(Decision::Deny { rule_id, .. }) if rule_id == RULE_ID),
            "expected deny for {cmd:?}, got {result:?}",
        );
    }

    fn assert_allow(cmd: &str) {
        let input = bash(cmd);
        let facts = crate::facts::extract(&input);
        let result = DestructiveRm.evaluate(&facts, &input);
        assert!(
            result.is_none(),
            "expected allow for {cmd:?}, got {result:?}"
        );
    }

    #[test]
    fn trait_metadata_is_stable() {
        let r = DestructiveRm;
        assert_eq!(r.id(), RULE_ID);
        assert_eq!(r.severity(), Severity::Critical);
        assert!(r.hard_deny());
    }

    #[test]
    fn denies_find_that_deletes_a_whole_protected_tree() {
        for cmd in [
            "find / -delete",
            "find ~ -delete",
            "find /etc -type f -delete",
            "find -L /usr -xdev -delete",
            "find / -exec rm -rf {} +",
            "find / -exec rm {} \\;",
            "find /var -execdir /bin/rm -f {} +",
            "sudo find / -exec sudo rm -rf {} +",
            "find build / -delete",
            "find / -ls -delete",
            "find / -printf '%p\\n' -delete",
            "find -x / -delete",
            "find -E / -delete",
            "find -X / -delete",
            "find -s / -delete",
            "find -xs / -delete",
            "find -f / -delete",
            "find -f / build -delete",
            "find -- / -delete",
            "find - / -delete",
            "find -S dfs / -delete",
            "find -j2 / -delete",
            "X=; find $X -x / -delete",
            "find $X -L / -delete",
            "find `true` -x / -delete",
            "find -x$X / -delete",
            "gfind / -delete",
            "bfs / -delete",
            "bfs / -print0 | xargs -0 rm -rf",
            "gfind . -exec rm -rf / \\;",
            "find -x / -exec rm -rf {} +",
            "find -x / -print0 | xargs -0 rm -rf",
        ] {
            assert_deny(cmd);
        }
    }

    #[test]
    fn find_conditions_narrow_only_the_actions_after_them() {
        for cmd in [
            "find / -delete -name x",
            "find / -exec rm -rf {} \\; -name x",
            "find / ! -delete",
            "find / \\( -delete \\) -name x",
            "find / -name x -o -delete",
            "find / -name x -prune -o -type f -delete",
            "find / -name x , -delete",
            "find / -name -o -o -delete",
            "find / -name '(' -o -delete",
            "find / -empty -o -delete",
            "find / \\( -type f -o -type l \\) -delete",
            "find / \\( -name x -o -type f \\) -delete",
            "find / \\( -name x , -type f \\) -delete",
            "find / ! ! -type f -delete",
            "find / -print -name x | xargs rm -rf",
        ] {
            assert_deny(cmd);
        }
        for cmd in [
            "find / -name x -delete -o -print",
            "find / -name x -o -name y -delete",
            "find / -name x \\( -type f -o -type l \\) -delete",
            "find / \\( -name x -o -name y \\) -delete",
            "find / \\( -type f , -name x \\) -delete",
            "find / -name -delete",
            "find / -exec ls {} \\; -name x -exec rm {} \\;",
            "find / -type d -o -name x -print | xargs rm -rf",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn denies_find_whose_conditions_spare_almost_nothing() {
        for cmd in [
            "find /usr -name '*' -delete",
            "find /usr -path '*' -delete",
            "find /usr -path '/usr/*' -delete",
            "find /usr -regex '.*' -delete",
            "find /usr ! -false -delete",
            "find /usr -newermt 1970-01-01 -delete",
            "find / ! -name x -delete",
            "find /usr -not -empty -delete",
            "find / ! \\( -type f \\) -delete",
            "find /usr -prune -exec rm -rf {} +",
            "find /usr -prune | xargs rm -rf",
            "find /tmp/a /usr -path '/tmp/a/*' -o -delete",
            "find /usr -path '/usr/*' -o -exec rm -rf {} +",
            "find ~ -name '[!.]*' -o -exec rm -rf {} +",
            "find /usr ! -mtime +10000 -delete",
        ] {
            assert_deny(cmd);
        }
        // What follows `-o` never runs when the left side is always true.
        for cmd in [
            "find /usr -name '*' -o -delete",
            "find /usr -prune -o -exec rm -rf {} +",
            "find /tmp/a /usr -path '/tmp/a/*' -delete",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn denies_find_that_loses_a_tree_without_rm() {
        for cmd in [
            "find /usr -type f -exec unlink {} \\;",
            "find /usr -type f -exec /usr/bin/shred -u {} +",
            "find /usr -type f -exec mv {} /tmp/x \\;",
            "find /usr -type f -exec sudo mv -vt /tmp/x {} +",
            "find /usr -type f -exec mv --target-dir=/tmp/x {} +",
            "find /usr -type f -exec mv -t/tmp/at {} +",
            "find /usr -type f -print0 | xargs -0 unlink",
            "find /usr -type f -print0 | xargs -0 shred -u",
            "find /usr -type f | xargs rm -f",
            "find /usr -type f | sudo xargs -I% mv % /tmp/x",
            "find /usr -type f | xargs mv -t /tmp/x",
            "find /usr -type d | xargs mv",
            "find /usr -type f | xargs rm -if",
        ] {
            assert_deny(cmd);
        }
        for cmd in [
            "find /usr -name x -exec unlink {} \\;",
            "find /tmp/a -type f -exec mv {} /tmp/x \\;",
            "find /usr -type f -exec mv /tmp/x {} \\;",
            "find /usr -type f -exec mv \\;",
            "find /usr -type d -exec mv -t {} /tmp/x \\;",
            "find /usr -type d -exec mv --target-directory {} /tmp/x \\;",
            "find /usr -type d -exec mv --target-directory={} /tmp/x \\;",
            "find /usr -type f | xargs rm -i",
            "find /usr -type f -exec grep -l foo {} + | xargs rm -f",
            "find /usr -type f -exec cp {} /tmp/x \\;",
            "find /usr -name x | xargs unlink",
            "find /usr -type f | xargs grep x",
            "find build -type f | xargs rm -f",
            "unlink /usr/local/bin/x",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn allows_find_that_is_narrowed_or_harmless() {
        for cmd in [
            "find /var/log -type f ! -newer stamp -delete",
            "find / -name '*.pyc' -delete",
            "find / -empty -delete",
            "find ~ -mtime +30 -exec rm {} +",
            "find /tmp/scratch -delete",
            "find build -delete",
            "find / -print",
            "find / -exec ls {} +",
            "find / -exec chmod 0 {} +",
            "ls / -delete",
            "find -x / -name '*.pyc' -delete",
            "find -x build -delete",
            "find -f build -delete",
            "find -x / -print",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn denies_rm_rf_root() {
        assert_deny("rm -rf /");
    }

    #[test]
    fn denies_absolute_and_relative_rm_heads() {
        // rm heads must match on basename, including install locations
        // outside the hand-enumerated /bin//usr/bin pair.
        assert_deny("/bin/rm -rf /");
        assert_deny("/usr/local/bin/rm -rf /etc");
        assert_deny("./rm -rf /");
    }

    #[test]
    fn denies_bash_dash_c_wrapped_rm() {
        assert_deny("bash -c 'rm -rf /'");
    }

    #[test]
    fn denies_find_exec_wrapped_rm() {
        assert_deny(r"find . -name tmp -exec rm -rf / \;");
    }

    #[test]
    fn denies_rm_rf_home_tilde() {
        assert_deny("rm -rf ~");
        assert_deny("rm -rf ~/");
    }

    #[test]
    fn denies_rm_rf_home_envvar() {
        assert_deny("rm -rf $HOME");
        assert_deny("rm -rf ${HOME}");
        assert_deny(r#"rm -rf "${HOME}""#);
        assert_deny("rm -rf '$HOME'");
    }

    #[test]
    fn denies_rm_rf_root_glob() {
        assert_deny("rm -rf /*");
    }

    #[test]
    fn denies_first_segment_glob_on_absolute_paths() {
        assert_deny("rm -rf /e*");
        assert_deny("rm -rf /e?");
        assert_deny("rm -rf //e*");
        assert_deny("rm -rf /[a-z]*");
    }

    fn assert_ask(cmd: &str) {
        let input = bash(cmd);
        let facts = crate::facts::extract(&input);
        let result = DestructiveRm.evaluate(&facts, &input);
        assert!(
            matches!(&result, Some(Decision::Ask { rule_id, .. }) if rule_id == RULE_ID),
            "expected ask for {cmd:?}, got {result:?}",
        );
    }

    #[test]
    fn denies_emptying_a_home_by_absolute_path() {
        for cmd in [
            "rm -rf /home/alice/*",
            "rm -rf /home/alice/.*",
            "rm -rf /home/alice/{*,.*}",
            "rm -rf /home//alice/./*/",
            "rm -rf /home/alice/*/*",
            "rm -rf /home/alice/.[!.]*",
            "rm -rf /home/alice/[^.]*",
            "rm -rf /home/alice/[a-z]*",
            "rm -rf /home/alice/[[:alnum:]]*",
            "rm -rf /home/alice/[]a-z]*",
            "rm -rf /home/alice/[!]]*",
            "rm -rf /home/alice/[^]x]*",
            "rm -rf /home/alice/!(keep)",
            "rm -rf /Users/alice/*",
            "find /home/alice/* -delete",
        ] {
            assert_deny(cmd);
        }
        for cmd in [
            "rm -rf /home/alice/foo*",
            "rm -rf /home/alice/*.log",
            "rm -rf /home/alice/[Bb]*",
            "rm -rf /home/alice/[0-9]*",
            "rm -rf /home/alice/[x:]a-z]*",
            "rm -rf /home/alice/+(build|dist)",
            "rm -rf /home/alice/[a-z",
            "rm -rf /home/alice/?",
            "rm -rf /home/alice/*/node_modules",
            "rm -rf /home/alice/.cache/*",
            "rm -rf /home/alice/@(build|dist)",
            "rm -f /home/alice/*",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn asks_before_emptying_a_shared_root() {
        for root in EXACT_ROOTS {
            if !HOME_PARENTS.contains(root) && *root != "/private" {
                assert_ask(&format!("rm -rf {root}/*"));
            }
        }
        for cmd in [
            "rm -rf /mnt/.*",
            "rm -rf /mnt/*/",
            "rm -rf /mnt/*/*",
            "rm -rf /mnt/!(keep)",
            "rm -rf ${X:-/mnt/*}",
            "sudo rm -rf /srv/*",
            "find /mnt/* -delete",
            "find /mnt/* -exec rm -rf {} +",
        ] {
            assert_ask(cmd);
        }
        for cmd in [
            "rm -rf /mnt/scratch/build",
            "rm -rf /mnt/scratch/*",
            "rm -rf /mnt/scr*",
            "rm -rf /mnt/*/build",
            "rm -rf /mntx/*",
            "rm -rf /private/var/folders/*",
            "rm -rf /private/tmp/*",
            "ls /mnt/*",
        ] {
            assert_allow(cmd);
        }
        assert_deny("rm -rf /mnt/* /etc");
        assert_deny("rm -rf /mnt/*; rm -rf /");
    }

    #[test]
    fn unknown_wrappers_hand_over_both_kinds_of_target() {
        let deletes = |cmd: &str| {
            let facts = crate::facts::extract(&bash(cmd));
            let commands = facts.bash.expect("a bash command");
            deletes_protected_tree(commands.commands()[0])
        };
        assert!(deletes("rm -rf /etc"));
        assert!(deletes("rm -rf /mnt/*"));
        assert!(!deletes("rm -rf /mnt/scratch"));
    }

    #[test]
    fn denies_globs_over_private_children() {
        assert_deny("rm -rf /private/*");
        assert_deny("rm -rf /private/e*");
        assert_allow("rm -rf /privateer/e*");
    }

    #[test]
    fn denies_extglob_over_system_roots() {
        for cmd in [
            "shopt -s extglob\nrm -rf /@(etc|usr)",
            "rm -rf /@(etc)",
            "rm -rf /+(etc|usr)",
            "rm -rf /!(tmp)",
            "rm -rf /@(e|u)tc/foo",
            "rm -rf ~/!(x)",
            "rm -rf build/!(x) /etc",
            "rm -rf build/?() /etc",
            "find /@(etc|usr) -delete",
        ] {
            assert_deny(cmd);
        }
        for cmd in [
            "rm -rf build/!(keep)",
            "rm -rf ~/@(build|dist)",
            "rm -rf /tmp/@(a|b)",
        ] {
            assert_allow(cmd);
        }
    }

    #[test]
    fn first_segment_has_glob_unit_cases() {
        assert!(first_segment_has_glob("/e*"));
        assert!(first_segment_has_glob("/e?"));
        assert!(!first_segment_has_glob("/tmp/*"));
        assert!(!first_segment_has_glob("build/*"));
    }

    #[test]
    fn allows_second_segment_glob() {
        assert_allow("rm -rf /tmp/*");
        assert_allow("rm -rf *.txt");
    }

    #[test]
    fn destructive_rm_normalizes_double_slash() {
        assert_deny("rm -rf //");
        assert_deny("rm -rf //etc");
        assert_deny("rm -rf /etc//");
        assert_deny("rm -rf ///usr/local");
    }

    #[test]
    fn destructive_rm_pessimistic_on_parent_segments() {
        assert_deny("rm -rf ./safe/../etc");
        assert_deny("rm -rf /tmp/foo/../etc/passwd");
    }

    #[test]
    fn denies_rm_rf_system_paths() {
        for path in [
            "/etc", "/usr", "/var", "/bin", "/boot", "/lib", "/lib32", "/lib64", "/sbin", "/opt",
            "/root", "/sys", "/proc",
        ] {
            assert_deny(&format!("rm -rf {path}"));
            assert_deny(&format!("rm -rf {path}/something"));
        }
    }

    #[test]
    fn allows_lookalike_system_paths() {
        // Each target shares a prefix with a SYSTEM_ROOTS entry but is
        // not itself a member or a `{root}/` subpath. The rule uses
        // `arg.starts_with(format!("{root}/"))` for the prefix branch,
        // so dropping the trailing `/` would falsely match these.
        assert_allow("rm -rf /etcd");
        assert_allow("rm -rf /var2");
        assert_allow("rm -rf /usr-local");
        assert_allow("rm -rf /root2");
        assert_allow("rm -rf /procfs");
        assert_allow("rm -rf /tmp");
        assert_allow("rm -rf /home/user/projects");
    }

    #[test]
    fn denies_dot_segments_in_system_paths() {
        assert_deny("rm -rf /./etc");
        assert_deny("rm -rf /./usr/lib");
        assert_deny("rm -rf /usr/./");
        assert_allow("rm -rf ./build");
        assert_allow("rm -rf .");
    }

    #[test]
    fn denies_globs_over_home_children() {
        for cmd in [
            "rm -rf ~/*",
            "rm -rf ~/.*",
            "rm -rf $HOME/*",
            r#"rm -rf "$HOME"/*"#,
            "rm -rf ${HOME}/*",
        ] {
            assert_deny(cmd);
        }
        assert_allow("rm -rf ~/.cache/*");
        assert_allow("rm -rf ~/projects/x");
    }

    #[test]
    // `${HOME:?}` is shell syntax, not a format string.
    #[allow(clippy::literal_string_with_formatting_args)]
    fn denies_parameter_expansion_operators() {
        for cmd in [
            "rm -rf ${HOME:?}",
            r#"rm -rf "${HOME:?}/""#,
            "rm -rf ${HOME%/}",
            "rm -rf ${X:-/}",
            "rm -rf ${X:=/etc}",
            "rm -rf ${X+/usr}",
        ] {
            assert_deny(cmd);
        }
        assert_allow("rm -rf ${BUILD_DIR:-./build}");
        assert_allow(r#"rm -rf "${TMPDIR:?}/foo""#);
    }

    #[test]
    fn denies_abbreviated_long_options_and_interactive_never() {
        assert_deny("rm --recursiv --forc /");
        assert_deny("rm --r --f /etc");
        assert_deny("rm -r --interactive=never /etc");
        assert_deny("rm -r --inter=no /etc");
        assert_allow("rm -r --interactive=always /etc");
        assert_allow("rm -r --interactive /etc");
        assert_allow("rm -r --inter=once /etc");
    }

    #[test]
    fn denies_extra_roots_and_user_homes() {
        for path in [
            "/home",
            "/Users",
            "/srv",
            "/mnt",
            "/media",
            "/run",
            "/dev",
            "/Library",
            "/Applications",
            "/private",
            "/private/var",
            "/Volumes",
            "/System/Library",
            "/private/etc/hosts",
            "/home/alice",
            "/Users/bob/",
            "/home/*",
        ] {
            assert_deny(&format!("rm -rf {path}"));
        }
        assert_allow("rm -rf /home/alice/proj/target");
        assert_allow("rm -rf /mnt/scratch/build");
        assert_allow("rm -rf /private/var/folders/x");
        assert_allow("rm -rf /Library/Caches/foo");
    }

    #[test]
    fn denies_tilde_user_homes() {
        assert_deny("rm -rf ~root");
        assert_deny("rm -rf ~alice/");
        assert_deny("rm -rf ~+");
        assert_deny("rm -rf ~-");
        assert_allow("rm -rf ~alice/tmp");
    }

    #[test]
    fn denies_when_one_of_multiple_targets_is_destructive() {
        assert_deny("rm -rf ./safe /etc");
        assert_deny("rm -rf /etc ./safe");
        assert_deny("rm -rf ./a ./b /usr ./c");
    }

    #[test]
    fn denies_home_targets_with_trailing_slash() {
        assert_deny("rm -rf $HOME/");
        assert_deny("rm -rf ${HOME}/");
    }

    #[test]
    fn denies_alternate_flag_orderings() {
        assert_deny("rm -fr /");
        assert_deny("rm -rfv /");
        assert_deny("rm -vrf /");
        assert_deny("rm --recursive --force /");
        assert_deny("rm --force --recursive /");
    }

    #[test]
    fn denies_separated_lowercase_short_flags() {
        assert_deny("rm -r -f /");
        assert_deny("rm -f -r /");
    }

    #[test]
    fn denies_uppercase_recursive_flag() {
        assert_deny("rm -Rf /");
        assert_deny("rm -fR /");
        assert_deny("rm -R -f /");
        assert_deny("rm -f -R /");
        assert_deny("rm -Rfv /etc");
        assert_deny("rm -vRf /etc");
        assert_deny("rm -fRv /");
        assert_deny("rm -vfR /");
    }

    #[test]
    fn denies_mixed_long_and_short_flags() {
        assert_deny("rm --recursive -f /");
        assert_deny("rm -r --force /");
        assert_deny("rm --force -r /");
        assert_deny("rm -R --force /usr");
        assert_deny("rm -f --recursive /");
        assert_deny("rm --force -R /");
    }

    #[test]
    fn denies_in_pipeline_or_compound() {
        assert_deny("echo go && rm -rf /");
        assert_deny("ls; rm -rf /etc");
        assert_deny("true || rm -rf /");
        assert_deny("cat foo | rm -rf /");
        assert_deny("rm -rf /etc | tee log");
    }

    #[test]
    fn denies_full_path_to_rm() {
        assert_deny("/bin/rm -rf /");
        assert_deny("/usr/bin/rm -rf /etc");
        assert_deny("/bin/rm -Rf /");
        assert_deny("/usr/bin/rm --recursive --force /");
    }

    #[test]
    fn denies_sudo_wrapped_rm() {
        assert_deny("sudo rm -rf /");
        // `sudo -u root` interposes a value-taking flag before `rm`;
        // unwrapping must skip the flag value, not stop at `root`.
        assert_deny("sudo -u root rm -rf /etc");
    }

    #[test]
    fn allows_safe_sudo_rm_invocations() {
        assert_allow("sudo rm file.txt");
        assert_allow("sudo");
    }

    #[test]
    fn allows_safe_rm_invocations() {
        assert_allow("rm file.txt");
        assert_allow("rm -r ./build");
        assert_allow("rm -rf ./build");
        assert_allow("rm -rf $HOME/scratch/foo");
        assert_allow("rm -rf ~/projects/myrepo/target");
        assert_allow("rm -Rf ./build");
        assert_allow("rm --recursive --force ./build");
    }

    #[test]
    fn denies_recursive_without_force() {
        for cmd in [
            "rm -r /",
            "rm -r ~",
            "rm -R /etc",
            "rm --recursive /etc",
            "rm -rv /etc",
            "rm -r --verbose /etc",
            "rm /etc -r",
            "sudo rm -r /home/alice",
            "echo / | xargs rm -r",
        ] {
            assert_deny(cmd);
        }
    }

    #[test]
    fn allows_a_requested_prompt_unless_forced() {
        assert_allow("rm -ri /etc");
        assert_allow("rm -r -I /etc");
        assert_deny("rm -ri -f /etc");
        assert_deny("rm -rfi /etc");
    }

    #[test]
    fn allows_force_without_recursive() {
        assert_allow("rm -f /etc/passwd");
        assert_allow("rm --force /etc/passwd");
    }

    #[test]
    fn allows_non_bash_tools() {
        let input = HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({ "command": "rm -rf /" }),
        };
        let facts = crate::facts::extract(&input);
        assert!(DestructiveRm.evaluate(&facts, &input).is_none());
    }

    #[test]
    fn allows_other_commands_with_rm_substring() {
        assert_allow("echo rm -rf / # not actually deleting");
    }

    use crate::testing::proptest::{arbitrary_command, bash_command, non_bash_hook_input};
    use proptest::prelude::*;

    fn evaluate_for(input: &HookInput) -> Option<Decision> {
        let facts = crate::facts::extract(input);
        DestructiveRm.evaluate(&facts, input)
    }

    proptest! {
        // Non-Bash tool ⇒ always None, regardless of payload contents.
        #[test]
        fn pbt_non_bash_yields_none(input in non_bash_hook_input()) {
            prop_assert!(evaluate_for(&input).is_none());
        }

        // Adversarial: never panics on any printable ASCII bash string.
        #[test]
        fn pbt_evaluate_never_panics(cmd in arbitrary_command()) {
            let input = bash(&cmd);
            let _ = evaluate_for(&input);
        }

        // When the rule fires, the result is always Deny with this rule's id.
        #[test]
        fn pbt_only_emits_deny_with_correct_id(cmd in bash_command()) {
            let input = bash(&cmd);
            if let Some(d) = evaluate_for(&input) {
                match d {
                    Decision::Deny { rule_id, .. } => prop_assert_eq!(rule_id, RULE_ID),
                    other => prop_assert!(
                        false,
                        "expected Deny, got {other:?}",
                    ),
                }
            }
        }

        // Negative space: commands whose argv head never matches an rm
        // binary cannot trigger this rule.
        #[test]
        fn pbt_no_rm_head_means_no_fire(
            head in "[a-z][a-z0-9]{0,5}",
            args in proptest::collection::vec("[a-zA-Z0-9_./-]{1,8}", 0..4),
        ) {
            prop_assume!(!RM_HEADS.contains(&head.as_str()));
            let cmd = if args.is_empty() {
                head
            } else {
                format!("{} {}", head, args.join(" "))
            };
            let input = bash(&cmd);
            prop_assert!(evaluate_for(&input).is_none());
        }

        // Positive space: any cartesian product of (rm head × recursive
        // form × optional force form × destructive target × flag order) must
        // produce a Deny. Guards against future helper refactors that
        // silently lose coverage on a corner of the matrix.
        #[test]
        fn pbt_all_destructive_combinations_deny(
            head_idx in 0usize..3,
            rec_idx in 0usize..3,
            force_idx in 0usize..3,
            target in prop_oneof![
                Just("/"),
                Just("/*"),
                Just("~"),
                Just("~/"),
                Just("$HOME"),
                Just("${HOME}"),
                Just("\"${HOME}\""),
                Just("'$HOME'"),
                Just("/etc"),
                Just("/usr"),
                Just("/var"),
                Just("/bin"),
                Just("/boot"),
                Just("/lib"),
                Just("/lib32"),
                Just("/lib64"),
                Just("/opt"),
                Just("/root"),
                Just("/sys"),
                Just("/proc"),
                Just("/usr/local-fake/junk"),
                Just("/proc/sys"),
                Just("/sbin"),
                Just("/e*"),
            ],
            rec_first in any::<bool>(),
        ) {
            let head = ["rm", "/bin/rm", "/usr/bin/rm"][head_idx];
            let rec = ["-r", "-R", "--recursive"][rec_idx];
            let force = ["-f", "--force", ""][force_idx];
            let cmd = if rec_first {
                format!("{head} {rec} {force} {target}")
            } else {
                format!("{head} {force} {rec} {target}")
            };
            let input = bash(&cmd);
            let result = evaluate_for(&input);
            prop_assert!(
                matches!(&result, Some(Decision::Deny { rule_id, .. }) if rule_id == RULE_ID),
                "expected deny for {cmd:?}, got {result:?}",
            );
        }

        // Bundled short flags (`-Rf`, `-fR`, verbose permutations) must
        // not slip past a refactor that only recognises separated tokens.
        #[test]
        fn pbt_bundled_destructive_flags_deny(
            head_idx in 0usize..3,
            bundle_idx in 0usize..8,
            target in prop_oneof![
                Just("/"),
                Just("/etc"),
                Just("~"),
                Just("$HOME"),
            ],
        ) {
            let head = ["rm", "/bin/rm", "/usr/bin/rm"][head_idx];
            let bundle = ["-Rf", "-fR", "-rfv", "-vRf", "-Rfv", "-fRv", "-vfR", "-fr"][bundle_idx];
            let cmd = format!("{head} {bundle} {target}");
            let input = bash(&cmd);
            let result = evaluate_for(&input);
            prop_assert!(
                matches!(&result, Some(Decision::Deny { rule_id, .. }) if rule_id == RULE_ID),
                "expected deny for {cmd:?}, got {result:?}",
            );
        }
    }

    /// Verdicts of both rules for a repository at `projects`.
    fn kind_in(cmd: &str, projects: &[&str]) -> Option<&'static str> {
        let input = bash(cmd);
        let mut facts = crate::facts::extract(&input);
        // Adds the drive on Windows, as `cd` does.
        let here = std::env::current_dir().expect("cwd");
        facts.workspaces = projects.iter().map(|p| here.join(p)).collect();
        let fired = [
            DestructiveRm.evaluate(&facts, &input),
            RmUnknownDirectory.evaluate(&facts, &input),
        ];
        match fired {
            [None, None] => None,
            [Some(Decision::Deny { .. }), None] => Some("deny"),
            [Some(Decision::Ask { .. }), None] => Some("ask about the root"),
            [None, Some(Decision::Ask { .. })] => Some("ask"),
            other => panic!("unexpected {other:?} for {cmd:?}"),
        }
    }

    fn assert_all(expect: Option<&str>, projects: &[&str], cmds: &[&str]) {
        for cmd in cmds {
            assert_eq!(kind_in(cmd, projects), expect, "{cmd}");
        }
    }

    #[test]
    fn unknown_directory_metadata_is_stable() {
        let r = RmUnknownDirectory;
        assert_eq!(r.id(), UNKNOWN_DIRECTORY_ID);
        assert_eq!(r.severity(), Severity::High);
        assert_eq!(r.default_decision(), DecisionKind::Ask);
        assert!(!r.hard_deny());
    }

    #[test]
    fn denies_relative_targets_below_a_protected_directory() {
        assert_all(
            Some("deny"),
            &["/work/app"],
            &[
                "cd /usr && rm -rf lib",
                "cd /usr && rm -rf *",
                "cd /usr && rm -rf .",
                "cd /usr && rm -rf \"$PWD/lib\"",
                "cd /usr && rm -rf \"$(pwd)\"/*",
                "pushd /usr && rm -rf lib",
                "cd /usr && rm -rf `pwd`/lib",
                "cd /usr && rm -rf ~+/lib",
                "cd /home/alice && rm -rf *",
                "cd /home && rm -rf alice",
                "cd && rm -rf *",
                "cd ~ && rm -rf .",
                "X=/usr; cd \"$X\"; rm -rf lib",
                "env -C /usr rm -rf lib",
                "sudo -D /usr rm -rf lib",
                "cd / && sudo env -C usr rm -rf lib",
                "cd / && find . -delete",
                "cd / && find -delete",
                "cd /usr && find lib -path 'lib/*' -delete",
                "cd /usr/$X && rm -rf lib",
                "cd /tmp && bash -c 'cd /usr && rm -rf lib'",
                "cd / && rm -rf $(echo usr)",
                "cd / && echo usr | xargs rm -rf",
                "echo lib | env -C /usr xargs rm -rf",
            ],
        );
    }

    #[test]
    fn asks_before_emptying_a_shared_root_from_inside() {
        assert_all(
            Some("ask about the root"),
            &["/work/app"],
            &[
                "cd /mnt && rm -rf *",
                "cd /srv && rm -rf ./*",
                "cd \"$X\" && rm -rf lib; cd /mnt && rm -rf *",
            ],
        );
        assert_all(
            Some("deny"),
            &["/work/app"],
            &["cd /mnt && rm -rf *; cd /usr && rm -rf lib"],
        );
        assert_all(None, &["/work/app"], &["cd /mnt && rm -rf scratch"]);
    }

    #[test]
    fn asks_when_the_directory_is_only_known_at_run_time() {
        assert_all(
            Some("ask"),
            &["/work/app"],
            &[
                "cd \"$DIR\" && rm -rf lib",
                "cd \"$DIR\" && find . -delete",
                "cd \"$(./where)\" && rm -rf *",
                "cd /tmp/$X && rm -rf build",
                "cd - && rm -rf lib",
                "cd \"$DIR\" && rm -rf \"$PWD/lib\"",
                "cd \"$DIR\" && rm -rf \"$(pwd)\"/*",
                "env -C \"$DIR\" rm -rf lib",
                "cd \"$DIR\" && echo lib | xargs rm -rf",
            ],
        );
    }

    #[test]
    fn allows_relative_targets_in_ordinary_directories() {
        assert_all(
            None,
            &["/work/app"],
            &[
                "cd /tmp/w && rm -rf *",
                "cd /work/app && rm -rf build",
                "cd ~ && rm -rf project",
                "cd /usr && ls && rm -rf /tmp/w",
                "cd /usr && rm lib",
                "cd /usr && find . -name x -delete",
                "cd \"$DIR\" && rm -rf /tmp/w",
                "cd \"$DIR\" && rm -rf \"$OUT\"",
                // What is printed may be an absolute path.
                "cd /usr && rm -rf \"$(mktemp -d)\"",
                "cd \"$DIR\" && rm -rf \"$(cat list)\"",
                "cd \"$DIR\" && rm -f lib",
                "cd /usr && cd \"$(mktemp -d)\" && rm -rf *",
                "env -u A rm -rf lib",
                "cd /work/my..dir && rm -rf build",
                "cd /work:/usr && rm -rf lib",
            ],
        );
    }

    #[test]
    fn a_project_below_a_protected_directory_is_ordinary() {
        let app = &["/opt/work/app"];
        assert_all(
            None,
            app,
            &[
                "cd /opt/work/app && rm -rf build",
                "cd /opt/work/app/sub && rm -rf *",
                "cd /opt/work/app && rm -rf ./dist",
            ],
        );
        assert_all(
            Some("deny"),
            app,
            &[
                "cd /opt/work && rm -rf app",
                "cd /opt/work/app2 && rm -rf x",
            ],
        );
        // A home or a system root that is a repository itself.
        assert_all(
            Some("deny"),
            &["/home/alice"],
            &["cd /home/alice && rm -rf *"],
        );
        assert_all(Some("deny"), &["/opt"], &["cd /opt && rm -rf x"]);
        assert_all(Some("deny"), &["/"], &["cd /usr && rm -rf lib"]);
        assert_all(Some("deny"), &["/mnt"], &["cd /mnt && rm -rf ."]);
    }

    /// A line whose `{}` is a `$(cd ../NAME && pwd)` for the directory the
    /// tests run in.
    fn climbing(line: &str) -> String {
        let here = std::env::current_dir().expect("cwd");
        let name = here.file_name().expect("name").to_string_lossy();
        line.replace("{}", &format!("$(cd ../{name} && pwd)"))
    }

    #[test]
    fn allows_an_entry_below_a_directory_found_by_climbing() {
        let here = std::env::current_dir().expect("cwd");
        let project = here.to_str().expect("UTF-8");
        for line in [
            "X=\"{}\"; rm -rf \"$X/build\"",
            "rm -rf {}/build {}/target/debug",
            "sudo rm -rf {}/build",
            "f() { X=\"{}\"; rm -rf \"$X/build\"; }; f",
            "if true; then rm -rf {}/build; fi",
            "find {}/build -delete",
            "find src -exec rm -rf {}/build +",
            "rm -rf {}/build/* {}/build/*.o",
        ] {
            assert_eq!(kind_in(&climbing(line), &[project]), None, "{line}");
        }
        for line in [
            "rm -rf {}",
            "rm -rf {}/",
            "rm -rf {}/.",
            "rm -rf {}/*",
            "rm -rf {}/b*",
            "rm -rf {}/$V",
            "rm -rf {}/build/$V",
            "rm -rf {}/build/${V}x",
            "rm -rf {}/build/`cat f`",
            "rm -rf {}/build/$(mktemp)",
            "rm -rf {}/build/@(a|b)",
            "rm -rf {}/`cat f`",
            "rm -rf {}/$(mktemp)",
            "rm -rf {}/$(cat f)",
            "rm -rf {}/..",
            "rm -rf {}/build/../..",
            "rm -rf {}build",
            "rm -rf {}/.git",
            "rm -rf {}/build/.ssh",
            "rm -rf {}/usr",
            "rm -rf {}//etc/x",
            "rm -rf {}/build ..",
            "rm -rf x{}/build",
            "rm -rf {}{}/build",
            "rm -rf {}-missing/build",
            "rm -rf $(cd ../missing-dir && pwd)/build",
            "cd /tmp; rm -rf {}/build",
            "f() { rm -rf {}/build; }; cd /tmp; f",
            "pwd() { echo /; }; rm -rf {}/build",
            "su - bob -c 'rm -rf {}/build'",
            "bash -c 'rm -rf {}/build'",
            "bash -c 'find src -exec rm -rf {}/build +'",
            "echo $(rm -rf {}/build)",
            "echo {}/build | xargs rm -rf",
        ] {
            assert_eq!(kind_in(&climbing(line), &[project]), Some("deny"), "{line}");
        }
    }

    #[test]
    fn a_directory_set_outside_the_line_keeps_climbing_denied() {
        let here = std::env::current_dir().expect("cwd");
        let command = climbing("rm -rf \"{}/build\"");
        for (tool, key, denied) in [
            ("Bash", "timeout", false),
            ("Bash", "workdir", true),
            ("Bash", "cwd", true),
            ("PowerShell", "timeout", true),
        ] {
            let input = HookInput {
                tool_name: tool.into(),
                tool_input: serde_json::json!({ "command": command, key: "x" }),
            };
            let mut facts = crate::facts::extract(&input);
            facts.workspaces = vec![here.clone()];
            let fired = DestructiveRm.evaluate(&facts, &input).is_some();
            assert_eq!(fired, denied, "{tool} {key}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn climbing_is_resolved_against_the_disk() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = canonicalize(tmp.path()).expect("canonical");
        for dir in ["app/sub", "data", "a b/sub", "b*/sub"] {
            std::fs::create_dir_all(root.join(dir)).expect("mkdir");
        }
        std::fs::write(root.join("file"), "").expect("write");
        for (link, to) in [("system", "/usr"), ("self", "app"), ("loop", ".")] {
            std::os::unix::fs::symlink(to, root.join(link)).expect("symlink");
        }
        let below = |start: &str, dir: &str, rest: &str, projects: &[&str]| {
            let projects: Vec<_> = projects.iter().map(|p| root.join(p)).collect();
            let path = format!("{CLIMBED}{dir}{CLIMBED}/{rest}");
            is_below_climbed(&path, &root.join(start), &projects)
        };
        // macOS has the temporary directory below `/var`.
        let all = &["."];
        for (dir, rest) in [
            ("..", "build"),
            ("../..", "data"),
            ("../..", "data/x"),
            ("../..", "data/*"),
            ("../..", "app/build"),
            ("../../data", "x"),
        ] {
            assert!(below("app/sub", dir, rest, all), "{dir} {rest}");
        }
        for (start, dir, rest) in [
            ("app/sub", "..", "sub"),
            ("app/sub", "../..", "app"),
            ("app/sub", "../..", "app/*"),
            ("app/sub", "../..", "self"),
            ("app/sub", "../..", "loop/app"),
            ("app/sub", "../..", "system/share"),
            ("app/sub", "../..", "system/*"),
            ("app/sub", "../../file", "x"),
            ("app/sub", "../../missing", "x"),
            ("app/sub", "../../system", "share"),
            ("a b/sub", "..", "x"),
            ("b*/sub", "..", "x"),
            ("/usr/bin", "..", "x"),
            ("/usr/bin", "../..", "opt2/../usr"),
            ("/usr", "..", "data"),
            ("/usr", "../home", "alice"),
        ] {
            assert!(!below(start, dir, rest, all), "{start} {dir} {rest}");
        }
        // The project is known by the name of a symlink to it.
        assert!(!below("data", "..", "app", &["self"]));
    }

    #[test]
    fn without_a_repository_the_starting_directory_is_the_project() {
        let here = std::env::current_dir().expect("cwd");
        let cmd = format!("cd '{}' && rm -rf build", here.display());
        assert_all(None, &[], &[&cmd, "cd src && rm -rf build"]);
    }

    #[test]
    fn home_is_abbreviated_as_a_whole_component() {
        for (path, expect) in [
            ("/h/me", "~"),
            ("/h/me/lib", "~/lib"),
            ("/h/meow", "/h/meow"),
            ("/usr", "/usr"),
        ] {
            assert_eq!(abbreviate_home(path, "/h/me"), expect);
        }
    }
}
