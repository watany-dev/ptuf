use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::config::scope::SystemEnv;
use crate::decision::{Decision, DecisionKind, Severity};
use crate::engine::WORKDIR_KEYS;
use crate::facts::output::{CLIMBED, NAME, UNKNOWN, readings};
use crate::facts::path::{
    MAX_PATH_BYTES, normalize_components, resolve_physical, resolve_with_env,
};
use crate::facts::shell::{
    Argv, Bash, FIND_HEADS, find_unfiltered_actions, is_long_prefix, long_flag_matches,
    short_flag_cluster_contains, split_find_args, unwrap_all_prefix_wrappers,
};
use crate::facts::windows_path;
use crate::facts::workdir::{self, Place, Visit, VisitedCommand, expand_cwd_references};
use crate::facts::{Facts, forward_slashes};
use crate::hook_input::HookInput;
use crate::reason;
use crate::self_paths::{fnmatch, wildcard_matches};

use super::ConfigRule;
use super::find_loss::{removes_entries, selected_trees};
use super::self_protection::JS_RUNNERS;
use super::tree_loss::{self, Loss};

pub(crate) struct DestructiveRm;

const RULE_ID: &str = "core.filesystem.destructive-rm";

// Heads are compared by basename, so absolute and relative invocation
// paths (`/bin/rm`, `/usr/local/bin/rm`, `./rm`) match without enumeration.
const RM_HEADS: &[&str] = &["rm"];

/// Roots whose whole subtree is protected.
pub(super) const SYSTEM_ROOTS: &[&str] = &[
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
pub(super) const EXACT_ROOTS: &[&str] = &[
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
const HOME_PREFIXES: &[&str] = &["$HOME", "${HOME}", "$USERPROFILE", "${USERPROFILE}"];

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
        // Most lines lose nothing, so look closer only at what might.
        let mut commands = bash.commands();
        commands.retain(|argv| may_lose_a_tree(&unwrap_all_prefix_wrappers(argv)));
        if commands.is_empty() {
            return None;
        }
        let loses = |is_protected: &dyn Fn(Loss, &str) -> bool| {
            commands
                .iter()
                .flat_map(|argv| lost_trees(&unwrap_all_prefix_wrappers(argv), is_protected))
                .map(|(loss, _)| loss)
                .next()
        };
        let lost = loses(&is_guarded)
            .and_then(|_| names_guarded(bash, facts, input))
            .or_else(|| climbs_where_text_misleads(bash).then_some(Loss::Deleted));
        let reached = if lost.is_some() {
            None
        } else {
            after_moving(facts, input)
        };
        let lost = lost.or(match reached {
            Some(Reached::Protected(how)) => Some(how),
            _ => None,
        });
        if lost == Some(Loss::Displaced) {
            let reason = reason::build(
                RULE_ID,
                "The command moves away or empties a whole system, home, or root \
                 directory. Everything that lives there would be gone from its place.",
                &[
                    "Name only the subdirectories you intend to move or sync.",
                    "Check that the source and the destination are not swapped.",
                    "Ask the user to run it themselves if the whole directory is meant.",
                ],
            );
            return Some(Decision::Deny {
                rule_id: RULE_ID.into(),
                reason,
            });
        }
        if lost == Some(Loss::Deleted) {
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
        if reached == Some(Reached::SharedRoot)
            || loses(&|_, path| may_expand_to(path, empties_exact_root)).is_some()
        {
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

/// Whether the line deletes a path with a `..` that [`fold_parents`] resolves
/// but should not, because the disk and home it looks at may not be the ones
/// the command sees: in code carried by another command (`ssh h '…'`,
/// `su - bob -c '…'`), and on a line that makes links or sets `HOME`.
fn climbs_where_text_misleads(bash: &Bash) -> bool {
    let mut commands = bash.commands();
    let misleads = commands.iter().any(|argv| {
        let argv = unwrap_all_prefix_wrappers(argv);
        let mut set = argv.env_assignments.iter();
        argv.head_basename() == "ln"
            || set.any(|var| var.key == "HOME")
            || argv
                .args
                .iter()
                .any(|arg| arg.split('=').next() == Some("HOME"))
    });
    // [`names_guarded`] has judged what is marked with [`CLIMBED`] there.
    let climbs_unjudged = |loss, path: &str| {
        loss == Loss::Deleted && may_expand_to(path, |p| !p.contains(CLIMBED) && may_climb(p))
    };
    let is_climbing: &dyn Fn(Loss, &str) -> bool =
        if misleads { &climbs } else { &climbs_unjudged };
    if !misleads {
        commands.clear();
        for argv in bash.segments.iter().flat_map(|p| &p.commands) {
            for inner in argv.inner_argv.iter().chain(&argv.subst_argv) {
                inner.collect_commands(&mut commands);
            }
        }
    }
    commands
        .iter()
        .any(|argv| !lost_trees(&unwrap_all_prefix_wrappers(argv), is_climbing).is_empty())
}

fn climbs(loss: Loss, path: &str) -> bool {
    loss == Loss::Deleted && may_expand_to(path, may_climb)
}

/// How a command loses a guarded tree that it names, wherever the shell is.
fn names_guarded(bash: &Bash, facts: &Facts, input: &HookInput) -> Option<Loss> {
    let start = settled_start(bash, input);
    let projects = projects(facts, start.as_ref());
    let spared = |path: &str| {
        let start = start.as_ref();
        start.is_some_and(|start| is_below_climbed(path, start, projects))
    };
    let mut commands = bash.segments.iter().flat_map(|pipe| &pipe.commands);
    commands.find_map(|argv| names_unspared(argv, &spared))
}

/// How `argv` or a command in it loses a guarded tree. Deleting a `spared` one
/// does not count where the shell of the line itself expands the words, as it does
/// for `find -exec` and a function. Code that a command carries may run as
/// another user or on another host, and a substitution may have moved.
fn names_unspared(argv: &Argv, spared: &dyn Fn(&str) -> bool) -> Option<Loss> {
    let within = if argv.inner_code.is_empty() {
        spared
    } else {
        &|_: &str| false
    };
    let unspared = |loss, path: &str| match loss {
        Loss::Deleted => may_expand_to(path, |p| is_destructive_literal(p) && !spared(p)),
        Loss::Displaced => is_guarded(loss, path),
    };
    let own = lost_trees(&unwrap_all_prefix_wrappers(argv), &unspared);
    let mut inner = argv.inner_argv.iter();
    let mut substituted = argv.subst_argv.iter();
    own.first()
        .map(|(loss, _)| *loss)
        .or_else(|| inner.find_map(|c| names_unspared(c, within)))
        .or_else(|| substituted.find_map(|c| names_unspared(c, &|_| false)))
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
    if below.contains("..")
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
        !holds(tree) && reached_from(&place, Loss::Deleted, &target, projects).is_none()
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

/// Whether `argv`, which an unknown command may run elsewhere, loses a tree
/// that [`DestructiveRm`] guards.
pub(super) fn deletes_protected_tree(argv: &Argv) -> bool {
    !lost_trees(&unwrap_all_prefix_wrappers(argv), &|loss, path| {
        is_guarded(loss, path) || may_expand_to(path, empties_exact_root) || climbs(loss, path)
    })
    .is_empty()
}

fn is_guarded(loss: Loss, path: &str) -> bool {
    may_expand_to(
        path,
        match loss {
            Loss::Deleted => is_destructive_literal,
            Loss::Displaced => is_whole_root,
        },
    )
}

fn may_lose_a_tree(argv: &Argv) -> bool {
    let head = &*argv.head_basename();
    is_rm_head(head)
        || FIND_HEADS.contains(&head)
        || JS_RUNNERS.contains(&head)
        || !tree_loss::lost_trees(argv).is_empty()
}

/// The trees that `argv`, a command without its prefix wrappers, loses, out
/// of those that `matter`.
fn lost_trees(argv: &Argv, matter: &dyn Fn(Loss, &str) -> bool) -> Vec<(Loss, String)> {
    let argv = tree_loss::without_package_runner(argv);
    let deleted = deleted_trees(&argv, |path| matter(Loss::Deleted, path))
        .into_iter()
        .map(|path| (Loss::Deleted, path));
    let others = tree_loss::lost_trees(&argv)
        .into_iter()
        .filter(|(loss, path)| matter(*loss, path));
    deleted.chain(others).collect()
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
/// rule, unless it selects a whole tree itself ([`selected_trees`]); one
/// after it, or one that is always true, does not. Only trees that `matter`
/// are returned, and the tests are read for those.
fn deleted_trees(argv: &Argv, matter: impl Fn(&str) -> bool) -> Vec<String> {
    let head = &*argv.head_basename();
    if is_rm_head(head) && deletes_recursively_unasked(argv) {
        let operands = argv.positional().filter(|path| matter(path));
        return operands.map(str::to_owned).collect();
    }
    if !FIND_HEADS.contains(&head) {
        return Vec::new();
    }
    let (mut starts, expression) = split_find_args(&argv.args);
    if starts.is_empty() {
        starts.push(".");
    }
    let mut targets = starts.clone();
    targets.retain(|path| matter(path));
    let deletes = !targets.is_empty()
        && find_unfiltered_actions(argv, &targets)
            .iter()
            .any(|action| removes_entries(action));
    if deletes {
        targets.into_iter().map(str::to_owned).collect()
    } else {
        selected_trees(expression, &starts, matter)
    }
}

/// Whether a command that `find` runs on a directory (`{}`) loses all that
/// is in it.
pub(super) fn removes_found_tree(command: &Argv) -> bool {
    let recursive =
        command.head_basename() == "mv" || has_recursive(&command.flags().collect::<Vec<_>>());
    recursive && removes_found_entry(command)
}

/// Whether a command that `find` runs on each entry (`{}`) loses it.
/// `shred` counts without `-u`: it overwrites the contents either way.
pub(super) fn removes_found_entry(command: &Argv) -> bool {
    match &*command.head_basename() {
        "mv" => moves_found_entry(command),
        "unlink" | "shred" => true,
        head => is_rm_head(head) && removes_unasked(command),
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

/// What a relative path of a lost tree reaches once the line has changed
/// directory, worst last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reached {
    Unknown,
    /// See [`empties_exact_root`].
    SharedRoot,
    Protected(Loss),
}

fn after_moving(facts: &Facts, input: &HookInput) -> Option<Reached> {
    let bash = facts.bash.as_ref()?;
    // Cheap checks first: most lines delete nothing.
    let deletes =
        |argv: &&Argv| !lost_trees(&unwrap_all_prefix_wrappers(argv), &|_, _| true).is_empty();
    if !bash.commands().iter().any(deletes) || !workdir::moves(bash) {
        return None;
    }
    let start = std::env::current_dir().ok();
    let projects = projects(facts, start.as_ref());
    let mut worst = None;
    workdir::walk(&input.posix_command()?, bash, start.clone(), &mut |visit| {
        if let Visit::Command(VisitedCommand { argv, places, .. }) = visit {
            let moved = places.iter().any(|place| place.moved);
            for (loss, target) in lost_trees(argv, &|_, _| moved) {
                // What `$(mktemp -d)` or `$(cat list)` prints may be absolute.
                let readings = readings(&target);
                let known = readings
                    .iter()
                    .filter(|reading| !reading.starts_with([NAME, UNKNOWN]));
                for target in known {
                    for place in places {
                        worst = worst.max(reached_from(place, loss, target, projects));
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
fn reached_from(place: &Place, loss: Loss, target: &str, projects: &[PathBuf]) -> Option<Reached> {
    // Moving or syncing somewhere unknown is too ordinary to ask about.
    let unknown = (loss == Loss::Deleted).then_some(Reached::Unknown);
    let cwd = place.cwd.as_deref().filter(|_| place.moved && !place.lost);
    let names_cwd = expand_cwd_references(target, Some(Path::new("/"))) != target;
    if !place.moved
        || (!names_cwd && target.starts_with(['/', '~', '$', '`']))
        || windows_path::native_drive(target).is_some()
    {
        return None;
    }
    // `$PWD/lib` is as unknown as `lib`.
    let Some(cwd) = cwd else {
        return unknown;
    };
    let text = shell_text(cwd);
    let expanded = expand_cwd_references(target, Some(Path::new(&text)));
    let path = if expanded == target {
        format!("{}/{target}", text.trim_end_matches('/'))
    } else {
        expanded
    };
    let home = shell_text(&resolve_with_env("~", None, &SystemEnv));
    let path = abbreviate_home(&path, &home);
    let is_protected = match loss {
        Loss::Deleted => is_protected_path,
        Loss::Displaced => is_whole_root,
    };
    // `shell_text` left out the drive, and that makes `C:/w` look like `W:`.
    let on_drive = || windows_path::GIT_BASH && is_protected(&format!("C:{path}"));
    let misread = looks_like_a_drive(&text, windows_path::GIT_BASH);
    let reached = if (!misread && is_protected(&path)) || on_drive() {
        Reached::Protected(loss)
    } else if empties_exact_root(&path) {
        Reached::SharedRoot
    } else if text.contains(['$', '`']) {
        unknown?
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

fn looks_like_a_drive(directory: &str, git_bash: bool) -> bool {
    git_bash && directory != "/" && windows_path::drive(directory).is_some()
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
    has_recursive(&argv.flags().collect::<Vec<_>>()) && removes_unasked(argv)
}

/// The `-i` in `rm -r -- -i /usr` is a file name. Only the prompt is read
/// that way: the `--` may come from a variable that is not always set.
fn removes_unasked(argv: &Argv) -> bool {
    let flags: Vec<&str> = argv.flags().collect();
    let options = argv.args.iter().take_while(|arg| *arg != "--");
    let asked: Vec<&str> = options
        .map(String::as_str)
        .filter(|arg| arg.starts_with('-'))
        .collect();
    has_force(&flags) || !has_prompt(&asked)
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
    may_climb(&normalize_rm_target(arg)) || is_protected_path(arg)
}

/// Whether a segment of `path` may be `..`, as opposed to a name with two
/// dots in it (`build..old`). Text the shell still expands may be (`$X..`).
/// `\` separates segments too, as it does on Windows.
fn may_climb(path: &str) -> bool {
    path.contains("..")
        && without_number_ranges(path)
            .split(['/', '\\'])
            .filter(|segment| segment.contains(".."))
            .any(|segment| {
                segment.contains(['$', '`', '(', ')', '{', '}', NAME, UNKNOWN, CLIMBED])
                    || wildcard_matches(segment, "..")
            })
}

/// `path` with one number in place of each `{1..3}`. The lexer keeps a brace
/// word next to what it expands to, because a long expansion is cut short.
/// Numbers alone can complete a system root or a home only in the first
/// segment (`/lib{1..999}`); other braces may hide anything.
fn without_number_ranges(path: &str) -> Cow<'_, str> {
    let is_number = |text: &str| text.parse::<i64>().is_ok();
    let mut out = String::new();
    let mut rest = path;
    while let Some((before, (range, after))) = rest
        .split_once('{')
        .and_then(|(before, tail)| Some((before, tail.split_once('}')?)))
    {
        if !range.split("..").all(is_number) {
            return Cow::Borrowed(path);
        }
        out.push_str(before);
        if out.starts_with(['/', '~', '$', '`']) && !out[1..].contains('/') {
            return Cow::Borrowed(path);
        }
        out.push('1');
        rest = after;
    }
    Cow::Owned(out + rest)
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
        // `~/.*`), empties the whole home directory. `~/foo*` and
        // `~/*/node_modules` lose only what they name.
        return rest.is_empty() || (leading_segment_has_glob(rest) && !names_something(rest));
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

/// Whether `arg` names a protected root or home itself, or everything in
/// it. `..` is resolved as text; a relative path names none.
fn is_whole_root(arg: &str) -> bool {
    let normalized = normalize_rm_target(arg);
    // A home is a child of `/home`, whoever's it is.
    let path = home_rest(&normalized).map_or_else(
        || normalized.clone(),
        |rest| format!("{}/~/{rest}", HOME_PARENTS[0]),
    );
    let Some(path) = path.strip_prefix('/') else {
        return false;
    };
    let mut segments = Vec::new();
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        if segment == ".." {
            segments.pop();
        } else {
            segments.push(segment);
        }
    }
    // What is left of `segments` below `root`.
    let below = |root: &str| {
        let names: Vec<&str> = root.split('/').skip(1).collect();
        let (top, rest) = segments.split_at_checked(names.len())?;
        top.iter()
            .zip(names)
            .all(|(pattern, name)| fnmatch(pattern, name))
            .then_some(rest)
    };
    let is_everything = |rest: &[&str]| rest.iter().all(|s| is_catch_all(s));
    is_everything(&segments)
        || SYSTEM_ROOTS
            .iter()
            .filter_map(|root| below(root))
            .any(is_everything)
        || EXACT_ROOTS
            .iter()
            .filter_map(|root| below(root))
            .any(<[&str]>::is_empty)
        || HOME_PARENTS
            .iter()
            .filter_map(|root| below(root)?.split_first())
            .any(|(_, rest)| is_everything(rest))
}

/// Variables Windows sets to a drive or a system directory, with their usual
/// values.
const WINDOWS_DIRECTORIES: &[(&str, &str)] = &[
    ("SYSTEMDRIVE", "C:"),
    ("HOMEDRIVE", "C:"),
    ("SYSTEMROOT", "C:/Windows"),
    ("WINDIR", "C:/Windows"),
    ("PROGRAMFILES", "C:/Program Files"),
];

fn expand_windows_directory(arg: &str) -> Cow<'_, str> {
    WINDOWS_DIRECTORIES
        .iter()
        .find_map(|(name, value)| {
            let rest = arg
                .strip_prefix(&format!("${name}"))
                .or_else(|| arg.strip_prefix(&format!("${{{name}}}")))?;
            (rest.is_empty() || rest.starts_with(['/', '\\'])).then(|| format!("{value}{rest}"))
        })
        .map_or(Cow::Borrowed(arg), Cow::Owned)
}

/// The POSIX directory that stands for `arg` when that is on a Windows drive.
/// `C:/` is a drive on every OS: no Unix tree has such a name, and WSL hands
/// it to Windows programs. `/c` is one only to Git Bash.
fn posix_target(arg: &str, git_bash: bool) -> Option<String> {
    let (drive, below) = if git_bash {
        windows_path::drive(arg)
    } else {
        windows_path::native_drive(arg)
    }?;
    let parts: Vec<&str> = below
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    let (first, rest) = parts.split_first().unwrap_or((&"", &[]));
    let below = parts.join("/");
    if segment_has_glob(first) {
        return Some(format!("/{below}"));
    }
    if first.eq_ignore_ascii_case("users") {
        return Some(format!("/Users/{}", rest.join("/")));
    }
    // A glob may match every entry of the directory it is in.
    let above_glob = match rest {
        [glob, ..] if segment_has_glob(glob) => first,
        _ => below.as_str(),
    };
    Some(
        windows_path::system_root(&above_glob.to_ascii_lowercase())
            .map_or_else(|| format!("{drive}:/{below}"), str::to_owned),
    )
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

/// Whether a relative path has a literal character besides `.` in some
/// segment, outside brackets. Nothing counts from the first expansion on:
/// with `X` empty, `*/$X` is `*`. Nor from a zsh operator on: `*~x` is
/// everything but `x`.
fn names_something(path: &str) -> bool {
    let known = path
        .split(['$', '`', '(', '{', '~', '^', '#', NAME, UNKNOWN])
        .next()
        .unwrap_or("");
    let mut rest = known;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '*' | '?' | '.' | '/' => {},
            '[' => match bracket_len(rest) {
                Some(len) => rest = &rest[len..],
                None => return false,
            },
            _ => return true,
        }
    }
    false
}

const WHOLE_ALPHABETS: &[&str] = &["a-z", "A-Z", "[:alnum:]", "[:alpha:]", "[:lower:]"];

/// Whether a path segment is a glob with no literal character but `.`.
/// A bracket expression counts as literal unless it is negated or holds a
/// whole alphabet: `[Bb]*` and `[0-9]*` name something, `[!.]*` and
/// `[a-z]*` do not.
pub(super) fn is_catch_all(segment: &str) -> bool {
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
/// `/etc`), fold `..` where [`fold_parents`] can, and trim a trailing `/`
/// before comparing rm targets.
pub(super) fn normalize_rm_target(arg: &str) -> String {
    let arg = expand_windows_directory(arg);
    let arg = posix_target(&arg, windows_path::GIT_BASH)
        .unwrap_or_else(|| windows_path::forward_slashes(&arg).into_owned());
    let absolute = arg.starts_with('/');
    let segments: Vec<&str> = arg
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let joined = fold_parents(&arg, &segments).unwrap_or(segments).join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        // `.` / `./` stays the current directory.
        arg.chars().take(1).collect()
    } else if joined.starts_with('~') && !arg.starts_with('~') {
        // `./~` is a file, not the home.
        format!("./{joined}")
    } else {
        joined
    }
}

/// A missing directory is no link; one that cannot be looked at may be.
fn may_be_link(path: &str) -> bool {
    match resolve_with_env(path, None, &SystemEnv).symlink_metadata() {
        Ok(found) => found.is_symlink(),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// The `segments` of `arg` with every `..` resolved as text: `~/p/../q` is
/// `~/q`. `None` if that may not be what the kernel does, because the text
/// does not say which directory is left: the path is relative or climbs out
/// of its start, something in it is still to be expanded, or the directory
/// is a link, whose parent is elsewhere.
fn fold_parents<'a>(arg: &str, segments: &[&'a str]) -> Option<Vec<&'a str>> {
    let first = *segments.first()?;
    // Git Bash has its own root, where this process cannot look.
    let start = if arg.starts_with('/') && !cfg!(windows) {
        0
    } else if arg.starts_with(first) && (first == "~" || HOME_PREFIXES.contains(&first)) {
        1
    } else {
        return None;
    };
    if !segments.contains(&"..") || arg.len() >= MAX_PATH_BYTES {
        return None;
    }
    let root = if start == 0 { "/" } else { "" };
    let mut kept = Vec::new();
    let mut is_literal = true;
    for (i, segment) in segments.iter().enumerate() {
        if *segment != ".." {
            is_literal &= i < start
                || !segment.contains([
                    '*', '?', '[', '$', '`', '(', '{', '\\', NAME, UNKNOWN, CLIMBED,
                ]);
            kept.push(*segment);
            continue;
        }
        let left = format!("{root}{}", kept.join("/"));
        if kept.len() <= start || !is_literal || may_be_link(&left) {
            return None;
        }
        kept.pop();
    }
    Some(kept)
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
            "find /usr ! -links 1 -o -delete",
            "find /usr ! \\( -links 1 \\) -o -delete",
            "find /usr ! -perm 644 -o -delete",
            "find /usr ! -name '[a-z]*' -o -delete",
            "find /usr ! -path '/usr/[a-z]*' -o -delete",
            "find /usr ! -links 1 -o -exec true \\; -delete",
            "find /usr ! \\( ! -type f -links 1 \\) -o -delete",
            "find /usr -mtime +9 -o -exec false \\; -o -delete",
            "find /usr \\( -mtime +9 -o -exec false \\; \\) -o -delete",
        ] {
            assert_deny(cmd);
        }
        // What follows `-o` never runs when the left side is always true.
        for cmd in [
            "find /usr -name '*' -o -delete",
            "find /usr -prune -o -exec rm -rf {} +",
            "find /usr -type f -o -true -o -delete",
            // These delete only what the test names.
            "find /usr ! -name x -o -delete",
            "find /usr ! -name '*.log' -o -delete",
            "find /usr ! -path '/usr/[a-z]*/x' -o -delete",
            "find /usr ! -empty -o -delete",
            "find /usr ! \\( -name x -links 1 \\) -o -delete",
            "find /usr ! \\( ! -true \\) -o -delete",
            "find /usr ! \\( ! -mtime +9 \\) -delete",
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
        assert!(deletes("rm -rf /srv/current/../shared"));
        assert!(!deletes("mv ../x ."));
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
    fn a_parent_segment_is_read_where_the_text_says_what_it_leaves() {
        for cmd in [
            "rm -rf ~/p/../q",
            "rm -rf $HOME/p/../q",
            "rm -rf ${HOME}/a/b/../../q",
            "find ~/p/../q -delete",
        ] {
            assert_allow(cmd);
        }
        #[cfg(not(windows))]
        assert_allow("rm -rf /nonexistent/foo/../etc/passwd");
        for cmd in [
            // The home, a root, or something above the start.
            "rm -rf ~/p/..",
            "rm -rf ~/p/../*",
            "rm -rf ~/..",
            "rm -rf ~/p/../../al/x",
            "rm -rf /nonexistent/../etc",
            "rm -rf /nonexistent/../../nonexistent",
            "rm -rf /home/al/p/..",
            // Left from a directory that is not known.
            "rm -rf ./safe/../etc",
            "rm -rf ..",
            "rm -rf ~al/p/../q",
            "rm -rf ~/*/../q",
            "rm -rf ~/p*/x/../q",
            "rm -rf ~/$X/../q",
            "rm -rf ~/`x`/../q",
            "rm -rf '..\\..\\x'",
            "rm -rf '~/p\\q/../../x'",
            // The link is not on disk yet.
            "ln -s /usr/lib ~/p; rm -rf ~/p/../share",
            "sudo ln -s /usr/lib ~/p && rimraf ~/p/../share",
            // Another home or another disk.
            "export HOME=/x; rm -rf ~/p/../share",
            "HOME=/x; rm -rf ~/p/../share",
            "read HOME; rm -rf ~/p/../share",
            "su - bob -c 'rm -rf ~/p/../share'",
            "bash -c 'rm -rf ~/p/../share'",
            "rm -rf ./~/p/../share",
            "rm -rf ./$HOME/p/../share",
        ] {
            assert_deny(cmd);
        }
        assert_ask("rm -rf /mnt/x/../*");
        assert_allow("ln -s a b; rm -rf build..old");
        assert_allow("bash -c 'rm -rf build..old ~/p'");
        assert_allow("ln -s a b; mv ../x .");
        // Longer than any path the kernel takes: not worth resolving.
        let slashes = "/".repeat(MAX_PATH_BYTES - "~p/../q".len());
        assert_deny(&format!("rm -rf ~{slashes}p/../q"));
        assert_allow(&format!("rm -rf ~{}p/../q", &slashes[1..]));
    }

    #[test]
    fn two_dots_in_a_name_are_no_parent_segment() {
        for cmd in [
            "rm -rf build..old",
            "rm -rf build/v1..v2",
            "rm -rf ..cache ...",
            "rm -rf v1..*",
            "rm -rf $DIR/build..old",
            "rm -rf build/{1..3}",
            "rm -rf v{1..3}.{08..10..2}",
            "rm -rf /tmp/run{1..3}",
            "rm -rf $DIR/v{-1..3}",
        ] {
            assert_allow(cmd);
        }
        for cmd in [
            "rm -rf build..old/../x",
            // May become `..` or a system root once expanded.
            "rm -rf $X../etc",
            "rm -rf ..`x`/etc",
            "rm -rf ..*/etc",
            "rm -rf ${X:-../..}/etc",
            "rm -rf $(cd ..; pwd)",
            "rm -rf /lib{1..999}",
            "rm -rf $X{1..3}",
            "rm -rf ~{1..3}/x",
            "rm -rf x/{1..3}/{a..c}",
            "rm -rf x/{a,..}/etc",
        ] {
            assert_deny(cmd);
        }
    }

    #[cfg(unix)]
    #[test]
    fn what_cannot_be_looked_at_may_be_a_link() {
        let file = tempfile::NamedTempFile::new().expect("file");
        let path = file.path().display();
        assert!(!may_be_link(&format!("{path}")));
        assert!(!may_be_link(&format!("{path}.missing")));
        // Not a directory: an error other than a missing file.
        assert!(may_be_link(&format!("{path}/x")));
    }

    /// The same comparison as `formal/tla/RmParent.tla`, on a real disk.
    #[cfg(unix)]
    #[test]
    fn folds_parents_like_the_kernel() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("root");
        for dir in ["a/a", "a/b", "b/b", "c"] {
            std::fs::create_dir_all(root.join(dir)).expect("dir");
        }
        symlink(root.join("a/b"), root.join("l")).expect("link");
        symlink("../c", root.join("a/l")).expect("link");
        symlink(root.join("a"), root.join("c/a")).expect("link");
        let names = ["a", "b", "l", "c", ".."];
        let (mut folded, mut kept) = (0, 0);
        let mut paths = vec![String::new()];
        for _ in 0..5 {
            paths = paths
                .iter()
                .flat_map(|path| names.map(|name| format!("{path}/{name}")))
                .collect();
            for path in &paths {
                let path = format!("{}{path}", root.display());
                let Ok(real) = std::fs::canonicalize(&path) else {
                    continue;
                };
                let text = normalize_rm_target(&path);
                if text.contains("..") {
                    kept += 1;
                    continue;
                }
                folded += usize::from(path.contains(".."));
                let text = std::fs::canonicalize(&text).expect("still there");
                assert_eq!(text, real, "{path}");
            }
        }
        assert!(folded > 100 && kept > 100, "{folded} folded, {kept} kept");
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
        for cmd in [
            "rm -rf ~/?*",
            "rm -rf ~/????",
            "rm -rf ~/[a-z]*",
            "rm -rf ~/[0-9]*",
            "rm -rf ~/.[!.]*",
            "rm -rf ~/*/",
            "rm -rf ~/*/*",
            "rm -rf ~/*/.*",
            "rm -rf ~al/*",
            "rm -rf ~/*[",
            // `*` if the expansion is empty.
            "rm -rf ~/$X*",
            "rm -rf ~/*$X",
            "rm -rf ~/*/$X",
            "rm -rf ~/*/`x`",
            "rm -rf ~/{a,b}*",
            // zsh: everything but `x`.
            "rm -rf ~/*~x",
            "rm -rf ~/^x*",
            "find ~/* -delete",
        ] {
            assert_deny(cmd);
        }
        for cmd in [
            "rm -rf ~/foo*",
            "rm -rf ~/foo-$X*",
            "rm -rf ~/.foo*",
            "rm -rf ~/*.log",
            "rm -rf ~/[Ff]oo*",
            "rm -rf ~/*/node_modules",
            "rm -rf ~/*/foo/*",
            "rm -rf $HOME/foo*",
            "rm -rf ~al/foo*",
            "cd ~ && rm -rf foo*",
            "find ~/foo* -delete",
        ] {
            assert_allow(cmd);
        }
        assert_deny("rm -rf /home/*/node_modules");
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
    fn denies_windows_drives_and_their_system_directories() {
        for target in [
            "C:/",
            "C:",
            "c:/*",
            "C:/W*",
            r"'C:\'",
            "C:/Windows",
            "'D:/Program Files'",
            "C:/Users",
            "C:/Users/me/",
            r"'C:\Users\*'",
            r"'\\?\C:\'",
            "C:/Users/me/.*",
            "C:/Users/me/[a-z]*",
            "C:/Windows/*32",
            "$SYSTEMDRIVE/",
            r#""${HOMEDRIVE}\\""#,
            "$WINDIR",
            "$USERPROFILE",
            r#""$USERPROFILE\*""#,
            r#""${USERPROFILE}""#,
        ] {
            assert_deny(&format!("rm -rf {target}"));
        }
        assert_deny("find C:/ -delete");
        for target in [
            "C:/work/app/build",
            "C:/Users/me/work",
            r"'C:\work\*'",
            "C:/Windows/Temp/x",
            "$USERPROFILE/work/build",
            "c/Windows",
            "C:/work/[a-z]*",
            "C:/Users/me/foo*",
            "$SYSTEMDRIVE/work",
            "$SYSTEMDRIVER/",
        ] {
            assert_allow(&format!("rm -rf {target}"));
        }
    }

    #[test]
    fn slash_letter_is_a_drive_only_in_git_bash() {
        for (target, want) in [
            ("/c", "/"),
            ("/c/", "/"),
            ("/c/*", "/*"),
            ("/c/Users/me", "/Users/me"),
            ("/proc/cygdrive/c", "/"),
            ("/c/./Windows/", "/usr"),
            ("/c/work/build", "C:/work/build"),
            ("/proc/cygdrive/d/work", "D:/work"),
        ] {
            assert_eq!(
                posix_target(target, true).as_deref(),
                Some(want),
                "{target}"
            );
            assert_eq!(posix_target(target, false), None, "{target}");
        }
        assert_eq!(evaluate_for(&bash("rm -rf /c")).is_some(), cfg!(windows));
    }

    #[test]
    fn a_drive_path_does_not_depend_on_the_directory() {
        assert_allow("cd $X && rm -rf C:/work/build");
    }

    #[test]
    fn a_directory_moved_to_is_on_a_drive_only_in_git_bash() {
        assert!(looks_like_a_drive("/w", true));
        assert!(!looks_like_a_drive("/w", false));
        assert!(!looks_like_a_drive("/", true));
        assert!(!looks_like_a_drive("/etc", true));
        assert_eq!(
            evaluate_for(&bash("cd / && rm -rf Windows")).is_some(),
            cfg!(windows)
        );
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
    fn a_word_after_two_dashes_is_a_file_name() {
        assert_allow("rm -- -r /usr");
        assert_allow("rm -f -- -r /usr");
        for cmd in [
            "rm -r -- /usr",
            "rm -r -- -i /usr",
            "sudo rm -r -- -i /usr",
            "find / -exec rm -- -i {} \\;",
            "echo /usr | xargs rm -r --",
            "echo -r /usr | xargs rm --",
            // The variable may be empty.
            "[ -n \"$c\" ] && X=--; rm $X -r /usr",
        ] {
            assert_deny(cmd);
        }
    }

    #[test]
    fn a_quoted_tilde_is_a_file_name() {
        for cmd in [
            "rm -rf '~'",
            "rm -rf \"~\"",
            r"rm -rf \~",
            "rm -rf ./~",
            "/bin/rm -rf -- '~'",
            "bash -c \"rm -rf '~'\"",
        ] {
            assert_allow(cmd);
        }
        for cmd in [
            "rm -rf ~",
            "rm -rf ~\\\n",
            "rm -rf ~\r\n",
            "rm -rf '~' ~",
            "eval rm -rf '~'",
            "X='~'; eval rm -rf $X",
            "cd /usr && rm -rf '~'",
        ] {
            assert_deny(cmd);
        }
        let input = HookInput {
            tool_name: "PowerShell".into(),
            tool_input: serde_json::json!({ "command": "rm -r -fo '~'" }),
        };
        let facts = crate::facts::extract(&input);
        assert!(DestructiveRm.evaluate(&facts, &input).is_some());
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
            "rm -rf {}/build/../x",
            "rm -rf /x{}/../y",
            "ln -s /usr x; rm -rf {}/build",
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
