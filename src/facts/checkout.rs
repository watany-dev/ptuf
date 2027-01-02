//! Which branch a git command on a Bash line runs on.
//!
//! `cd`, `git switch` and `git checkout` earlier on the line change the
//! answer, as do `git -C DIR` / `--git-dir DIR`. [`protected_branch_for`]
//! walks the line in order and keeps every state the shell may be in: a
//! command after `;` also runs when the switch before it failed, one after
//! `&&` does not. What cannot be read (`cd "$X"`, `git switch "$B"`) is
//! taken to change nothing, so a protected branch stays protected.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::config::repo;
use crate::config::scope::EnvLookup;
use crate::facts::git;
use crate::facts::path::{canonicalize, normalize_components, resolve_with_env};
use crate::facts::project::{git_dir_of, is_protected, read_branch, read_git_file};
use crate::facts::shell::{
    Argv, Budget, EXPANSION_BYTES, Group, Link, Pipeline, is_long_prefix, parse_script,
    unwrap_all_prefix_wrappers,
};

/// The protected branch that a command matching `wanted` may run on, if
/// any. `start` is the directory the shell starts in.
pub(crate) fn protected_branch_for(
    command: &str,
    start: Option<&Path>,
    patterns: &[String],
    env: &dyn EnvLookup,
    wanted: fn(&Argv) -> bool,
) -> Option<String> {
    let mut walker = Walker {
        patterns,
        env,
        wanted,
        seen: 0,
        found: None,
        git_dirs: HashMap::new(),
        on_disk: HashMap::new(),
        refs: HashMap::new(),
    };
    let start = State {
        dirs: Dirs {
            now: start.map(Path::to_path_buf).into_iter().collect(),
            ..Dirs::default()
        },
        ..State::default()
    };
    let expansion = std::cell::Cell::new(EXPANSION_BYTES);
    walker.script(command, start, Budget::new(&expansion));
    walker.found
}

/// What the repository at one git directory has checked out.
#[derive(Debug, Clone, Default)]
struct Head {
    /// The protected branch it may be on.
    protected: Option<String>,
    /// The same for the branch `git switch -` returns to.
    previous: Option<String>,
}

/// The directories the shell may be in, and may go back to.
#[derive(Debug, Clone, Default)]
struct Dirs {
    now: BTreeSet<PathBuf>,
    /// Where `cd -` leads.
    previous: BTreeSet<PathBuf>,
    /// Where `popd` leads, the next one last.
    stack: Vec<BTreeSet<PathBuf>>,
    /// How many `popd` are sure to succeed.
    sure: usize,
}

/// `pushd` levels that are remembered; each copy of a state copies them.
const STACK_MAX: usize = 16;

/// Every state the shell may be in at one point of the line.
#[derive(Debug, Clone, Default)]
struct State {
    dirs: Dirs,
    /// Repositories the line has switched, by git directory. Any other one
    /// is as on disk.
    heads: BTreeMap<PathBuf, Head>,
}

/// The states after a command, by its exit status.
struct Exit {
    success: State,
    /// Also holds the states in which a `&&` chain or the body of an `if`
    /// was left half-way or skipped. `None` if the command cannot fail.
    failure: Option<State>,
}

/// What `git switch` / `git checkout` does to HEAD.
#[derive(Debug, PartialEq, Eq)]
enum Move<'a> {
    /// Nothing, or nothing that can be read.
    Stay,
    Detach,
    Previous,
    Branch(&'a str),
    /// `git checkout X` restores the file `X` unless it names a branch.
    BranchOrFile(&'a str),
    /// Gives the current branch this name, or HEAD another branch.
    Rename(&'a str),
    /// HEAD may become anything.
    Unread,
}

impl Dirs {
    fn merge(&mut self, other: &Self) {
        self.now.extend(other.now.iter().cloned());
        self.previous.extend(other.previous.iter().cloned());
        // Line the two up at the next `popd`.
        let missing = other.stack.len().saturating_sub(self.stack.len());
        self.stack
            .splice(0..0, std::iter::repeat_n(BTreeSet::new(), missing));
        for (into, other) in self.stack.iter_mut().rev().zip(other.stack.iter().rev()) {
            into.extend(other.iter().cloned());
        }
        self.sure = self.sure.min(other.sure);
    }
}

/// An open group.
struct Frame {
    group: Group,
    /// Where the shell was before it.
    dirs: Dirs,
    /// [`Exit::failure`] before it, which the commands inside never see.
    failure: Option<State>,
    /// For `a || { … }`, the states in which `a` succeeded.
    skipped: Option<State>,
}

struct Walker<'a> {
    patterns: &'a [String],
    env: &'a dyn EnvLookup,
    wanted: fn(&Argv) -> bool,
    /// How many wanted commands were judged.
    seen: usize,
    found: Option<String>,
    /// Caches, so that a long line does not repeat the same reads.
    git_dirs: HashMap<PathBuf, Option<PathBuf>>,
    on_disk: HashMap<PathBuf, Head>,
    refs: HashMap<PathBuf, HashSet<String>>,
}

impl Walker<'_> {
    fn script(&mut self, code: &str, start: State, budget: Budget<'_>) -> Exit {
        let mut now = Exit {
            success: start,
            failure: None,
        };
        let mut frames: Vec<Frame> = Vec::new();
        for (flow, readings) in parse_script(code, budget) {
            if flow.link != Link::AndThen
                && let Some(failure) = now.failure.take()
            {
                self.merge(&mut now.success, &failure);
            }
            let mut skipped = (flow.link == Link::OrElse).then(|| now.success.clone());
            for group in flow.opens {
                frames.push(Frame {
                    group,
                    dirs: now.success.dirs.clone(),
                    failure: now.failure.take(),
                    skipped: skipped.take(),
                });
            }
            let before = flow.optional.then(|| now.success.clone());
            let mut after = None;
            for pipe in &readings {
                let exit = self.pipeline(pipe, now.success.clone(), budget);
                self.merge_into(&mut after, Some(exit.success));
                self.merge_into(&mut now.failure, exit.failure);
            }
            now.success = after.unwrap_or(now.success);
            self.merge_into(&mut now.failure, before);
            // `a || b && c` runs `c` without `b` when `a` succeeds.
            if let Some(skipped) = skipped {
                self.merge(&mut now.success, &skipped);
            }
            for group in flow.closes {
                let Some(frame) = frames.pop_if(|frame| frame.group == group) else {
                    continue;
                };
                if group == Group::Subshell {
                    for state in std::iter::once(&mut now.success).chain(&mut now.failure) {
                        state.dirs.clone_from(&frame.dirs);
                    }
                }
                self.merge_into(&mut now.failure, frame.failure);
                if let Some(skipped) = frame.skipped {
                    self.merge(&mut now.success, &skipped);
                }
            }
            if flow.background
                && let Some(failure) = now.failure.take()
            {
                self.merge(&mut now.success, &failure);
            }
        }
        for frame in frames {
            self.merge_into(&mut now.failure, frame.failure);
            self.merge_into(&mut now.failure, frame.skipped);
        }
        now
    }

    fn pipeline(&mut self, pipe: &Pipeline, mut state: State, budget: Budget<'_>) -> Exit {
        // `echo 'ref: refs/heads/main' > .git/HEAD`
        let edits_head = pipe
            .redirects
            .iter()
            .any(|r| r.target == "HEAD" || names_head_file(&r.target));
        if edits_head {
            self.back_to_disk(&mut state);
        }
        if let [only] = pipe.commands.as_slice() {
            return self.command(only, state, budget);
        }
        // Stages run side by side, and the last one decides the status.
        for stage in &pipe.commands {
            self.command_in_any_case(stage, &mut state, budget);
        }
        Exit {
            failure: Some(state.clone()),
            success: state,
        }
    }

    /// Run `argv` where neither its status nor its order is known.
    fn command_in_any_case(&mut self, argv: &Argv, state: &mut State, budget: Budget<'_>) {
        let exit = self.command(argv, state.clone(), budget);
        self.merge(state, &exit.success);
        if let Some(failure) = exit.failure {
            self.merge(state, &failure);
        }
    }

    /// `state` for a command whose prefix wrappers enter `dirs`.
    fn moved(&self, state: &State, dirs: &[&str]) -> State {
        let mut state = state.clone();
        if !dirs.is_empty() {
            state.dirs.now = std::mem::take(&mut state.dirs.now)
                .into_iter()
                .map(|dir| self.enter_all(dirs, Some(dir.clone())).0.unwrap_or(dir))
                .collect();
        }
        state
    }

    /// Run commands found inside another one, in a child process that first
    /// enters `dirs`: it keeps its `cd` to itself.
    fn children(&mut self, argvs: &[Argv], dirs: &[&str], state: &mut State, budget: Budget<'_>) {
        if argvs.is_empty() {
            return;
        }
        let mut child = self.moved(state, dirs);
        for argv in argvs {
            self.command_in_any_case(argv, &mut child, budget);
        }
        state.heads = child.heads;
    }

    fn command(&mut self, argv: &Argv, mut state: State, budget: Budget<'_>) -> Exit {
        self.children(&argv.subst_argv, &[], &mut state, budget);
        let inner = unwrap_all_prefix_wrappers(argv);
        let moved = wrapper_dirs(argv, &inner);
        let Some(deeper) = budget.deeper().filter(|_| !argv.inner_code.is_empty()) else {
            self.children(&argv.inner_argv, &moved, &mut state, budget);
            return self.simple_command(argv, &inner, state);
        };
        let seen = self.seen;
        let mut exit = Exit {
            success: self.moved(&state, &moved),
            failure: None,
        };
        for code in &argv.inner_code {
            let mut after = self.script(code, exit.success, deeper);
            // `eval` and `source` run in this shell, `bash -c` in a child.
            if !matches!(inner.head_basename(), "eval" | "source" | ".") {
                for after in std::iter::once(&mut after.success).chain(&mut after.failure) {
                    after.dirs.clone_from(&state.dirs);
                }
            }
            exit.success = after.success;
            self.merge_into(&mut exit.failure, after.failure);
        }
        // The code is kept as written, without the variables of this shell
        // (`H=--hard; bash -c "git reset $H"`); `inner_argv` has them.
        if self.seen - seen < self.count_wanted(&argv.inner_argv) {
            self.children(&argv.inner_argv, &moved, &mut state, budget);
            self.merge(&mut exit.success, &state);
        }
        let own = self.simple_command(argv, &inner, exit.success);
        self.merge_into(&mut exit.failure, own.failure);
        Exit {
            success: own.success,
            failure: exit.failure,
        }
    }

    fn count_wanted(&self, argvs: &[Argv]) -> usize {
        let mut all = Vec::new();
        for argv in argvs {
            argv.collect_commands(&mut all);
        }
        all.into_iter().filter(|argv| (self.wanted)(argv)).count()
    }

    /// Run `argv`, which is `whole` without its prefix wrappers, leaving
    /// nested commands aside.
    fn simple_command(&mut self, whole: &Argv, argv: &Argv, state: State) -> Exit {
        // `env cd X` and the like move a child process only.
        let in_shell = ["cd", "pushd", "popd", "command", "builtin"];
        if matches!(argv.head_basename(), "cd" | "pushd" | "popd")
            && in_shell.contains(&whole.head_basename())
        {
            return self.change_dir(argv, state);
        }
        let moved = wrapper_dirs(whole, argv);
        if (self.wanted)(argv) {
            self.seen += 1;
            for (git_dir, _) in self.git_dirs_for(argv, &moved, &state).0 {
                let protected = self.head(&state, &git_dir).protected;
                self.found = self.found.take().or(protected);
            }
        }
        Exit {
            success: self
                .switch(argv, &moved, &state)
                .unwrap_or_else(|| state.clone()),
            failure: Some(state),
        }
    }

    /// `cd` / `pushd` / `popd`. One that cannot be followed may fail, and
    /// changes nothing.
    fn change_dir(&self, argv: &Argv, state: State) -> Exit {
        let old = &state.dirs;
        let head = argv.head_basename();
        let rotates = |a: &String| {
            a.strip_prefix(['+', '-'])
                .is_some_and(|n| n.parse::<u32>().is_ok())
        };
        let operands: Vec<&str> = argv.positional().filter(|a| *a != "--").collect();
        let target = operands.first().copied();
        let mut dirs = old.clone();
        let mut sure = true;
        match target {
            // `pushd +1`, `popd -0`: anywhere on the stack.
            _ if head != "cd" && argv.args.iter().any(rotates) => {
                sure = false;
                dirs.now.extend(old.stack.iter().flatten().cloned());
                dirs.sure = 0;
            },
            _ if head == "popd" => {
                sure = old.sure > 0;
                dirs.now = dirs.stack.pop().unwrap_or_default();
                dirs.sure = old.sure.saturating_sub(1);
            },
            None if head == "pushd" => {
                sure = old.sure > 0;
                if let Some(top) = dirs.stack.last_mut() {
                    std::mem::swap(top, &mut dirs.now);
                }
            },
            // `cd ''` stays.
            None if argv.args.iter().any(String::is_empty) => {},
            _ => {
                let raw = target.unwrap_or("~");
                let mut enter = |dir: Option<&PathBuf>| {
                    // The shell drops `link/..` without following `link`.
                    let next =
                        normalize_components(&resolve_with_env(raw, dir.map(|d| &**d), self.env));
                    let exists = next.is_absolute() && next.is_dir();
                    sure &= exists;
                    if exists { Some(next) } else { dir.cloned() }
                };
                dirs.now = if target == Some("-") {
                    old.previous.clone()
                } else if old.now.is_empty() {
                    enter(None).into_iter().collect()
                } else {
                    old.now.iter().filter_map(|dir| enter(Some(dir))).collect()
                };
                if head == "pushd" {
                    dirs.stack.push(old.now.clone());
                    dirs.sure += 1;
                    if dirs.stack.len() > STACK_MAX {
                        // The last `popd` may lead to either.
                        let dropped = dirs.stack.remove(0);
                        dirs.stack[0].extend(dropped);
                        dirs.sure = dirs.sure.min(STACK_MAX);
                    }
                }
            },
        }
        // `cd A B` is an error in bash.
        sure &= operands.len() <= 1;
        dirs.previous.clone_from(&old.now);
        if head != "cd" && argv.args.iter().any(|a| a == "-n") {
            // Only the stack changes: `pushd -n X` puts `X` on it.
            if let (Some(top), "pushd") = (dirs.stack.last_mut(), head) {
                top.clone_from(&dirs.now);
            }
            dirs.now.clone_from(&old.now);
            dirs.previous.clone_from(&old.previous);
        }
        if dirs.now.is_empty() {
            return Exit {
                success: state.clone(),
                failure: Some(state),
            };
        }
        Exit {
            failure: (!sure).then(|| state.clone()),
            success: State { dirs, ..state },
        }
    }

    /// The directory after entering each of `changes` in turn, and whether
    /// all of them could be followed.
    fn enter_all(&self, changes: &[&str], mut dir: Option<PathBuf>) -> (Option<PathBuf>, bool) {
        let mut followed = true;
        for change in changes {
            let next = resolve_with_env(change, dir.as_deref(), self.env);
            if next.is_absolute() && next.is_dir() {
                dir = Some(next);
            } else {
                followed = false;
            }
        }
        (dir, followed)
    }

    /// The git directories `argv` may work on when its prefix wrappers enter
    /// `moved`, each with whether the way there could be followed, and
    /// whether every way could.
    fn git_dirs_for(
        &mut self,
        argv: &Argv,
        moved: &[&str],
        state: &State,
    ) -> (BTreeMap<PathBuf, bool>, bool) {
        let (changes, git_dir) = git::directory_options(argv, "--git-dir");
        let changes = [moved, &changes].concat();
        let starts: Vec<Option<&PathBuf>> = if state.dirs.now.is_empty() {
            vec![None]
        } else {
            state.dirs.now.iter().map(Some).collect()
        };
        let mut places = Vec::new();
        for start in starts {
            let (dir, all) = self.enter_all(&changes, start.cloned());
            let named = git_dir
                .map(|raw| resolve_with_env(raw, dir.as_deref(), self.env))
                .filter(|path| path.is_absolute())
                .and_then(|path| git_dir_of(&path));
            let followed = all && (named.is_some() || git_dir.is_none());
            places.push((named, dir, followed));
        }
        let all = places.iter().all(|(.., followed)| *followed);
        let mut git_dirs = BTreeMap::new();
        for (named, dir, followed) in places {
            if let Some(found) = named.or_else(|| self.git_dir_around(&dir?)) {
                *git_dirs.entry(found).or_default() |= followed;
            }
        }
        (git_dirs, all)
    }

    fn git_dir_around(&mut self, dir: &Path) -> Option<PathBuf> {
        if let Some(known) = self.git_dirs.get(dir) {
            return known.clone();
        }
        let found = canonicalize(dir)
            .ok()
            .and_then(|dir| repo::checkout(&dir))
            .and_then(|root| git_dir_of(&root.join(".git")));
        self.git_dirs.insert(dir.to_path_buf(), found.clone());
        found
    }

    fn head(&mut self, state: &State, git_dir: &Path) -> Head {
        if let Some(head) = state.heads.get(git_dir) {
            return head.clone();
        }
        let patterns = self.patterns;
        self.on_disk
            .entry(git_dir.to_path_buf())
            .or_insert_with(|| Head {
                protected: read_branch(git_dir).filter(|b| is_protected(b, patterns)),
                previous: previous_branch(git_dir).filter(|b| is_protected(b, patterns)),
            })
            .clone()
    }

    /// The state after a `git switch` / `git checkout` that succeeded, or
    /// `None` when `argv` moves no HEAD.
    fn switch(&mut self, argv: &Argv, moved: &[&str], state: &State) -> Option<State> {
        let target = read_move(argv);
        match target {
            Move::Stay if !matches!(git::subcommand(argv), Some((_, "switch" | "checkout"))) => {
                return None;
            },
            Move::Unread => {
                let mut after = state.clone();
                self.back_to_disk(&mut after);
                return Some(after);
            },
            _ => {},
        }
        let (git_dirs, followed) = self.git_dirs_for(argv, moved, state);
        let certain = followed && git_dirs.len() == 1;
        let mut after = state.clone();
        for git_dir in git_dirs
            .into_iter()
            .filter_map(|(dir, known)| known.then_some(dir))
        {
            let old = self.head(state, &git_dir);
            let on = |branch: &str| is_protected(branch, self.patterns).then(|| branch.to_owned());
            // `git checkout v1` and `git switch "$B"` may have left the
            // branch, and then `git switch -` returns to it.
            let unknown = Head {
                protected: old.protected.clone(),
                previous: old.previous.clone().or_else(|| old.protected.clone()),
            };
            let to = |protected| Head {
                protected,
                previous: old.protected.clone(),
            };
            let mut new = match target {
                Move::Stay | Move::Unread => unknown,
                Move::Detach => to(None),
                Move::Previous => to(old.previous.clone()),
                Move::Branch(name) => to(on(name)),
                Move::BranchOrFile(name) => match on(name) {
                    None if !self.has_branch(&git_dir, name) => unknown,
                    protected => to(protected),
                },
                Move::Rename(name) => Head {
                    protected: on(name).or_else(|| old.protected.clone()),
                    previous: old.previous.clone(),
                },
            };
            if !certain {
                new = either(new, &old);
            }
            after.heads.insert(git_dir, new);
        }
        Some(after)
    }

    /// Add what is on disk to every repository the line has switched: HEAD
    /// may be anything now, and that is what a single command is judged by.
    fn back_to_disk(&mut self, state: &mut State) {
        let disk = State::default();
        for (git_dir, head) in &mut state.heads {
            *head = either(std::mem::take(head), &self.head(&disk, git_dir));
        }
    }

    /// Whether `git checkout NAME` finds a local branch, or a remote one to
    /// create it from.
    fn has_branch(&mut self, git_dir: &Path, name: &str) -> bool {
        // As a path, `..` could lead out of `refs/`.
        if name.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return false;
        }
        // A linked worktree keeps its refs in the main repository.
        let common = read_git_file(&git_dir.join("commondir"))
            .map_or_else(|| git_dir.to_path_buf(), |dir| git_dir.join(dir.trim()));
        let refs = common.join("refs");
        if refs.join("heads").join(name).is_file() {
            return true;
        }
        let remotes = std::fs::read_dir(refs.join("remotes"));
        if remotes
            .into_iter()
            .flatten()
            .flatten()
            .any(|remote| remote.path().join(name).is_file())
        {
            return true;
        }
        self.refs
            .entry(common)
            .or_insert_with_key(|common| packed_branches(common))
            .contains(name)
    }

    /// Widen `into` to cover `other` too.
    fn merge(&mut self, into: &mut State, other: &State) {
        let git_dirs: BTreeSet<&PathBuf> = into.heads.keys().chain(other.heads.keys()).collect();
        into.heads = git_dirs
            .into_iter()
            .map(|dir| {
                let head = either(self.head(into, dir), &self.head(other, dir));
                (dir.clone(), head)
            })
            .collect();
        into.dirs.merge(&other.dirs);
    }

    fn merge_into(&mut self, into: &mut Option<State>, other: Option<State>) {
        match (into.as_mut(), other) {
            (Some(into), Some(other)) => self.merge(into, &other),
            (None, other) => *into = other,
            (Some(_), None) => {},
        }
    }
}

/// The directories that the prefix wrappers of `whole` enter before they run
/// `inner`: `env -C DIR`, `sudo -D DIR`, `--chdir DIR`.
fn wrapper_dirs<'a>(whole: &'a Argv, inner: &Argv) -> Vec<&'a str> {
    let skipped = whole.args.len().saturating_sub(inner.args.len());
    let mut words = whole.args[..skipped].iter().map(String::as_str);
    let mut dirs = Vec::new();
    while let Some(word) = words.next() {
        let attached = if let Some(long) = word.strip_prefix("--") {
            let (name, value) = long.split_once('=').unwrap_or((long, ""));
            (name.len() > 2 && is_long_prefix(name, "chdir")).then_some(value)
        } else {
            word.strip_prefix('-')
                .and_then(|cluster| cluster.split_once(['C', 'D']))
                .map(|(_, value)| value)
        };
        match attached {
            Some("") => dirs.extend(words.next()),
            Some(value) => dirs.push(value),
            None => {},
        }
    }
    dirs
}

fn either(a: Head, b: &Head) -> Head {
    Head {
        protected: a.protected.or_else(|| b.protected.clone()),
        previous: a.previous.or_else(|| b.previous.clone()),
    }
}

/// The branch checked out before the current one, from the reflog.
fn previous_branch(git_dir: &Path) -> Option<String> {
    read_git_file(&git_dir.join("logs").join("HEAD"))?
        .lines()
        .rev()
        .find_map(|line| line.split_once("\tcheckout: moving from "))
        .and_then(|(_, moved)| Some(moved.split_once(" to ")?.0.to_owned()))
}

/// Local branch names, and remote ones without the remote, in `packed-refs`.
fn packed_branches(common_dir: &Path) -> HashSet<String> {
    let packed = read_git_file(&common_dir.join("packed-refs")).unwrap_or_default();
    packed
        .lines()
        .filter_map(|line| {
            let name = line.split_once(" refs/")?.1;
            name.strip_prefix("heads/")
                .or_else(|| Some(name.strip_prefix("remotes/")?.split_once('/')?.1))
        })
        .map(str::to_owned)
        .collect()
}

/// Whether `word` names the file git keeps the current branch in.
fn names_head_file(word: &str) -> bool {
    word.ends_with("/HEAD")
}

/// Read the other git commands that move HEAD.
fn read_head_edit<'a>(sub: &str, args: &'a [String]) -> Move<'a> {
    let operands: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.is_empty() && !a.starts_with('-'))
        .collect();
    let has = |short: &[char], long: &str| {
        args.iter().any(|a| {
            a.strip_prefix("--").map_or_else(
                || a.starts_with('-') && a.contains(short),
                |name| is_long_prefix(name, long),
            )
        })
    };
    let target = match (sub, operands.as_slice()) {
        ("symbolic-ref", ["HEAD", target]) => target,
        ("branch", [.., name]) if has(&['m', 'M'], "move") => name,
        // `git rebase UPSTREAM BRANCH` switches to BRANCH first.
        ("rebase", [_, .., name]) => name,
        ("bisect", ["reset", ..]) => return Move::Unread,
        _ => return Move::Stay,
    };
    if git::is_unexpanded(target) {
        return Move::Unread;
    }
    Move::Rename(
        target
            .trim_start_matches("refs/")
            .trim_start_matches("heads/"),
    )
}

/// Read a command that may move HEAD.
fn read_move(argv: &Argv) -> Move<'_> {
    let (index, sub) = match git::subcommand(argv) {
        Some((index, sub @ ("switch" | "checkout"))) => (index, sub),
        Some((index, sub)) => return read_head_edit(sub, &argv.args[index + 1..]),
        // `cp x .git/HEAD`
        None if argv.args.iter().any(|a| names_head_file(a)) => return Move::Unread,
        None => return Move::Stay,
    };
    let checkout = sub == "checkout";
    let mut words = argv.args[index + 1..]
        .iter()
        .map(String::as_str)
        .filter(|a| !a.is_empty());
    let mut operands = Vec::new();
    let (mut detach, mut track) = (false, false);
    while let Some(word) = words.next() {
        if word == "--" {
            // `git checkout [TREE] -- PATH` moves nothing.
            if checkout && words.next().is_some() {
                return Move::Stay;
            }
        } else if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let is = |full: &str| is_long_prefix(name, full);
            // `--force` is an option of its own, not short for the last one.
            if is("orphan") || !checkout && name != "force" && (is("create") || is("force-create"))
            {
                return value.or_else(|| words.next()).map_or(Move::Stay, branch);
            }
            if is("conflict") && value.is_none() {
                words.next();
            }
            if checkout
                && ["patch", "ours", "theirs", "pathspec-from-file"]
                    .into_iter()
                    .any(is)
            {
                return Move::Stay;
            }
            detach |= is("detach");
            track |= is("track");
        } else if let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (at, flag) in cluster.char_indices() {
                match flag {
                    'b' | 'B' if checkout => {},
                    'c' | 'C' if !checkout => {},
                    'p' | '2' | '3' if checkout => return Move::Stay,
                    'd' => {
                        detach = true;
                        continue;
                    },
                    't' => {
                        // Anything behind it is its value (`-tdirect`).
                        track = true;
                        break;
                    },
                    _ => continue,
                }
                let attached = &cluster[at + flag.len_utf8()..];
                let name = Some(attached).filter(|a| !a.is_empty());
                return name.or_else(|| words.next()).map_or(Move::Stay, branch);
            }
        } else {
            operands.push(word);
        }
    }
    match operands.as_slice() {
        _ if detach => Move::Detach,
        ["-" | "@{-1}"] => Move::Previous,
        // `git switch --track origin/main` creates `main`.
        [remote] if track => remote
            .trim_start_matches("refs/")
            .trim_start_matches("remotes/")
            .split_once('/')
            .map_or(Move::Stay, |(_, name)| branch(name)),
        [name] if !checkout => branch(name),
        [name] => Move::BranchOrFile(name),
        // Two operands of `git checkout` are a tree and a path.
        _ => Move::Stay,
    }
}

fn branch(name: &str) -> Move<'_> {
    if git::is_unexpanded(name) || name.starts_with("@{") {
        Move::Stay
    } else {
        Move::Branch(name)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::config::scope::MapEnv;

    /// `main/` is on `main`, `feat/` on `feat`, `wt/` is a worktree of
    /// `feat/` on `main`, and `plain/` is no repository. Every repository
    /// knows the branches `main`, `feat` and, packed, `old`.
    fn repos() -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let write = |file: &str, text: &str| {
            let file = dir.path().join(file);
            std::fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
            std::fs::write(file, text).expect("write");
        };
        for (repo, other) in [("main", "feat"), ("feat", "main")] {
            write(
                &format!("{repo}/.git/HEAD"),
                &format!("ref: refs/heads/{repo}\n"),
            );
            write(
                &format!("{repo}/.git/logs/HEAD"),
                &format!(
                    "0 1 A <a@x> 1 +0000\tcheckout: moving from {other} to {repo}\n\
                     1 2 A <a@x> 1 +0000\tcommit: x\n"
                ),
            );
            write(&format!("{repo}/.git/refs/heads/main"), "1\n");
            write(&format!("{repo}/.git/refs/heads/feat"), "1\n");
            write(&format!("{repo}/.git/refs/remotes/origin/far"), "1\n");
            write(
                &format!("{repo}/.git/packed-refs"),
                "# pack-refs\n1 refs/heads/old\n1 refs/remotes/origin/a/b\n1 refs/tags/v1\n",
            );
            write(&format!("{repo}/sub/file"), "");
        }
        write("feat/.git/worktrees/wt/HEAD", "ref: refs/heads/main\n");
        write("feat/.git/worktrees/wt/commondir", "../..\n");
        write("wt/.git", "gitdir: ../feat/.git/worktrees/wt\n");
        write("plain/file", "");
        // git passes over a `.git` that is no repository.
        write("main/.git/objects/x", "");
        write("main/fake/.git/x", "");
        dir
    }

    fn wanted(argv: &Argv) -> bool {
        crate::rules::git::is_protected_branch_destructive(argv)
    }

    fn judge(dir: &Path, start: &str, command: &str) -> Option<String> {
        let home = dir.join("main");
        let env = MapEnv::new(&[("HOME", home.to_str().expect("utf-8"))]);
        let start = (!start.is_empty()).then(|| dir.join(start));
        let patterns = ["main".to_owned(), "release/*".to_owned()];
        protected_branch_for(command, start.as_deref(), &patterns, &env, wanted)
    }

    fn assert_protected(start: &str, commands: &[&str]) {
        let dir = repos();
        for command in commands {
            let found = judge(dir.path(), start, command);
            assert_eq!(found.as_deref(), Some("main"), "{start}: {command}");
        }
    }

    fn assert_free(start: &str, commands: &[&str]) {
        let dir = repos();
        for command in commands {
            assert_eq!(
                judge(dir.path(), start, command),
                None,
                "{start}: {command}"
            );
        }
    }

    #[test]
    fn pushd_remembers_only_so_many_directories() {
        let after = |pushes: usize| {
            let stacks = "pushd ../feat; ".repeat(pushes) + &"popd; ".repeat(pushes);
            format!("cd ../main; {stacks}git reset --hard")
        };
        assert_protected("feat", &[&after(STACK_MAX), &after(STACK_MAX + 1)]);
        // One `popd` short of `../main`.
        let stacks = "pushd ../feat; ".repeat(STACK_MAX) + &"popd; ".repeat(STACK_MAX - 1);
        assert_free("feat", &[&format!("cd ../main; {stacks}git reset --hard")]);
    }

    #[test]
    fn a_line_that_stays_reads_the_branch_on_disk() {
        for start in ["main", "main/sub", "wt"] {
            assert_protected(start, &["git reset --hard", "sudo git branch -D x"]);
        }
        for start in ["feat", "feat/sub", "plain", ""] {
            assert_free(start, &["git reset --hard"]);
        }
        assert_free("main", &["git status", "echo git reset --hard"]);
    }

    #[test]
    fn switching_to_a_protected_branch_counts() {
        assert_protected(
            "feat",
            &[
                "git switch main && git reset --hard",
                "git checkout main; git branch -D x",
                "git switch -q main\ngit stash clear",
                "git switch main -- && git reset --hard",
                "git checkout main -- && git reset --hard",
                "git checkout -B main origin/main && git reset --hard",
                "git checkout -fBmain && git reset --hard",
                "git switch -C main && git reset --hard",
                "git switch --force-create=main && git reset --hard",
                "git switch --force main && git reset --hard",
                "git switch --orphan main && git reset --hard",
                "git switch --track origin/main && git reset --hard",
                "git checkout -t origin/main && git reset --hard",
                "git switch --conflict merge main && git reset --hard",
                "git switch - && git reset --hard",
                "git checkout @{-1} && git reset --hard",
                "git switch main | tail -1 && git reset --hard",
                "git switch main && git switch x; git reset --hard",
                "git fetch || git switch main && git reset --hard",
                "if x; then git switch main; else git switch old; fi; git reset --hard",
                "(git switch main) && git reset --hard",
                "bash -c 'git switch main' && git reset --hard",
                "bash -c 'git switch main && git reset --hard'",
                "eval 'git switch main' && git reset --hard",
                "echo $(git switch main) && git reset --hard",
                "sudo git switch main && git reset --hard",
                "git -C ../feat switch main && git reset --hard",
            ],
        );
        assert_free(
            "feat",
            &[
                "git reset --hard && git switch main",
                "git switch old && git reset --hard",
                "git checkout main -- file && git reset --hard",
                "git checkout main file && git reset --hard",
                "git checkout -p main && git reset --hard",
                "git switch --detach main && git reset --hard",
                "git switch -d main && git reset --hard",
                "git switch -c x main && git reset --hard",
                "git switch main && git switch - && git reset --hard",
                "git switch \"$B\" && git reset --hard",
                "git -C ../main switch main && git reset --hard",
                "git switch && git reset --hard",
            ],
        );
    }

    #[test]
    fn leaving_a_protected_branch_counts_once_it_is_certain() {
        assert_free(
            "main",
            &[
                "git switch feature && git reset --hard",
                "git switch -c x && git fetch && git reset --hard origin/x",
                "git switch -cx && git reset --hard",
                "git switch --create x && git reset --hard",
                "git checkout -b x && git reset --hard",
                "git checkout --orphan x && git reset --hard",
                "git checkout --detach && git reset --hard",
                "git checkout feat && git reset --hard",
                "git checkout old && git reset --hard",
                "git checkout far && git reset --hard",
                "git checkout a/b && git reset --hard",
                "git switch - && git reset --hard",
                "git log; git switch - && git reset --hard",
                "git switch --track origin/x && git reset --hard",
                "git switch -t origin/x && git reset --hard",
                "git switch x && git reset --hard | tail",
                "git switch x &&\n  git reset --hard",
                "git switch x && (git reset --hard)",
                "git switch x && (git fetch; git reset --hard)",
                "(git switch x && git reset --hard)",
                "bash -c 'git switch x' && git reset --hard",
                "bash -c 'git switch x && git reset --hard'",
                "eval 'git switch x' && git reset --hard",
            ],
        );
        assert_protected(
            "main",
            &[
                // The switch may have failed.
                "git switch x; git reset --hard",
                "git switch x\ngit reset --hard",
                "git switch x || git reset --hard",
                "git switch x && git fetch || git reset --hard",
                "git switch x && git fetch; git reset --hard",
                "git switch x | tail && git reset --hard",
                "! git switch x && git reset --hard",
                "! git switch x || git reset --hard",
                "! git fetch || git switch x && git reset --hard",
                "if ! git switch x && y; then git reset --hard; fi",
                "git fetch || git switch x && git reset --hard",
                "(git switch x; git fetch) && git reset --hard",
                "bash -c 'git switch x; true' && git reset --hard",
                // These restore files, or cannot be read.
                "git checkout . && git reset --hard",
                "git checkout file && git reset --hard",
                "git checkout v1 && git reset --hard",
                "git checkout ../../HEAD && git reset --hard",
                "git checkout feat -- file && git reset --hard",
                "git checkout -- feat && git reset --hard",
                "git checkout feat file && git reset --hard",
                "git checkout --ours feat && git reset --hard",
                "git checkout -2 feat && git reset --hard",
                "git switch \"$B\" && git reset --hard",
                "git checkout \"$B\" && git reset --hard",
                "git switch -c \"$B\" && git reset --hard",
                "git switch x --track && git reset --hard",
                "git switch -c && git reset --hard",
                "git switch @{-2} && git reset --hard",
                "git switch x && git switch main && git reset --hard",
                "git switch x && git switch - && git reset --hard",
            ],
        );
    }

    #[test]
    fn head_can_change_without_a_switch() {
        assert_protected(
            "main",
            &[
                "git switch feat && git symbolic-ref HEAD refs/heads/main && git reset --hard",
                "git switch feat && git symbolic-ref HEAD \"$R\" && git reset --hard",
                "git switch feat && git branch -M main && git reset --hard",
                "git switch feat && git branch --move x main && git reset --hard",
                "git switch feat && git branch -m \"$B\" && git reset --hard",
                "git switch feat && git rebase feat main && git reset --hard",
                "git switch feat && git bisect reset && git reset --hard",
                "git switch feat && echo 'ref: refs/heads/main' > .git/HEAD && git reset --hard",
                "git switch feat && cd .git && echo x > HEAD && cd .. && git reset --hard",
                "git switch feat && echo x | tee .git/HEAD && git reset --hard",
                "git switch feat && cp x .git/HEAD && git reset --hard",
                // `git switch -` returns to what may have been left.
                "git checkout heads/main && git checkout - && git reset --hard",
                "git checkout v1 && git switch - && git reset --hard",
                "git switch \"$B\" && git switch - && git reset --hard",
                // Only `git switch` has `-c`.
                "git checkout -c x && git reset --hard",
            ],
        );
        assert_protected(
            "feat",
            &[
                "git symbolic-ref HEAD refs/heads/main && git reset --hard",
                "git symbolic-ref -q HEAD refs/heads/main && git reset --hard",
                "git branch -M main && git reset --hard",
                // Only `git checkout` has `-b` and `-p`.
                "git switch -bx main && git reset --hard",
                "git switch -p main && git reset --hard",
            ],
        );
        assert_free(
            "main",
            &[
                "git switch feat && git symbolic-ref HEAD && git reset --hard",
                "git switch feat && git symbolic-ref HEAD refs/heads/x && git reset --hard",
                "git switch feat && git branch -m x && git reset --hard",
                "git switch feat && git branch main && git reset --hard",
                "git switch feat && git branch -f main && git reset --hard",
                "git switch feat && git rebase main && git reset --hard",
                "git switch feat && git bisect start && git reset --hard",
                "git switch feat && echo x > out && git reset --hard",
                "git switch feat && cp a b && git reset --hard",
                "git switch feat && git diff main HEAD && git reset --hard",
            ],
        );
    }

    #[test]
    fn directories_select_the_repository() {
        assert_protected(
            "feat",
            &[
                "git -C ../main reset --hard",
                "git -C .. -C main reset --hard",
                "git -C ../main/sub -C '' reset --hard",
                "git --git-dir ../main/.git reset --hard",
                "git --git-dir=../main/.git reset --hard",
                "git -C ../main --git-dir=.git reset --hard",
                "git --git-dir=../wt/.git reset --hard",
                "git -C ../wt reset --hard",
                "cd ../main && git reset --hard",
                "cd -- ../main; git reset --hard",
                "cd ~ && git reset --hard",
                "cd && git reset --hard",
                "cd .. && cd main && git reset --hard",
                "pushd ../main && git reset --hard",
                "cd ../main && cd ../feat && cd - && git reset --hard",
                "cd ../main; pushd -; popd; git reset --hard",
                "cd ../main; pushd -; pushd; git reset --hard",
                "cd ../main && git switch x; git reset --hard",
                "cd ../main && git switch x && cd ../wt && git reset --hard",
                "test -d x || cd ../main && git reset --hard",
                "cd ../main | cat; git reset --hard",
                "(cd ../main && git reset --hard)",
                "bash -c 'cd ../main && git reset --hard'",
                "echo $(cd ../main && git reset --hard)",
                "git -C ../main switch x; git -C ../main reset --hard",
                "H=--hard; cd ../main && bash -c \"git reset $H\"",
                // `popd` and `pushd` fail if the first `pushd` was skipped.
                "x && pushd ../feat; cd ../main; popd; git reset --hard",
                "x && pushd ../feat; cd ../main; pushd; git reset --hard",
                "git reset --hard; H=--hard; cd ../main && bash -c \"git reset $H\"",
                "find . -exec git -C ../main reset --hard ';'",
                "for d in ../plain ../main; do git -C $d reset --hard; done",
                "for d in ../main ../plain; do cd $d && git reset --hard; done",
                "env -C ../main git reset --hard",
                "env -C ../main git -c alias.r='reset --hard' r",
                "git config alias.r 'reset --hard'; cd ../main && git r",
                "git config alias.s 'switch main'; git s; git reset --hard",
                "env -iC../main A=1 git reset --hard",
                "sudo -D ../main git reset --hard",
                "sudo --chdir=../main git reset --hard",
                "env --chdir ../main bash -c 'git reset --hard'",
                "pushd -n ../main && popd && git reset --hard",
                "command cd ../main && git reset --hard",
                "source <(echo 'cd ../main') && git reset --hard",
                "echo 'cd ../main' > x.sh; . ./x.sh && git reset --hard",
            ],
        );
        assert_free(
            "feat",
            &[
                "cd ../plain && git reset --hard",
                "(cd ../main && git log); git reset --hard",
                "(cd ../main && git log) && git reset --hard",
                "bash -c 'cd ../main' && git reset --hard",
                "bash <(echo 'cd ../main') && git reset --hard",
                "echo $(cd ../main && git log) && git reset --hard",
                "cd ../main && cd - && git reset --hard",
                "pushd ../main && git pull && popd && git reset --hard",
                "pushd ../main; pushd; git reset --hard",
                "pushd ../main; pushd ../wt; popd; popd; git reset --hard",
                "pushd ../plain; cd ../main; popd; git reset --hard",
                "cd '' && git reset --hard",
                "cd ../main && pushd - && git reset --hard",
                // `--chdir` or `--chroot`.
                "sudo --ch ../main git reset --hard",
                "cd \"$X\" && git reset --hard",
                "git -C \"$X\" reset --hard",
                "git -C missing switch main; git reset --hard",
            ],
        );
        assert_free(
            "main",
            &[
                "cd ../feat; git reset --hard",
                "cd ../feat\ngit reset --hard",
                "if x; then cd ../feat && git reset --hard; fi",
                "git -C ../feat reset --hard",
                "git --git-dir=../feat/.git reset --hard",
                "git -C ../main switch x && git reset --hard",
            ],
        );
        assert_protected(
            "main",
            &[
                "cd \"$X\" && git reset --hard",
                "cd missing && git reset --hard",
                "cd '' && git reset --hard",
                "git -C \"$X\" reset --hard",
                "git --git-dir=\"$X\" reset --hard",
                "git -C ../feat switch x && git reset --hard",
                "git -C \"$X\" switch x && git reset --hard",
                "git --git-dir=\"$X\" switch x && git reset --hard",
                "x && cd ../feat; git switch x && cd ../main && git reset --hard",
                "(cd ../feat) && git reset --hard",
                // The `cd` may have been skipped, or may fail.
                "x && cd ../feat; git reset --hard",
                "cd \"$X\" && cd ../feat; git reset --hard",
                "if x; then cd ../feat; fi; git reset --hard",
                "if x; then cd ../feat; fi && git reset --hard",
                "if x; then y; else if z; then cd ../feat; fi; fi; git reset --hard",
                "for x in a; do cd ../feat; done; git reset --hard",
                "case x in a) cd ../feat;; esac; git reset --hard",
                "f() { cd ../feat; }; git reset --hard",
                "function f { cd ../feat; }; git reset --hard",
                "popd; git reset --hard",
                "cd ../feat extra; git reset --hard",
                "pushd -n ../feat && git reset --hard",
                "pushd ../main && pushd ../feat && popd -n && cd - && git reset --hard",
                "pushd ../feat && pushd +1 && git reset --hard",
                "cd ../feat & git reset --hard",
                "cd ../main/fake && git reset --hard",
                "cd .. | cat; git -C ../feat switch main; cd ../feat && git reset --hard",
                "eval 'cd ../feat &' && git reset --hard",
                "(cd ../feat & git log && git reset --hard)",
                "{ x; cd ../feat; } & git reset --hard",
                "env cd ../feat; git reset --hard",
                "for b in main x; do git switch $b; done; git reset --hard",
                "env -C ../feat git switch x && git reset --hard",
                "git -c alias.r='reset --hard' r",
                "env -C ../feat bash -c 'git switch x' && git reset --hard",
                "x && { y; cd ../feat; }; git reset --hard",
                "x || { y; cd ../feat; } && git reset --hard",
                "x || (y; git switch z) && git reset --hard",
                "bash -c 'x || { y; git switch z' ; git reset --hard",
                "(case x in a) git -C ../main reset --hard;; esac)",
                "(cd ../main; case x in a) git reset --hard;; esac)",
                "cd ../feat && cd ../main && popd && git reset --hard",
                "x && pushd ../feat; pushd ../feat; popd; popd; git reset --hard",
                "(cd ../feat; git log); git reset --hard",
                "eval 'cd ../feat'; cd - && git reset --hard",
            ],
        );
        assert_free(
            "main",
            &[
                "eval 'cd ../feat'; git reset --hard",
                "cd ../feat && git reset --hard &",
            ],
        );
    }

    #[test]
    fn an_absolute_directory_works_without_a_start() {
        let dir = repos();
        let root = dir.path().display().to_string().replace('\\', "/");
        for (repo, want) in [("main", Some("main")), ("feat", None)] {
            for command in [
                format!("cd {root}/{repo} && git reset --hard"),
                format!("git -C {root}/{repo} reset --hard"),
            ] {
                assert_eq!(
                    judge(dir.path(), "", &command).as_deref(),
                    want,
                    "{command}"
                );
            }
        }
        assert_eq!(judge(dir.path(), "", "cd main && git reset --hard"), None);
    }

    /// Long lines must not repeat the file reads or copy the line's history.
    #[test]
    fn a_long_line_is_walked_in_linear_time() {
        let dir = repos();
        let line = "git checkout old || cd ../main; (git switch x);".repeat(5_000);
        let start = std::time::Instant::now();
        assert!(judge(dir.path(), "feat", &format!("{line} git reset --hard")).is_some());
        assert!(start.elapsed() < std::time::Duration::from_secs(20));
    }
}
