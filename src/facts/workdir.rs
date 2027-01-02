//! The directories each command of a line may run in.
//!
//! `cd /usr && rm -rf lib` deletes `/usr/lib`, so a rule that judges a
//! relative path needs the directory the shell is in by then. [`walk`]
//! reads the line in shell order and hands every command to its visitor
//! together with the places it may run in. There can be several:
//! `cd a || cd b` ends in either.

use std::borrow::Cow;
use std::cell::Cell;
use std::path::{Path, PathBuf};

use super::shell::{
    Argv, Bash, Budget, EXPANSION_BYTES, ExpansionBudget, Limits, Pipeline, Redirect, Token,
    parse_inner_code, parse_pipeline, propagate_assignments, tokenize, unwrap_with_dirs,
};
use crate::config::scope::SystemEnv;
use crate::facts::path::{
    MAX_PATH_BYTES, normalize_components, resolve_physical, resolve_with_env,
};

/// A directory a command may run in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// The directory, or the last known one if [`Self::lost`].
    pub(crate) cwd: Option<PathBuf>,
    /// Set once the shell moved to a directory that cannot be read from
    /// the line (`cd "$X"`).
    pub(crate) lost: bool,
    /// Whether the line itself moved here.
    pub(crate) moved: bool,
    /// Where `cd -` and `popd` return to.
    old: Option<PathBuf>,
}

/// What [`walk`] finds, in the order the shell reads it.
pub(crate) enum Visit<'a> {
    /// A command without its prefix wrappers. Text that `xargs -I` fills in
    /// is replaced by [`UNREAD`].
    Command { argv: &'a Argv, places: &'a [Place] },
    Redirect {
        redirect: &'a Redirect,
        places: &'a [Place],
        placeholders: &'a [String],
    },
}

/// Stands for text `xargs -I X` puts in place of `X`. A real argument
/// cannot hold a NUL.
pub(crate) const UNREAD: char = '\0';

/// Places followed at once, and directory changes followed in one line.
/// Beyond either, the shell counts as lost: each costs a look at the disk,
/// and `cd a; cd a; …` would grow a path without end.
const MAX_PLACES: usize = 8;
const MAX_MOVES: usize = 64;

const MOVERS: &[&str] = &["cd", "pushd", "popd"];

/// Visit every command and redirect of `command`, including the shell code
/// commands carry (`bash -c '…'`, `$(…)`), which runs in a child shell
/// starting from the directory its command is in. `bash` is `command` as
/// [`super::shell::parse`] reads it.
pub(crate) fn walk(
    command: &str,
    bash: &Bash,
    start: Option<PathBuf>,
    visit: &mut dyn FnMut(Visit<'_>),
) {
    let expansion = Cell::new(EXPANSION_BYTES);
    let start = vec![Place {
        cwd: start,
        lost: false,
        moved: false,
        old: None,
    }];
    let mut walker = Walker {
        visit,
        moves_left: MAX_MOVES,
        skip: false,
    };
    let at = Context {
        places: &start,
        placeholders: &[],
        budget: Budget::new(&expansion),
    };
    if moves(bash) {
        walker.code(command, || Cow::Borrowed(bash), at);
    } else {
        walker.script(&Script::linear(&bash.segments), at);
    }
}

/// Whether any command of the line runs in a directory other than the one
/// the line starts in.
pub(crate) fn moves(bash: &Bash) -> bool {
    bash.commands().into_iter().any(|argv| {
        let (argv, dirs) = unwrap_with_dirs(argv);
        !dirs.is_empty() || MOVERS.contains(&argv.head_basename())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Subshell,
    Brace,
    /// The body of a function, which may run later or never.
    Function,
    If,
    While,
    Until,
    /// `for` and `select`.
    For,
    Case,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Run the next pipeline of [`Script::runs`].
    Run,
    And,
    Or,
    Semi,
    Background,
    /// A `|` with a group on either side.
    Pipe,
    Not,
    Open(Group),
    Close,
    /// `then` / `do`
    Then,
    /// `else` / `elif` / the next `case` pattern
    Else,
}

/// A command line with its control flow.
struct Script<'a> {
    steps: Vec<Step>,
    runs: Cow<'a, [Pipeline]>,
    /// Substitution bodies in the words of each run.
    bodies: Vec<Vec<String>>,
    /// Visit only what the commands run, not the commands themselves.
    only_inner: bool,
}

impl<'a> Script<'a> {
    /// The pipelines one after another, without any control flow.
    fn linear(segments: &'a [Pipeline]) -> Self {
        Script {
            steps: [Step::Run, Step::Semi].repeat(segments.len()),
            runs: Cow::Borrowed(segments),
            bodies: Vec::new(),
            only_inner: false,
        }
    }

    fn parse(code: &str, budget: Budget<'_>) -> Self {
        let vars = ExpansionBudget::for_command(code);
        let limits = Limits {
            budget: Budget::new(budget.expansion),
            vars: &vars,
        };
        let mut builder = Builder::default();
        for token in tokenize(code).tokens {
            builder.push(token);
        }
        builder.flush();
        let bodies = builder
            .runs
            .iter()
            .map(|tokens| {
                tokens
                    .iter()
                    .filter_map(|token| match token {
                        Token::Word { subst_bodies, .. } => Some(subst_bodies.iter().cloned()),
                        _ => None,
                    })
                    .flatten()
                    .collect()
            })
            .collect();
        let mut runs: Vec<Pipeline> = builder
            .runs
            .into_iter()
            .map(|tokens| parse_pipeline(tokens, limits))
            .collect();
        propagate_assignments(&mut runs, limits);
        Script {
            steps: builder.steps,
            runs: Cow::Owned(runs),
            bodies,
            only_inner: false,
        }
    }
}

/// Cuts tokens into pipelines of simple commands and the [`Step`]s between
/// them.
#[derive(Default)]
struct Builder {
    steps: Vec<Step>,
    runs: Vec<Vec<Token>>,
    current: Vec<Token>,
    groups: Vec<Group>,
    /// The next group is the body of a function.
    function: bool,
    /// The next word is the name after `function`.
    names_function: bool,
}

impl Builder {
    fn flush(&mut self) {
        if !self.current.is_empty() {
            self.steps.push(Step::Run);
            self.runs.push(std::mem::take(&mut self.current));
        }
    }

    fn step(&mut self, step: Step) {
        self.flush();
        self.steps.push(step);
    }

    fn open(&mut self, group: Group) {
        // `echo x | (cat)`
        if matches!(self.current.last(), Some(Token::Pipe)) {
            self.current.pop();
            self.step(Step::Pipe);
        }
        self.groups.push(group);
        let group = if std::mem::take(&mut self.function) {
            Group::Function
        } else {
            group
        };
        self.step(Step::Open(group));
    }

    fn close(&mut self, closes: &[Group]) {
        if self.groups.last().is_some_and(|g| closes.contains(g)) {
            self.groups.pop();
            self.step(Step::Close);
        }
    }

    fn push(&mut self, token: Token) {
        match token {
            Token::And => self.step(Step::And),
            Token::Or => self.step(Step::Or),
            Token::Semi => self.step(Step::Semi),
            Token::Background => self.step(Step::Background),
            Token::Pipe if self.current.is_empty() => self.step(Step::Pipe),
            Token::GroupOpen if self.at_case_pattern() => {},
            Token::GroupOpen => self.open(Group::Subshell),
            Token::GroupClose if self.groups.last() == Some(&Group::Case) => self.step(Step::Else),
            Token::GroupClose => {
                self.flush();
                // `f ()` opens and closes nothing.
                if self.steps.last() == Some(&Step::Open(Group::Subshell)) {
                    self.steps.pop();
                    self.groups.pop();
                    self.function = true;
                } else {
                    self.close(&[Group::Subshell]);
                }
            },
            Token::Word {
                text: None,
                ref subst_bodies,
            } if subst_bodies.is_empty() => {},
            Token::Word {
                text: Some(ref text),
                ..
            } if matches!(self.current.last(), None | Some(Token::Pipe)) => {
                if std::mem::take(&mut self.names_function) {
                    self.function = true;
                } else if !self.keyword(&text.clone()) {
                    self.current.push(token);
                }
            },
            other => self.current.push(other),
        }
    }

    /// Whether a `(` here only decorates a pattern: `case x in (a) …;; (b)`.
    fn at_case_pattern(&self) -> bool {
        let ends = |step: Option<&Step>| matches!(step, Some(Step::Semi | Step::Background));
        let mut last = self.steps.iter().rev();
        self.groups.last() == Some(&Group::Case)
            && match self.current.first() {
                Some(Token::Word { text, .. }) => text.as_deref() == Some("case"),
                Some(_) => false,
                // `;;`, `;&` or `;;&`
                None => ends(last.next()) && ends(last.next()),
            }
    }

    /// Read `word` at the start of a command. `false` if it belongs to the
    /// command itself.
    fn keyword(&mut self, word: &str) -> bool {
        match word {
            "{" => self.open(Group::Brace),
            "if" => self.open(Group::If),
            "while" => self.open(Group::While),
            "until" => self.open(Group::Until),
            "for" | "select" => {
                self.open(Group::For);
                return false;
            },
            "case" => {
                self.open(Group::Case);
                return false;
            },
            "then" | "do" => self.step(Step::Then),
            "else" | "elif" => self.step(Step::Else),
            "}" => self.close(&[Group::Brace]),
            "fi" => self.close(&[Group::If]),
            "done" => self.close(&[Group::While, Group::Until, Group::For]),
            "esac" => self.close(&[Group::Case]),
            "!" => self.step(Step::Not),
            "function" => self.names_function = true,
            _ => return false,
        }
        true
    }
}

/// Places without duplicates.
type Places = Vec<Place>;

fn merge(into: &mut Places, from: &[Place]) {
    for place in from {
        if into.contains(place) {
            continue;
        }
        if into.len() < MAX_PLACES {
            into.push(place.clone());
        } else if let Some(last) = into.last_mut() {
            last.lost = true;
        }
    }
}

fn union(a: &[Place], b: &[Place]) -> Places {
    let mut out = a.to_vec();
    merge(&mut out, b);
    out
}

/// Where the shell may be after a command, by its exit status.
struct Outcome {
    ok: Places,
    fail: Places,
}

/// A list of commands being read: the line itself or an open group.
struct Level {
    group: Group,
    /// Where the group starts.
    entry: Places,
    /// Where the next command runs.
    run: Places,
    /// Where the pipeline / the `&&` list the next command is in started.
    pipeline_from: Places,
    list_from: Places,
    /// After the last command, including the cases that skipped it.
    ok: Places,
    fail: Places,
    /// What skips the next command of an `&&` / `||` list.
    skip: Outcome,
    piped: bool,
    negated: bool,
    /// No command since the last operator.
    fresh: bool,
    /// The branches of an `if` / `case` read so far.
    branches: Outcome,
    /// Where the next branch starts, or the body is passed over.
    otherwise: Places,
}

const fn nowhere() -> Outcome {
    Outcome {
        ok: Vec::new(),
        fail: Vec::new(),
    }
}

impl Level {
    fn new(group: Group, entry: Places) -> Self {
        Self {
            group,
            run: entry.clone(),
            pipeline_from: entry.clone(),
            list_from: entry.clone(),
            ok: entry.clone(),
            fail: entry.clone(),
            skip: nowhere(),
            piped: false,
            negated: false,
            fresh: true,
            branches: nowhere(),
            otherwise: Vec::new(),
            entry,
        }
    }

    /// Start the next pipeline of an `&&` / `||` list.
    fn next_pipeline(&mut self, run: Places, skip: Outcome) {
        self.pipeline_from.clone_from(&run);
        self.run = run;
        self.skip = skip;
        self.piped = false;
        self.fresh = true;
    }

    fn next_list(&mut self, run: Places) {
        self.list_from.clone_from(&run);
        self.next_pipeline(run, nowhere());
    }

    /// Record how the command just read ends.
    fn finish(&mut self, outcome: Outcome) {
        let Outcome { mut ok, mut fail } = outcome;
        if std::mem::take(&mut self.negated) {
            std::mem::swap(&mut ok, &mut fail);
        }
        if self.piped {
            // Every stage runs in a child shell.
            ok.clone_from(&self.pipeline_from);
            fail.clone_from(&self.pipeline_from);
        }
        self.ok = union(&ok, &self.skip.ok);
        self.fail = union(&fail, &self.skip.fail);
        self.fresh = false;
    }

    fn step(&mut self, step: Step) {
        match step {
            Step::And => {
                let fail = self.fail.clone();
                self.next_pipeline(
                    self.ok.clone(),
                    Outcome {
                        ok: Vec::new(),
                        fail,
                    },
                );
            },
            Step::Or => {
                let ok = self.ok.clone();
                self.next_pipeline(
                    self.fail.clone(),
                    Outcome {
                        ok,
                        fail: Vec::new(),
                    },
                );
            },
            // A line break after an operator ends nothing.
            Step::Semi if !self.fresh => self.next_list(union(&self.ok, &self.fail)),
            Step::Background if !self.fresh => self.next_list(self.list_from.clone()),
            Step::Pipe => {
                self.run.clone_from(&self.pipeline_from);
                self.piped = true;
                self.fresh = true;
            },
            Step::Not => self.negated = true,
            Step::Then => {
                let (run, mut otherwise) = if self.group == Group::Until {
                    (self.fail.clone(), self.ok.clone())
                } else {
                    (self.ok.clone(), self.fail.clone())
                };
                if self.group == Group::For {
                    merge(&mut otherwise, &self.entry);
                }
                self.otherwise = otherwise;
                self.next_list(run);
            },
            Step::Else => {
                merge(&mut self.branches.ok, &self.ok);
                merge(&mut self.branches.fail, &self.fail);
                let run = if self.group == Group::Case {
                    self.otherwise.clone_from(&self.entry);
                    self.entry.clone()
                } else {
                    std::mem::take(&mut self.otherwise)
                };
                self.next_list(run);
            },
            _ => {},
        }
    }

    fn close(self) -> Outcome {
        let Self {
            entry,
            ok,
            fail,
            branches,
            otherwise,
            ..
        } = self;
        match self.group {
            // Only the exit status leaves a child shell.
            Group::Subshell => Outcome {
                ok: entry.clone(),
                fail: entry,
            },
            Group::Brace => Outcome { ok, fail },
            Group::Function => Outcome {
                ok: union(&entry, &union(&ok, &fail)),
                fail: Vec::new(),
            },
            Group::If | Group::Case => Outcome {
                ok: union(&union(&branches.ok, &ok), &otherwise),
                fail: union(&branches.fail, &fail),
            },
            Group::While | Group::Until | Group::For => Outcome {
                ok: union(&union(&ok, &fail), &otherwise),
                fail,
            },
        }
    }
}

/// Shell code found in a command, with where and how it runs.
struct Code<'a> {
    text: &'a str,
    places: Places,
    placeholders: Vec<String>,
    /// `eval` runs its code in the shell itself.
    in_this_shell: bool,
}

/// Where and how shell code runs.
#[derive(Clone, Copy)]
struct Context<'a> {
    places: &'a [Place],
    /// Placeholders of the `xargs -I X` calls it runs under.
    placeholders: &'a [String],
    budget: Budget<'a>,
}

struct Walker<'v> {
    visit: &'v mut dyn FnMut(Visit<'_>),
    moves_left: usize,
    /// Leave out the next command and its redirects, but not what it runs.
    skip: bool,
}

impl Walker<'_> {
    /// Walk `code` and return where its shell may end up. `parsed` gives the
    /// same code as `shell::parse` reads it.
    fn code<'b>(
        &mut self,
        code: &str,
        parsed: impl FnOnce() -> Cow<'b, Bash>,
        at: Context<'_>,
    ) -> Places {
        let script = Script::parse(code, at.budget);
        let end = self.script(&script, at);
        // `shell::parse` also reads what one stage feeds to the next
        // (`(echo /etc) | xargs rm -rf`) when a stage is a group, but not
        // where the commands of the group itself run.
        if script.steps.contains(&Step::Pipe) {
            let bash = parsed();
            let fed = Script {
                only_inner: true,
                ..Script::linear(&bash.segments)
            };
            self.script(&fed, at);
        }
        end
    }

    fn script(&mut self, script: &Script<'_>, at: Context<'_>) -> Places {
        let mut level = Level::new(Group::Brace, at.places.to_vec());
        let mut outer: Vec<Level> = Vec::new();
        let mut runs = script.runs.iter().enumerate();
        for step in &script.steps {
            match *step {
                Step::Run => {
                    let Some((i, run)) = runs.next() else { break };
                    // Nothing should run here (`cd / || rm -rf lib`), but
                    // `exit` may not be the builtin: look from the start.
                    let reached = !level.run.is_empty();
                    let places = if reached { &level.run } else { at.places };
                    let bodies = script.bodies.get(i).map_or(&[][..], Vec::as_slice);
                    self.skip = script.only_inner;
                    let outcome = self.pipeline(run, bodies, Context { places, ..at });
                    // `} > out` is part of the group before it.
                    if !run.commands.is_empty() {
                        level.finish(if reached { outcome } else { nowhere() });
                    }
                },
                Step::Open(group) => {
                    let entry = level.run.clone();
                    outer.push(std::mem::replace(&mut level, Level::new(group, entry)));
                },
                Step::Close => {
                    if let Some(parent) = outer.pop() {
                        let outcome = std::mem::replace(&mut level, parent).close();
                        level.finish(outcome);
                    }
                },
                step => level.step(step),
            }
        }
        // An unclosed group is a syntax error; its commands were visited.
        union(&level.ok, &level.fail)
    }

    fn pipeline(&mut self, pipeline: &Pipeline, bodies: &[String], at: Context<'_>) -> Outcome {
        let mut codes: Vec<Code<'_>> = bodies
            .iter()
            .map(|text| Code {
                text,
                places: at.places.to_vec(),
                placeholders: at.placeholders.to_vec(),
                in_this_shell: false,
            })
            .collect();
        let skip = std::mem::take(&mut self.skip);
        for argv in &pipeline.commands {
            self.skip = skip;
            self.command(argv, at, Some(&mut codes));
        }
        for redirect in pipeline.redirects.iter().filter(|_| !skip) {
            (self.visit)(Visit::Redirect {
                redirect,
                places: at.places,
                placeholders: at.placeholders,
            });
        }
        let only = match pipeline.commands.as_slice() {
            [only] => Some(only),
            _ => None,
        };
        let mut outcome = only
            .and_then(|argv| self.end_of(argv, at))
            .unwrap_or_else(|| Outcome {
                ok: at.places.to_vec(),
                fail: at.places.to_vec(),
            });
        if let Some(budget) = at.budget.deeper() {
            for code in codes {
                let inner = Context {
                    places: &code.places,
                    placeholders: &code.placeholders,
                    budget,
                };
                let parsed = || Cow::Owned(parse_inner_code(code.text, budget));
                let end = self.code(code.text, parsed, inner);
                if code.in_this_shell && only.is_some() {
                    outcome.ok.clone_from(&end);
                    outcome.fail = end;
                }
            }
        }
        outcome
    }

    /// Visit `argv` and the commands it runs, and collect in `codes` the
    /// shell code to walk on its own: that of the outermost command
    /// carrying any, since walking it reaches the code nested in it.
    fn command<'a>(
        &mut self,
        argv: &'a Argv,
        at: Context<'_>,
        mut codes: Option<&mut Vec<Code<'a>>>,
    ) {
        let (mut unwrapped, dirs) = unwrap_with_dirs(argv);
        let inner_places = dirs.iter().fold(at.places.to_vec(), |places, dir| {
            self.enter_all(&places, dir, true)
        });
        let mut inner_placeholders = at.placeholders.to_vec();
        inner_placeholders.extend(xargs_placeholder(&unwrapped));
        if !at.placeholders.is_empty() {
            for word in &mut unwrapped.to_mut().args {
                *word = mark_unread(word, at.placeholders);
            }
        }
        if let Some(codes) = &mut codes {
            codes.extend(argv.inner_code.iter().map(|text| Code {
                text,
                places: inner_places.clone(),
                placeholders: at.placeholders.to_vec(),
                in_this_shell: unwrapped.head == "eval",
            }));
        }
        if !std::mem::take(&mut self.skip) {
            (self.visit)(Visit::Command {
                argv: &unwrapped,
                places: &inner_places,
            });
        }
        let mut codes = codes.filter(|_| argv.inner_code.is_empty());
        let inner = Context {
            places: &inner_places,
            placeholders: &inner_placeholders,
            ..at
        };
        for c in &argv.inner_argv {
            self.command(c, inner, codes.as_deref_mut());
        }
        for c in &argv.subst_argv {
            self.command(c, at, None);
        }
    }

    /// Where the shell is after `argv`, if that moves or ends it.
    fn end_of(&mut self, argv: &Argv, at: Context<'_>) -> Option<Outcome> {
        if argv.head == "exit" && argv.args.len() <= 1 {
            return Some(nowhere());
        }
        let (argv, dirs) = unwrap_with_dirs(argv);
        let head = argv.head_basename();
        if !dirs.is_empty() || !MOVERS.contains(&head) {
            return None;
        }
        let operand = argv
            .args
            .iter()
            .map(String::as_str)
            .find(|a| !a.is_empty() && *a != "--" && (*a == "-" || !a.starts_with('-')));
        let dir = match operand {
            _ if head == "popd" => "-",
            Some(dir) => dir,
            None if head == "pushd" => "-",
            // `cd ''` stays, `cd $EMPTY` goes home.
            None if argv.args.iter().any(String::is_empty) => "$",
            None => "~",
        };
        let dir = mark_unread(dir, at.placeholders);
        let ok = self.enter_all(at.places, &dir, argv.args.iter().any(|a| a == "-P"));
        if ok == [Place::ANYWHERE] {
            return Some(Outcome {
                fail: ok.clone(),
                ok,
            });
        }
        let fails = ok
            .iter()
            .any(|p| p.lost || !p.cwd.as_deref().is_some_and(Path::is_dir));
        let fail = if fails {
            at.places.to_vec()
        } else {
            Vec::new()
        };
        Some(Outcome { ok, fail })
    }

    fn enter_all(&mut self, places: &[Place], dir: &str, physical: bool) -> Places {
        let Some(left) = self.moves_left.checked_sub(1) else {
            return vec![Place::ANYWHERE];
        };
        self.moves_left = left;
        let mut out = Vec::new();
        for place in places {
            merge(&mut out, &[place.enter(dir, physical)]);
        }
        out
    }
}

impl Place {
    /// Where the shell is once the line is no longer followed.
    const ANYWHERE: Self = Self {
        cwd: None,
        lost: true,
        moved: true,
        old: None,
    };

    /// Where `cd DIR` leads from here. Unless `physical`, the shell drops
    /// `link/..` without following `link`.
    fn enter(&self, dir: &str, physical: bool) -> Self {
        let next = self.resolve(dir);
        let relative = !Path::new(dir).is_absolute() && !dir.starts_with(['/', '~', '$', '-']);
        let lost = next.is_none() || (self.lost && relative);
        Self {
            cwd: next
                .map(|next| {
                    if physical {
                        resolve_physical(&next)
                    } else {
                        normalize_components(&next)
                    }
                })
                .or_else(|| self.cwd.clone()),
            lost,
            moved: true,
            old: self.cwd.clone().filter(|_| !self.lost && dir != "-"),
        }
    }

    /// The directory `dir` names, or `None` if the line does not tell.
    fn resolve(&self, dir: &str) -> Option<PathBuf> {
        if dir == "-" {
            return self.old.clone();
        }
        let cwd = self.cwd.as_deref();
        if let Some(found) = substituted_dir(dir, cwd.filter(|_| !self.lost)) {
            return Some(found);
        }
        let dir = expand_cwd_references(dir, cwd.filter(|_| !self.lost));
        let next = resolve_with_env(&dir, None, &SystemEnv);
        let text = next.to_string_lossy();
        // `~bob`, `+1`, `$X`. Text behind a known start stays as written.
        if text.starts_with(['~', '+', '$', '`'])
            || text.contains(UNREAD)
            || text.len() >= MAX_PATH_BYTES
        {
            return None;
        }
        Some(match cwd {
            Some(cwd) => cwd.join(&next),
            None => next,
        })
    }
}

/// The directory printed by a command that is often used with `cd`: a new
/// one under the temporary directory, or the top of the repository.
fn substituted_dir(word: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let code = word
        .strip_prefix("$(")
        .and_then(|w| w.strip_suffix(')'))
        .or_else(|| word.strip_prefix('`').and_then(|w| w.strip_suffix('`')))?;
    match code.trim().trim_end_matches("2>/dev/null").trim_end() {
        "mktemp -d" => Some(std::env::temp_dir().join("mktemp")),
        "git rev-parse --show-toplevel" => cwd?
            .ancestors()
            .find(|dir| dir.join(".git").exists())
            .map(Path::to_path_buf),
        _ => None,
    }
}

/// `word` with every placeholder replaced by [`UNREAD`].
pub(crate) fn mark_unread(word: &str, placeholders: &[String]) -> String {
    placeholders.iter().fold(word.to_owned(), |word, p| {
        word.replace(p.as_str(), &UNREAD.to_string())
    })
}

/// The text `xargs -I X` / `-i[X]` / `--replace[=X]` replaces in the
/// command it runs. The last such option wins.
fn xargs_placeholder(argv: &Argv) -> Option<String> {
    if argv.head_basename() != "xargs" {
        return None;
    }
    let mut found = None;
    let mut words = argv.args.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if word == "--" || !word.starts_with('-') {
            break;
        }
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = long.split_once('=').unwrap_or((long, "{}"));
            if "replace".starts_with(name) {
                found = Some(value);
            }
            let takes_value = [
                "arg-file",
                "delimiter",
                "max-args",
                "max-chars",
                "max-procs",
                "process-slot-var",
            ];
            if !long.contains('=') && takes_value.iter().any(|v| v.starts_with(name)) {
                words.next();
            }
            continue;
        }
        let Some(at) = word.find(|c| "adEeIiLlnPs".contains(c)) else {
            continue;
        };
        let (flag, attached) = (word.as_bytes()[at], &word[at + 1..]);
        match (flag, attached) {
            (b'i', "") => found = Some("{}"),
            (b'I', "") => found = words.next(),
            (b'i' | b'I', _) => found = Some(attached),
            // The value of these is optional, and only ever attached.
            (b'e' | b'l', _) => {},
            (_, "") => {
                words.next();
            },
            _ => {},
        }
    }
    found.filter(|p| !p.is_empty()).map(str::to_owned)
}

/// Replace references to the current directory (`$PWD`, `${PWD}`,
/// `$(pwd)`) with the directory the shell is in.
pub(crate) fn expand_cwd_references(raw: &str, cwd: Option<&Path>) -> String {
    let Some(cwd) = cwd.and_then(Path::to_str).filter(|_| raw.contains('$')) else {
        return raw.to_owned();
    };
    let mut out = raw.to_owned();
    for token in ["${PWD}", "$(pwd)", "$(pwd -P)", "$(pwd -L)"] {
        out = out.replace(token, cwd);
    }
    // `$PWD` only when not the prefix of a longer name (`$PWDX`).
    let mut result = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.find("$PWD") {
        let after = &rest[pos + 4..];
        result.push_str(&rest[..pos]);
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            result.push_str("$PWD");
        } else {
            result.push_str(cwd);
        }
        rest = after;
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xargs_placeholder_follows_gnu_option_parsing() {
        for (cmd, expect) in [
            ("xargs cp a b", None),
            ("xargs -I % cp", Some("%")),
            ("xargs -0rI% cp", Some("%")),
            ("xargs -i cp", Some("{}")),
            ("xargs --max-args 1 -I% cp", Some("%")),
            ("xargs --max-args=1 -I% cp", Some("%")),
            ("xargs -0I % cp", Some("%")),
            ("xargs --replace cp", Some("{}")),
            ("xargs -iI% cp", Some("I%")),
            ("xargs --replace=R cp", Some("R")),
            ("xargs -dI cp", None),
            ("xargs -d -I% cp", None),
            ("xargs -d , -I% cp", Some("%")),
            ("xargs cp -I%", None),
            ("xargs --null cp", None),
            ("xargs -- cp", None),
            ("xargs -l -I% cp", Some("%")),
            ("find -I% cp", None),
        ] {
            let parsed = crate::facts::shell::parse(cmd);
            let got = xargs_placeholder(&parsed.segments[0].commands[0]);
            assert_eq!(got.as_deref(), expect, "{cmd}");
        }
    }

    #[test]
    fn expand_cwd_references_leaves_longer_names() {
        let cwd = Some(Path::new("/w"));
        assert_eq!(expand_cwd_references("$PWD/a", cwd), "/w/a");
        assert_eq!(expand_cwd_references("$PWD_X/a", cwd), "$PWD_X/a");
        assert_eq!(expand_cwd_references("$PWDX/a", cwd), "$PWDX/a");
        assert_eq!(expand_cwd_references("${PWD}/a", cwd), "/w/a");
    }

    /// The directories each `hit` of `cmd` may run in, started in `/w`:
    /// `?` when lost.
    fn hits(cmd: &str) -> Vec<String> {
        let mut out = Vec::new();
        walk(
            cmd,
            &crate::facts::shell::parse(cmd),
            Some("/w".into()),
            &mut |visit| {
                if let Visit::Command { argv, places } = visit
                    && argv.head == "hit"
                {
                    for place in places {
                        let cwd = place
                            .cwd
                            .as_deref()
                            .map_or_else(Cow::default, Path::to_string_lossy);
                        out.push(if place.lost {
                            "?".to_owned()
                        } else {
                            cwd.replace('\\', "/")
                        });
                    }
                }
            },
        );
        out
    }

    fn assert_hits(cases: &[(&str, &[&str])]) {
        for (cmd, expect) in cases {
            // Existing directories, so that `cd` to them cannot fail.
            let dir = tempfile::TempDir::new().expect("tempdir");
            let root = resolve_physical(dir.path());
            for sub in ["a/b", "b"] {
                std::fs::create_dir_all(root.join(sub)).expect("mkdir");
            }
            let root = root.to_string_lossy().replace('\\', "/");
            let got: Vec<String> = hits(&cmd.replace('@', &root))
                .into_iter()
                .map(|hit| hit.replace(&root, "@"))
                .collect();
            assert_eq!(got, *expect, "{cmd}");
        }
    }

    #[test]
    fn cd_spellings() {
        assert_hits(&[
            ("hit", &["/w"]),
            ("cd @/a; hit", &["@/a"]),
            ("cd @/a; cd b; hit", &["@/a/b"]),
            ("cd @/a/b; cd ..; hit", &["@/a"]),
            ("cd -- @/a; hit", &["@/a"]),
            ("cd -P @/a; hit", &["@/a"]),
            ("cd @/a && cd $PWD/b && hit", &["@/a/b"]),
            ("command cd @/a; hit", &["@/a"]),
            ("cd @/a; cd @/b; cd -; hit", &["@/a"]),
            ("pushd @/a; popd && hit", &["/w"]),
            ("pushd @/a; pushd && hit", &["/w"]),
            ("pushd @/a; popd && popd && hit", &["?"]),
            ("cd @/a; cd '' && hit", &["?"]),
            ("cd ~someone && hit", &["?"]),
            ("cd $X && cd @/a && hit", &["@/a"]),
            ("cd $X && cd a && hit", &["?"]),
            ("cd $X && cd @/a && cd - && hit", &["?"]),
            ("sudo cd @/a; hit", &["@/a"]),
            ("cd @/a; cd \"$(mktemp -d)\" && cd - && hit", &["@/a"]),
        ]);
        let long = format!("cd /{} && hit", "x".repeat(MAX_PATH_BYTES));
        assert_eq!(hits(&long), ["?"]);
    }

    #[test]
    fn substituted_directories() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::create_dir_all(dir.path().join(".git")).expect("mkdir");
        let below = dir.path().join("a/b");
        for word in [
            "$(git rev-parse --show-toplevel)",
            "`git rev-parse --show-toplevel 2>/dev/null`",
        ] {
            assert_eq!(
                substituted_dir(word, Some(&below)).as_deref(),
                Some(dir.path())
            );
            assert_eq!(substituted_dir(word, None), None);
        }
        assert_eq!(
            substituted_dir("$(mktemp -d)", None),
            Some(std::env::temp_dir().join("mktemp"))
        );
        assert_eq!(substituted_dir("$(mktemp -d /usr/XXX)", None), None);
        assert_eq!(substituted_dir("mktemp -d", None), None);
    }

    #[test]
    fn a_cd_that_may_fail_leaves_both_directories() {
        assert_hits(&[
            ("cd @/a; cd none; hit", &["@/a/none", "@/a"]),
            ("cd @/a; cd none && hit", &["@/a/none"]),
            ("cd @/a; cd none || hit", &["@/a"]),
            ("cd @/a || cd @/b; hit", &["@/a"]),
            ("cd none || cd @/b; hit", &["@/b", "/w/none"]),
            ("x && cd @/a; hit", &["@/a", "/w"]),
            ("x && cd @/a && y; hit", &["@/a", "/w"]),
            ("x || cd @/a && y; hit", &["@/a", "/w"]),
            ("cd none || exit 1; hit", &["/w/none"]),
            ("cd none || exit 1 2; hit", &["/w", "/w/none"]),
            ("cd @/a &&\n hit", &["@/a"]),
            ("! cd @/a && hit; hit", &["/w", "@/a"]),
            ("cd $X; hit", &["?", "/w"]),
        ]);
    }

    #[test]
    fn child_shells_do_not_move_the_line() {
        assert_hits(&[
            ("(cd @/a; hit); hit", &["@/a", "/w"]),
            ("(cd @/a) && hit", &["/w"]),
            ("(cd @/a; exit 1) || hit", &["/w"]),
            ("(cd none || exit 1) || cd @/a; hit", &["@/a", "/w"]),
            ("(exit 1); hit", &["/w"]),
            ("cd @/a | hit; hit", &["/w", "/w"]),
            ("cd @/b; x | cd @/a | hit", &["@/b"]),
            ("cd @/b; (cd @/a; hit) | cat; hit", &["@/a", "@/b"]),
            ("cd @/b; cat | { cd @/a; hit; }; hit", &["@/a", "@/b"]),
            ("cd @/b; cat | while read f; do hit; done", &["@/b"]),
            ("cd @/a & hit", &["/w"]),
            ("cd @/a && x & hit", &["/w"]),
            ("cd @/b; cd @/a &\n hit", &["@/b"]),
            ("bash -c 'cd @/a; hit'; cd @/b", &["/w", "@/a"]),
            ("echo $(cd @/a; hit); hit", &["/w", "@/a", "/w"]),
            ("eval 'cd @/a'; hit", &["@/a"]),
            ("eval 'cd @/a' | x; hit", &["/w"]),
        ]);
    }

    #[test]
    fn compound_commands() {
        assert_hits(&[
            ("{ cd @/a; hit; }; hit", &["@/a", "@/a"]),
            ("{ cd @/a; } > x; hit", &["@/a"]),
            ("if x; then cd @/a; fi; hit", &["@/a", "/w"]),
            (
                "if cd @/a; then hit; else hit; fi; hit",
                &["@/a", "/w", "@/a"],
            ),
            (
                "if x; then cd @/a; else hit; cd @/b; fi; hit",
                &["/w", "@/a", "@/b"],
            ),
            (
                "if x; then cd @/a; elif cd none; then hit; else hit; fi",
                &["/w/none", "/w"],
            ),
            ("if x; then exit; fi; cd @/a; hit", &["@/a"]),
            (
                "while cd none; do hit; done; hit",
                &["/w/none", "/w/none", "/w"],
            ),
            ("until cd none; do hit; done; hit", &["/w", "/w", "/w/none"]),
            (
                "for d in 1; do cd @/a; hit; done; hit",
                &["@/a", "@/a", "/w"],
            ),
            ("for d in 1; do cd @/a && exit; done; hit", &["/w"]),
            (
                "case $x in (1) cd @/a;; (2) cd @/b; hit;; *) hit;; esac; hit",
                &["@/b", "/w", "/w", "@/a", "@/b"],
            ),
            (
                "case $x in 1) (cd @/a; hit);; 2) f() { cd @/b; };; esac; hit",
                &["@/a", "/w", "@/b"],
            ),
            ("f() { cd @/a; hit; }; hit", &["@/a", "/w", "@/a"]),
            ("f()\n{\ncd @/a\n}\nhit", &["/w", "@/a"]),
            ("function f { cd @/a; exit; }; hit", &["/w"]),
            ("cd @/a; }; fi; ); hit", &["@/a"]),
        ]);
    }

    #[test]
    fn wrappers_move_only_their_command() {
        assert_hits(&[
            ("env -C @/a hit; hit", &["@/a", "/w"]),
            ("env -C@/a hit", &["@/a"]),
            ("env --chdir=@/a hit", &["@/a"]),
            ("env -u X -C @/a hit", &["@/a"]),
            ("env -C @/a -S 'hit x'", &["@/a"]),
            ("env -S '-C @/a hit'", &["@/a"]),
            ("sudo -D @/a env -C b hit", &["@/a/b"]),
            ("sudo -u @/a env -C @/b hit", &["@/b"]),
            ("unshare -w @/a hit", &["@/a"]),
            ("systemd-run --working-directory=@/a hit", &["@/a"]),
            ("env -C @/a cd b; hit", &["/w"]),
            ("env -C @/a xargs hit", &["@/a"]),
            ("env -C \"$X\" hit", &["?"]),
        ]);
        // The code is also visited as part of the outer command.
        assert_hits(&[("env -C @/a bash -c hit", &["@/a", "@/a"])]);
    }

    #[test]
    fn stages_fed_by_a_group_are_still_read() {
        let mut fed = false;
        let cmd = "cd /; (echo usr) | xargs hit";
        walk(cmd, &crate::facts::shell::parse(cmd), None, &mut |visit| {
            if let Visit::Command { argv, .. } = visit {
                fed |= argv.head == "hit" && argv.args == ["usr"];
            }
        });
        assert!(fed);
    }

    #[test]
    fn redirects_of_a_group_are_visited_where_it_starts() {
        let mut seen = Vec::new();
        let cmd = "cd /a && { cd /b; } > out";
        walk(cmd, &crate::facts::shell::parse(cmd), None, &mut |visit| {
            if let Visit::Redirect {
                redirect, places, ..
            } = visit
            {
                seen.push((redirect.target.clone(), places[0].cwd.clone()));
            }
        });
        assert_eq!(seen, [("out".to_owned(), Some(PathBuf::from("/a")))]);
    }

    #[test]
    fn places_and_moves_are_bounded() {
        let many: String =
            (0..MAX_PLACES).fold(String::new(), |s, i| s + &format!("cd /none{i}; "));
        let got = hits(&format!("{many} hit"));
        assert_eq!(got.len(), MAX_PLACES);
        assert!(got.contains(&"?".to_owned()), "{got:?}");
        let got = hits(&format!("{} hit", "cd /; ".repeat(MAX_MOVES)));
        assert_eq!(got, ["/"]);
        let got = hits(&format!("{} hit", "cd /; ".repeat(MAX_MOVES + 1)));
        assert_eq!(got, ["?"]);
    }
}
