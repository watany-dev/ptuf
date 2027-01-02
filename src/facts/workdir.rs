//! The directories each command of a line may run in.
//!
//! `cd /usr && rm -rf lib` deletes `/usr/lib`, so a rule that judges a
//! relative path needs the directory the shell is in by then. [`walk`]
//! reads the line in shell order and hands every command to its visitor
//! together with the places it may run in. There can be several:
//! `cd a || cd b` ends in either.

use std::borrow::Cow;
use std::cell::Cell;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::shell::{
    Argv, Bash, Budget, EXPANSION_BYTES, ExpansionBudget, Limits, Pipeline, Redirect, Run, Token,
    parse_inner_code, parse_runs, takes_operands_from_stdin, tokenize, unwrap_builtin,
    unwrap_with_dirs,
};
use crate::config::scope::SystemEnv;
use crate::facts::path::{
    MAX_PATH_BYTES, join_dir, normalize_components, resolve_physical, resolve_with_env,
};

/// A directory a command may run in.
#[derive(Debug, Clone)]
pub(crate) struct Place {
    /// The directory, or the last known one if [`Self::lost`].
    pub(crate) cwd: Option<PathBuf>,
    /// Set once the shell moved to a directory that cannot be read from
    /// the line (`cd "$X"`).
    pub(crate) lost: bool,
    /// The words that led to a lost place (`$X/.aws`), joined.
    pub(crate) unread: Option<String>,
    /// Whether the line itself moved here.
    pub(crate) moved: bool,
    /// Where `cd -` returns to.
    old: Option<PathBuf>,
    /// What `pushd` saved, the top last; `None` for a directory that was
    /// not known.
    stack: Vec<Option<PathBuf>>,
}

/// Compares paths as text: `Path` does it by component, which takes most of
/// the time on a line full of `cd`s.
impl PartialEq for Place {
    fn eq(&self, other: &Self) -> bool {
        fn text(dir: Option<&PathBuf>) -> Option<&OsStr> {
            dir.map(PathBuf::as_path).map(Path::as_os_str)
        }
        self.lost == other.lost
            && self.unread == other.unread
            && self.moved == other.moved
            && text(self.cwd.as_ref()) == text(other.cwd.as_ref())
            && text(self.old.as_ref()) == text(other.old.as_ref())
            && self
                .stack
                .iter()
                .map(|d| text(d.as_ref()))
                .eq(other.stack.iter().map(|d| text(d.as_ref())))
    }
}

/// What [`walk`] finds, in the order the shell reads it.
pub(crate) enum Visit<'a> {
    Command(VisitedCommand<'a>),
    Redirect {
        redirect: &'a Redirect,
        places: &'a [Place],
        placeholders: &'a [String],
    },
    /// The commands up to the matching [`Visit::End`] are one pipeline.
    Start(VisitedPipeline<'a>),
    End(VisitedPipeline<'a>),
    /// A group of commands, or the shell code carried by the pipeline before.
    /// Groups are found only by [`walk_groups`], or if the line moves.
    Open(Opened),
    Close,
    /// What the pipeline or group before prints feeds the one after.
    Pipe,
}

#[derive(Clone, Copy)]
pub(crate) struct VisitedPipeline<'a> {
    pub(crate) redirects: &'a [Redirect],
    pub(crate) places: &'a [Place],
    pub(crate) placeholders: &'a [String],
    /// Another reading of the pipeline before (`for d in a b; do cat $d; done`).
    pub(crate) again: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opened {
    Group,
    /// Runs more than once, so that its end may come before its start.
    Loop,
    /// Runs later, in another directory.
    Function,
    /// Shell code of the pipeline before.
    Code,
}

/// Where a [`VisitedCommand`] was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Role {
    /// A stage of the pipeline.
    Stage,
    /// Run by a stage (`xargs CMD`, `$(CMD)`).
    Nested,
    /// From shell code that is visited again on its own, in the directory
    /// it runs in.
    Code,
}

pub(crate) struct VisitedCommand<'a> {
    /// The command without its prefix wrappers. Text that `xargs -I` fills
    /// in is replaced by [`UNREAD`].
    pub(crate) argv: &'a Argv,
    pub(crate) places: &'a [Place],
    /// The command as written, and where its wrappers start.
    pub(crate) outer: &'a Argv,
    pub(crate) outer_places: &'a [Place],
    pub(crate) placeholders: &'a [String],
    /// The later stages of its pipeline, unless another command runs it.
    pub(crate) after: &'a [Argv],
    pub(crate) budget: Budget<'a>,
    pub(crate) role: Role,
}

/// Stands for text `xargs -I X` puts in place of `X`. A real argument
/// cannot hold a NUL.
pub(crate) const UNREAD: char = '\0';

/// Places followed at once, directories below the root, and `pushd` depth.
/// Beyond any of them, the shell counts as lost.
const MAX_PLACES: usize = 8;
const MAX_DEPTH: usize = 64;
const MAX_STACK: usize = 8;

/// Groups open at once. Code in deeper ones is read as part of the last.
const MAX_GROUPS: usize = 64;

/// Looks at the disk in one line. After these, any `cd` may fail.
const MAX_LOOKS: usize = 64;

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
    walk_line(command, bash, start, moves(bash), visit);
}

/// [`walk`], with the groups of the line even if it moves nowhere.
pub(crate) fn walk_groups(
    command: &str,
    bash: &Bash,
    start: Option<PathBuf>,
    visit: &mut dyn FnMut(Visit<'_>),
) {
    walk_line(command, bash, start, true, visit);
}

fn walk_line(
    command: &str,
    bash: &Bash,
    start: Option<PathBuf>,
    groups: bool,
    visit: &mut dyn FnMut(Visit<'_>),
) {
    let expansion = Cell::new(EXPANSION_BYTES);
    let start = [Place::new(start, false)];
    let mut walker = Walker::new(visit);
    let at = Context {
        places: &start,
        placeholders: &[],
        after: &[],
        budget: Budget::new(&expansion),
    };
    if groups || writes_in_substitution(bash) {
        walker.code(command, || Cow::Borrowed(bash), at);
    } else {
        walker.script(&Script::linear(&bash.segments), at);
    }
}

/// [`walk`] for a command that is already parsed.
pub(crate) fn walk_command(
    argv: Argv,
    places: &[Place],
    budget: Budget<'_>,
    visit: &mut dyn FnMut(Visit<'_>),
) {
    let pipeline = Pipeline {
        commands: vec![argv],
        redirects: Vec::new(),
    };
    let at = Context {
        places,
        placeholders: &[],
        after: &[],
        budget,
    };
    Walker::new(visit).pipeline(&pipeline, &[], false, at);
}

/// Whether a substitution has redirects, which only its code shows.
fn writes_in_substitution(bash: &Bash) -> bool {
    bash.commands()
        .into_iter()
        .any(|argv| !argv.inner_redirects.is_empty())
}

/// Whether any command of the line runs in a directory other than the one
/// the line starts in.
pub(crate) fn moves(bash: &Bash) -> bool {
    bash.commands().into_iter().any(|argv| {
        let (inner, dirs) = unwrap_with_dirs(argv);
        !dirs.is_empty() || MOVERS.contains(&inner.head.as_str())
    })
}

/// Commands after which the directory, or what `$(cd DIR && pwd)` prints, is
/// not sure: they move the shell, run code that is not on the line, or give
/// those names another meaning.
const UNSETTLING: &[&str] = &[
    ".", "alias", "builtin", "chdir", "dirname", "eval", "pwd", "source",
];

/// Whether every `$(…)` of `command` starts in the directory the line does.
/// `bash` is `command` as [`super::shell::parse`] reads it.
pub(crate) fn stays(command: &str, bash: &Bash) -> bool {
    fn settled(argv: &Argv) -> bool {
        let (unwrapped, dirs) = unwrap_with_dirs(argv);
        let head = unwrapped.head_basename();
        dirs.is_empty()
            && !head.contains(['$', '`'])
            && !MOVERS.contains(&&*head)
            && !UNSETTLING.contains(&&*head)
            && argv.inner_argv.iter().all(settled)
    }
    let mut commands = bash.segments.iter().flat_map(|pipe| &pipe.commands);
    commands.all(settled) && !redefines(command)
}

/// Whether `function NAME` defines a mover, one of [`UNSETTLING`], or a name
/// that is not plain text. The parser drops these words.
fn redefines(command: &str) -> bool {
    let ends = |c: char| c.is_whitespace() || ";|&(){}".contains(c);
    let mut words = command.split(ends).filter(|word| !word.is_empty());
    while let Some(after) = words.find_map(|word| word.strip_prefix("function")) {
        if after.starts_with(['$', '\\', '\'', '"']) {
            return true;
        }
        if !after.is_empty() {
            continue;
        }
        let name = words.next().unwrap_or_default();
        let plain = |c: char| c.is_alphanumeric() || "_-".contains(c);
        if !name.chars().all(plain) || MOVERS.contains(&name) || UNSETTLING.contains(&name) {
            return true;
        }
    }
    false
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
    /// Run the next of [`Script::runs`].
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
    /// The readings of each pipeline, of which one runs (`for d in a b; do
    /// env -C $d x; done`).
    runs: Vec<Cow<'a, [Pipeline]>>,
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
            runs: segments.chunks(1).map(Cow::Borrowed).collect(),
            bodies: Vec::new(),
            only_inner: false,
        }
    }

    fn parse(code: &str, budget: Budget<'_>) -> Self {
        let vars = ExpansionBudget::for_command(code);
        let limits = Limits {
            budget: Budget::new(budget.expansion),
            vars: &vars,
            expand_vars: true,
        };
        let mut builder = Builder::default();
        let tokenized = tokenize(code);
        for (i, token) in tokenized.tokens.into_iter().enumerate() {
            let quoted = tokenized.quoted_words.binary_search(&i).is_ok();
            builder.push(token, quoted);
        }
        builder.flush();
        let bodies = builder
            .runs
            .iter()
            .map(|run| {
                run.tokens
                    .iter()
                    .filter_map(|token| match token {
                        Token::Word { subst_bodies, .. } => Some(subst_bodies.iter().cloned()),
                        _ => None,
                    })
                    .flatten()
                    .collect()
            })
            .collect();
        let runs = parse_runs(builder.runs, &builder.before, limits);
        Script {
            steps: builder.steps,
            runs: runs.into_iter().map(Cow::Owned).collect(),
            bodies,
            only_inner: false,
        }
    }
}

/// Group stages followed after a command.
const MAX_READERS: usize = 64;

impl Script<'_> {
    /// The stages that read what the last command of a run prints, when a
    /// group stands in between (`(find …) | xargs rm`). `steps` and `runs`
    /// are those after that run.
    fn readers(steps: &[Step], runs: &[Cow<'_, [Pipeline]>]) -> Vec<Argv> {
        let mut readers = Vec::new();
        let mut piped = false;
        let mut runs = runs
            .iter()
            .map(|readings| readings.first().map_or(&[][..], |run| &run.commands));
        for step in steps {
            match step {
                Step::Pipe => piped = true,
                Step::Open(_) if piped => {},
                Step::Semi | Step::Close if !piped => {},
                Step::Run => match runs.next() {
                    // `(…) 2> out | …`
                    Some([]) if !piped => {},
                    Some(run) if piped && readers.len() < MAX_READERS => {
                        readers.extend_from_slice(run);
                        piped = false;
                    },
                    _ => break,
                },
                _ => break,
            }
        }
        readers
    }
}

/// Cuts tokens into pipelines of simple commands and the [`Step`]s between
/// them.
#[derive(Default)]
struct Builder {
    steps: Vec<Step>,
    runs: Vec<Run>,
    /// Separators and reserved words since the last run.
    before: Vec<Token>,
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
            self.runs.push(Run {
                before: std::mem::take(&mut self.before),
                tokens: std::mem::take(&mut self.current),
            });
        }
    }

    fn step(&mut self, step: Step) {
        self.flush();
        if step == Step::Pipe {
            self.before.push(Token::Pipe);
        }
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

    /// `quoted`: the word only looks like a reserved one.
    fn push(&mut self, token: Token, quoted: bool) {
        let separates = matches!(
            token,
            Token::And
                | Token::Or
                | Token::Semi
                | Token::Background
                | Token::GroupOpen
                | Token::GroupClose
        );
        let is_pattern = token == Token::GroupOpen && self.at_case_pattern();
        let separator = (separates && !is_pattern).then(|| token.clone());
        match token {
            Token::And => self.step(Step::And),
            Token::Or => self.step(Step::Or),
            Token::Semi => self.step(Step::Semi),
            Token::Background => self.step(Step::Background),
            // `{ …; } 2> err | cat`: only redirects follow a group.
            Token::Pipe if self.current.is_empty() || self.steps.last() == Some(&Step::Close) => {
                self.step(Step::Pipe);
            },
            Token::GroupOpen if self.at_case_pattern() => {},
            Token::GroupOpen => self.open(Group::Subshell),
            Token::GroupClose if self.groups.last() == Some(&Group::Case) => self.step(Step::Else),
            Token::GroupClose => {
                self.flush();
                // `f ()` opens and closes nothing.
                if self.steps.last() == Some(&Step::Open(Group::Subshell)) {
                    self.steps.pop();
                    self.groups.pop();
                    // `a=()` is an empty array.
                    self.function = matches!(
                        self.runs.last().and_then(|run| run.tokens.last()),
                        Some(Token::Word { text: Some(name), .. }) if !name.contains('=')
                    );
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
                    self.before.push(token);
                } else if quoted || !self.keyword(&text.clone()) {
                    self.function = false;
                    self.current.push(token);
                } else {
                    self.before.push(token);
                }
            },
            other => self.current.push(other),
        }
        self.before.extend(separator);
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
    /// A failure is so unlikely (`cd` to an existing directory) that only
    /// an `||` or `else` after it counts it. Otherwise `cd /usr; cd /tmp;
    /// rm -rf x` would be denied for a second `cd` that never fails.
    sure: bool,
}

impl Outcome {
    /// Either of the two happened.
    fn or(self, other: Self) -> Self {
        Self {
            ok: union(&self.ok, &other.ok),
            fail: union(&self.fail, &other.fail),
            sure: false,
        }
    }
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
    sure: bool,
    /// Where `break`, `continue` or `return` left the group.
    exits: Places,
    /// What skips the next command of an `&&` / `||` list.
    skip: Outcome,
    piped: bool,
    negated: bool,
    /// No command since the last operator.
    fresh: bool,
    /// The branches of an `if` / `case` read so far.
    branches: Places,
    /// Where the next branch starts, or the body is passed over.
    otherwise: Places,
}

const fn nowhere() -> Outcome {
    Outcome {
        ok: Vec::new(),
        fail: Vec::new(),
        sure: false,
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
            sure: false,
            exits: Vec::new(),
            skip: nowhere(),
            piped: false,
            negated: false,
            fresh: true,
            branches: Vec::new(),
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
        let Outcome {
            mut ok,
            mut fail,
            mut sure,
        } = outcome;
        if std::mem::take(&mut self.negated) {
            sure = false;
            std::mem::swap(&mut ok, &mut fail);
        }
        if self.piped {
            // Every stage runs in a child shell.
            ok.clone_from(&self.pipeline_from);
            fail.clone_from(&self.pipeline_from);
            sure = false;
        }
        self.sure = sure && (self.skip.sure || self.skip.fail.is_empty());
        self.ok = union(&ok, &self.skip.ok);
        self.fail = union(&fail, &self.skip.fail);
        self.fresh = false;
    }

    /// Where the shell is once the exit status no longer matters.
    fn after(&self) -> Places {
        if self.sure {
            self.ok.clone()
        } else {
            union(&self.ok, &self.fail)
        }
    }

    fn step(&mut self, step: Step) {
        match step {
            Step::And => {
                let fail = self.fail.clone();
                self.next_pipeline(
                    self.ok.clone(),
                    Outcome {
                        fail,
                        sure: self.sure,
                        ..nowhere()
                    },
                );
            },
            Step::Or => {
                let ok = self.ok.clone();
                self.next_pipeline(self.fail.clone(), Outcome { ok, ..nowhere() });
            },
            // A line break after an operator ends nothing.
            Step::Semi if !self.fresh => self.next_list(self.after()),
            Step::Background => self.next_list(self.list_from.clone()),
            Step::Pipe => {
                self.run.clone_from(&self.pipeline_from);
                self.piped = true;
                self.fresh = true;
            },
            Step::Not => self.negated = true,
            Step::Then => {
                let (run, otherwise) = if self.group == Group::Until {
                    (self.fail.clone(), self.ok.clone())
                } else {
                    (self.ok.clone(), self.fail.clone())
                };
                self.otherwise = otherwise;
                self.next_list(run);
            },
            Step::Else => {
                let after = self.after();
                merge(&mut self.branches, &after);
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
        let after = self.after();
        // Which exit status goes with which place is no longer tracked.
        let either = |places: Places| Outcome {
            ok: places.clone(),
            fail: places,
            sure: false,
        };
        match self.group {
            // Nothing but the exit status leaves a child shell.
            Group::Subshell => either(self.entry),
            Group::Brace => Outcome {
                ok: self.ok,
                fail: self.fail,
                sure: self.sure,
            },
            Group::Function => either(union(&union(&after, &self.exits), &self.entry)),
            Group::If | Group::Case => {
                either(union(&union(&self.branches, &after), &self.otherwise))
            },
            Group::While | Group::Until | Group::For => {
                either(union(&union(&after, &self.exits), &self.otherwise))
            },
        }
    }
}

/// Record where `break`, `continue` or `return` leave the innermost loop or
/// function. The code after them is read on as if they did not.
fn leave_group(head: &str, level: &mut Level, outer: &mut [Level]) {
    let leaves: &[Group] = match head {
        "break" | "continue" => &[Group::While, Group::Until, Group::For],
        "return" => &[Group::Function],
        _ => return,
    };
    let places = level.run.clone();
    let mut levels = std::iter::once(level).chain(outer.iter_mut().rev());
    if let Some(left) = levels.find(|l| leaves.contains(&l.group)) {
        merge(&mut left.exits, &places);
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
    /// The stages that read what it prints.
    after: &'a [Argv],
    budget: Budget<'a>,
}

/// What a `pushd`, `popd` or `dirs` does that is not just a move to or from
/// the top of the stack. `pushd ~/.claude; popd +1` drops another entry, or
/// fails, and the shell stays. Afterwards the stack counts as unknown.
fn edit_stack(head: &str, args: &[String], places: &[Place]) -> Option<Outcome> {
    let args: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--")
        .collect();
    // `+1`, `-0`
    let names_entry = |arg: &str| arg.starts_with(['+', '-']) && arg[1..].parse::<u64>().is_ok();
    let forgotten = |place: &Place| Place {
        stack: Vec::new(),
        ..place.clone()
    };
    let stays = places.iter().map(forgotten);
    let ok: Places = match (head, args.as_slice()) {
        ("popd", [] | ["+0"]) | ("pushd", []) => return None,
        ("dirs", args) if args.iter().any(|a| a.starts_with('-') && a.contains('c')) => {
            stays.collect()
        },
        ("pushd", ["-n", dir]) if !names_entry(dir) => places
            .iter()
            .map(|place| {
                let mut next = place.clone();
                next.stack.push(place.enter(dir, false).known());
                next
            })
            .collect(),
        ("popd" | "pushd", ["-n", ..]) => stays.collect(),
        ("popd", args) => {
            let removes_another = matches!(args, [n] if n.starts_with('+') && names_entry(n));
            let popped = places.iter().filter(|_| !removes_another);
            stays
                .chain(popped.map(|place| forgotten(&place.popped())))
                .collect()
        },
        ("pushd", args) if args.iter().any(|a| names_entry(a)) => places
            .iter()
            .map(|place| {
                let mut next = forgotten(place);
                next.return_to(None);
                next
            })
            .collect(),
        _ => return None,
    };
    Some(Outcome {
        ok: union(&[], &ok),
        fail: places.to_vec(),
        sure: false,
    })
}

struct Walker<'v> {
    visit: &'v mut dyn FnMut(Visit<'_>),
    looks_left: usize,
    /// Where the last command ran.
    last: Places,
    /// Leave out the next command and its redirects, but not what it runs.
    skip: bool,
}

impl<'v> Walker<'v> {
    fn new(visit: &'v mut dyn FnMut(Visit<'_>)) -> Self {
        Self {
            visit,
            looks_left: MAX_LOOKS,
            last: Vec::new(),
            skip: false,
        }
    }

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
        let mut too_deep = 0_usize;
        let mut runs = script.runs.iter();
        let mut bodies = script.bodies.iter();
        for (i, step) in script.steps.iter().enumerate() {
            match *step {
                Step::Run => {
                    let Some(readings) = runs.next() else { break };
                    let after = Script::readers(&script.steps[i + 1..], runs.as_slice());
                    // Nothing should run after `exit`, but it may not be the
                    // builtin: go on from where it was.
                    if level.run.is_empty() {
                        level.run.clone_from(&self.last);
                    }
                    self.last.clone_from(&level.run);
                    let places = &level.run;
                    let mut bodies = bodies.next().map_or(&[][..], Vec::as_slice);
                    let mut outcome: Option<Outcome> = None;
                    for (i, run) in readings.iter().enumerate() {
                        self.skip = script.only_inner;
                        let after = &after;
                        let at = Context {
                            places,
                            after,
                            ..at
                        };
                        let next = self.pipeline(run, bodies, i > 0, at);
                        bodies = &[];
                        // `} > out` is part of the group before it.
                        if !run.commands.is_empty() {
                            outcome = Some(match outcome {
                                Some(before) => before.or(next),
                                None => next,
                            });
                        }
                    }
                    if let Some(outcome) = outcome {
                        level.finish(outcome);
                    }
                    for run in readings.iter() {
                        if let [jump] = run.commands.as_slice() {
                            leave_group(&jump.head, &mut level, &mut outer);
                        }
                    }
                },
                Step::Open(_) if outer.len() == MAX_GROUPS => {
                    too_deep += 1;
                    for place in &mut level.run {
                        place.lost = true;
                    }
                },
                Step::Close if too_deep > 0 => too_deep -= 1,
                Step::Open(group) => {
                    (self.visit)(Visit::Open(match group {
                        Group::While | Group::Until | Group::For => Opened::Loop,
                        Group::Function => Opened::Function,
                        _ => Opened::Group,
                    }));
                    let entry = level.run.clone();
                    outer.push(std::mem::replace(&mut level, Level::new(group, entry)));
                },
                Step::Close => {
                    if let Some(parent) = outer.pop() {
                        (self.visit)(Visit::Close);
                        let outcome = std::mem::replace(&mut level, parent).close();
                        level.finish(outcome);
                    }
                },
                step => {
                    if step == Step::Pipe {
                        (self.visit)(Visit::Pipe);
                    }
                    level.step(step);
                },
            }
        }
        for _ in outer {
            (self.visit)(Visit::Close);
        }
        // An unclosed group is a syntax error; its commands were visited.
        level.after()
    }

    fn pipeline(
        &mut self,
        pipeline: &Pipeline,
        bodies: &[String],
        again: bool,
        at: Context<'_>,
    ) -> Outcome {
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
        let stages = if at.after.is_empty() {
            Cow::Borrowed(pipeline.commands.as_slice())
        } else {
            Cow::Owned([pipeline.commands.as_slice(), at.after].concat())
        };
        let visited = VisitedPipeline {
            redirects: if skip { &[] } else { &pipeline.redirects },
            places: at.places,
            placeholders: at.placeholders,
            again,
        };
        (self.visit)(Visit::Start(visited));
        for (i, argv) in pipeline.commands.iter().enumerate() {
            self.skip = skip;
            let after = &stages[i + 1..];
            self.command(argv, Context { after, ..at }, Role::Stage, Some(&mut codes));
        }
        for redirect in pipeline.redirects.iter().filter(|_| !skip) {
            (self.visit)(Visit::Redirect {
                redirect,
                places: at.places,
                placeholders: at.placeholders,
            });
        }
        (self.visit)(Visit::End(visited));
        let only = match pipeline.commands.as_slice() {
            [only] => Some(only),
            _ => None,
        };
        let mut outcome = only
            .and_then(|argv| self.end_of(argv, at))
            .unwrap_or_else(|| Outcome {
                ok: at.places.to_vec(),
                fail: at.places.to_vec(),
                sure: false,
            });
        if let Some(budget) = at.budget.deeper() {
            for code in codes {
                let inner = Context {
                    places: &code.places,
                    placeholders: &code.placeholders,
                    after: &[],
                    budget,
                };
                let parsed = || Cow::Owned(parse_inner_code(code.text, budget));
                (self.visit)(Visit::Open(Opened::Code));
                let end = self.code(code.text, parsed, inner);
                (self.visit)(Visit::Close);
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
        role: Role,
        mut codes: Option<&mut Vec<Code<'a>>>,
    ) {
        let (mut unwrapped, dirs) = unwrap_with_dirs(argv);
        let inner_places = dirs.iter().fold(at.places.to_vec(), |places, dir| {
            places.iter().map(|p| p.enter(dir, true)).collect()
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
            (self.visit)(Visit::Command(VisitedCommand {
                argv: &unwrapped,
                places: &inner_places,
                outer: argv,
                outer_places: at.places,
                placeholders: at.placeholders,
                after: at.after,
                budget: at.budget,
                role,
            }));
        }
        let inner_role = if role == Role::Code || !argv.inner_code.is_empty() {
            Role::Code
        } else {
            Role::Nested
        };
        let mut codes = codes.filter(|_| argv.inner_code.is_empty());
        let inner = Context {
            places: &inner_places,
            placeholders: &inner_placeholders,
            after: &[],
            ..at
        };
        for c in &argv.inner_argv {
            self.command(c, inner, inner_role, codes.as_deref_mut());
        }
        // `env -C DIR xargs rm` runs `rm` in `DIR`, but the shell runs the
        // `$(…)` of `env -C DIR rm $(…)` where it is.
        let places = if takes_operands_from_stdin(&unwrapped) {
            &inner_places
        } else {
            at.places
        };
        for c in &argv.subst_argv {
            let inner = Context {
                places,
                after: &[],
                ..at
            };
            self.command(c, inner, role.max(Role::Nested), None);
        }
    }

    /// Where the shell is after `argv`, if that moves or ends it.
    fn end_of(&mut self, argv: &Argv, at: Context<'_>) -> Option<Outcome> {
        // `exit --help` and `exit 1 2` only print a message.
        if argv.head == "exit"
            && argv.args.len() <= 1
            && argv.args.iter().all(|a| a.parse::<u64>().is_ok())
        {
            return Some(nowhere());
        }
        let argv = unwrap_builtin(argv)?;
        let head = argv.head.as_str();
        if let Some(outcome) = edit_stack(head, &argv.args, at.places) {
            return Some(outcome);
        }
        if !MOVERS.contains(&head) {
            return None;
        }
        let (options, operands): (Vec<&str>, Vec<&str>) = argv
            .args
            .iter()
            .map(String::as_str)
            .filter(|a| !a.is_empty() && *a != "--")
            .partition(|a| *a != "-" && a.starts_with('-'));
        let ok: Places = if head == "popd" {
            at.places.iter().map(Place::popped).collect()
        } else {
            let default = if head == "pushd" {
                ""
            } else if argv.args.iter().any(String::is_empty) {
                // `cd ''` stays, `cd $EMPTY` goes home.
                "$"
            } else {
                "~"
            };
            // Several are the values of one variable (`for d in a b; do cd
            // $d; done`), as `cd a b` itself is an error.
            let dirs = if operands.is_empty() {
                &[default][..]
            } else {
                &operands
            };
            let physical = options.contains(&"-P");
            let mut ok = Places::new();
            for dir in dirs {
                let dir = mark_unread(dir, at.placeholders);
                // Once full and lost, nothing changes them any more.
                if ok.len() == MAX_PLACES && ok.last().is_some_and(|p| p.lost) {
                    break;
                }
                for place in at.places {
                    let next = match head {
                        "pushd" if dir.is_empty() => place.swapped(),
                        "pushd" => place.pushed(&dir),
                        _ => place.enter(&dir, physical),
                    };
                    merge(&mut ok, &[next]);
                }
            }
            ok
        };
        let valid = operands.len() <= 1 && options.iter().all(|o| matches!(*o, "-P" | "-L"));
        let sure = valid && ok.iter().all(|place| self.exists(place));
        Some(Outcome {
            ok: union(&[], &ok),
            fail: at.places.to_vec(),
            sure,
        })
    }

    fn exists(&mut self, place: &Place) -> bool {
        let Some(left) = self.looks_left.checked_sub(1) else {
            return false;
        };
        self.looks_left = left;
        !place.lost && place.cwd.as_deref().is_some_and(Path::is_dir)
    }
}

impl Place {
    pub(crate) const fn new(cwd: Option<PathBuf>, lost: bool) -> Self {
        Self {
            cwd,
            lost,
            unread: None,
            moved: false,
            old: None,
            stack: Vec::new(),
        }
    }

    /// A known directory the line moved to.
    pub(crate) fn moved_to(cwd: PathBuf) -> Self {
        Self {
            moved: true,
            ..Self::new(Some(cwd), false)
        }
    }

    /// `pushd DIR`
    fn pushed(&self, dir: &str) -> Self {
        let mut next = self.enter(dir, false);
        next.stack.push(self.known());
        if next.stack.len() > MAX_STACK {
            next.stack.remove(0);
        }
        next
    }

    fn popped(&self) -> Self {
        let mut next = self.clone();
        let top = next.stack.pop().flatten();
        next.return_to(top);
        next
    }

    /// `pushd` alone: change places with the top of the stack.
    fn swapped(&self) -> Self {
        let mut next = self.popped();
        next.stack.push(self.known());
        next
    }

    /// The directory, unless the shell is lost.
    fn known(&self) -> Option<PathBuf> {
        self.cwd.clone().filter(|_| !self.lost)
    }

    fn return_to(&mut self, dir: Option<PathBuf>) {
        self.old = self.known();
        self.lost = dir.is_none();
        self.unread = None;
        self.cwd = dir.or_else(|| self.cwd.take());
        self.moved = true;
    }

    /// Where `cd DIR` leads from here. Unless `physical`, the shell drops
    /// `link/..` without following `link`.
    fn enter(&self, dir: &str, physical: bool) -> Self {
        let relative = !Path::new(dir).is_absolute() && !dir.starts_with(['/', '~', '$', '-']);
        let target = self
            .resolve(dir)
            .map(|next| {
                if physical {
                    resolve_physical(&next)
                } else {
                    normalize_components(&next)
                }
            })
            .filter(|next| next.components().count() <= MAX_DEPTH);
        let mut next = self.clone();
        next.return_to(target);
        next.lost |= self.lost && relative;
        if next.lost {
            next.unread = match &self.unread {
                Some(before) if relative => Some(format!("{before}/{dir}")),
                _ => Some(dir.to_owned()),
            }
            .filter(|path| path.len() < MAX_PATH_BYTES);
        }
        next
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
            Some(cwd) => join_dir(cwd, &next),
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
        // Nothing but the new directory itself matters, and `/tmp` is no
        // protected root, unlike the `/var/folders/…` of macOS.
        "mktemp -d" => Some(PathBuf::from("/tmp/mktemp")),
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
    let Some(cwd) = cwd
        .and_then(Path::to_str)
        .filter(|_| raw.contains(['$', '`']) || raw.starts_with("~+"))
    else {
        return raw.to_owned();
    };
    let mut out = match raw.strip_prefix("~+") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("{cwd}{rest}"),
        _ => raw.to_owned(),
    };
    for token in ["${PWD}", "$(pwd)", "$(pwd -P)", "$(pwd -L)", "`pwd`"] {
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
    fn a_line_stays_unless_something_may_move_it() {
        let stays = |cmd: &str| stays(cmd, &super::super::shell::parse(cmd));
        for cmd in [
            "X=\"$(cd .. && pwd)\"; rm -rf \"$X/a\"",
            "f() { X=$(cd ..; pwd); }; if f; then sudo rm a | cat; fi",
            "bash -c 'ls'",
            "function f { ls; }; functions/f",
            "ls",
        ] {
            assert!(stays(cmd), "{cmd}");
        }
        for cmd in [
            "cd /a; ls",
            "ls; cd /a",
            "ls | (pushd /a)",
            "{ popd; }",
            "! cd /a",
            "if cd /a; then ls; fi",
            "case x in x) cd /a;; esac",
            "while cd /a; do ls; done",
            "command cd /a",
            "builtin cd /a",
            "\\cd /a",
            "chdir /a",
            "source x",
            ". x",
            "eval x",
            "alias c=cd",
            "$C /a",
            "`echo cd` /a",
            "f() { cd /a; }; f",
            "pwd() { echo /; }",
            "function pwd { echo /; }",
            "function dirname { echo /; }",
            "ls;function f { ls; };function cd() { ls; }",
            "function 'pwd' { echo /; }",
            "function${IFS}pwd { echo /; }",
            "cd() { ls; }",
            "env -C /a ls",
            "sudo -D /a ls",
            "bash -c 'cd /a; ls'",
        ] {
            assert!(!stays(cmd), "{cmd}");
        }
    }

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
        assert_eq!(expand_cwd_references("~+/a", cwd), "/w/a");
        assert_eq!(expand_cwd_references("~+", cwd), "/w");
        assert_eq!(expand_cwd_references("~+a", cwd), "~+a");
    }

    #[test]
    fn a_lost_place_keeps_the_words_that_led_there() {
        let start = Place::new(Some("/w".into()), false);
        let unread = |dirs: &[&str]| {
            dirs.iter()
                .fold(start.clone(), |place, dir| place.enter(dir, false))
                .unread
        };
        assert_eq!(unread(&["$X"]).as_deref(), Some("$X"));
        assert_eq!(unread(&["$X", "a", "b"]).as_deref(), Some("$X/a/b"));
        assert_eq!(unread(&["$X", "$Y"]).as_deref(), Some("$Y"));
        assert_eq!(unread(&["a"]), None);
        assert_eq!(unread(&["$X", "/a"]), None);
        let fits = "a".repeat(MAX_PATH_BYTES - "$X/".len() - 1);
        assert!(unread(&["$X", &fits]).is_some());
        assert_eq!(unread(&["$X", &format!("{fits}a")]), None);
    }

    #[test]
    fn only_a_stage_has_later_stages() {
        for (cmd, stages) in [
            ("hit | a", 1),
            ("echo $(hit) | a", 0),
            ("env -C d hit | a", 1),
        ] {
            let mut seen = Vec::new();
            walk(cmd, &crate::facts::shell::parse(cmd), None, &mut |visit| {
                if let Visit::Command(command) = visit
                    && command.argv.head == "hit"
                {
                    seen.push(command.after.len());
                }
            });
            assert_eq!(seen, [stages], "{cmd}");
        }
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
                if let Visit::Command(VisitedCommand { argv, places, .. }) = visit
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
            ("cd $X && cd $PWD/a && hit", &["?"]),
            ("cd $X && cd @/a && cd - && hit", &["?"]),
            // A program of that name cannot move the shell.
            ("sudo cd @/a; hit", &["/w"]),
            ("/usr/bin/cd @/a; hit", &["/w"]),
            ("env -C @/b cd @/a; hit", &["/w"]),
            ("cd @/a; cd \"$(mktemp -d)\" && cd - && hit", &["@/a"]),
        ]);
        let long = format!("cd /{} && hit", "x".repeat(MAX_PATH_BYTES));
        assert_eq!(hits(&long), ["?"]);
    }

    #[test]
    fn variables_follow_the_control_flow() {
        assert_hits(&[
            ("d=@/a; if t; then d=@/b; fi; cd $d && hit", &["@/a", "@/b"]),
            ("d=@/a; t && d=@/b; cd $d && hit", &["@/a", "@/b"]),
            ("d=@/a; (d=@/b); cd $d && hit", &["@/a"]),
            ("d=@/a; echo | (d=@/b) | cat; cd $d && hit", &["@/a"]),
            ("d=@/a; { d=@/b; }; cd $d && hit", &["@/b"]),
            ("d=@/a; { d=@/b; } | cat; cd $d && hit", &["@/a"]),
            ("d=@/a; echo | { d=@/b; }; cd $d && hit", &["@/a", "@/b"]),
            (
                "d=@/a; case x in (y) d=@/b;; (z) ;; esac; cd $d && hit",
                &["@/a", "@/b"],
            ),
            (
                "d=@/a; case x in y) d=@/b;; esac; cd $d && hit",
                &["@/a", "@/b"],
            ),
            ("d=@/a; f() { d=@/b; }; cd $d && hit", &["@/a"]),
            ("d=@/a; function f { d=@/b; }; cd $d && hit", &["@/a"]),
            ("d=@/a; function f () { d=@/b; }; cd $d && hit", &["@/a"]),
            ("d=(@/a @/b); cd ${d[1]} && hit", &["@/b"]),
        ]);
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
            Some(PathBuf::from("/tmp/mktemp"))
        );
        assert_eq!(substituted_dir("$(mktemp -d /usr/XXX)", None), None);
        assert_eq!(substituted_dir("mktemp -d", None), None);
        let root = dir.path().to_string_lossy().replace('\\', "/");
        let top = "cd \"$(git rev-parse --show-toplevel)\" && hit";
        assert_eq!(hits(&format!("cd {root}/a && {top}")), [root.as_str()]);
        assert_eq!(hits(&format!("cd {root}/a && cd $X && {top}")), ["?"]);
        assert_ne!(hits("cd $X && cd ~ && hit"), ["?"]);
    }

    #[test]
    fn a_cd_that_may_fail_leaves_both_directories() {
        assert_hits(&[
            ("cd @/a; cd none; hit", &["@/a/none", "@/a"]),
            ("cd @/a; cd none && hit", &["@/a/none"]),
            ("cd @/a; cd none || hit", &["@/a"]),
            ("cd @/a || cd @/b; hit", &["@/b", "@/a"]),
            ("cd none || cd @/b; hit", &["@/b", "/w/none"]),
            ("x && cd @/a; hit", &["@/a", "/w"]),
            ("x && cd @/a && y; hit", &["@/a", "/w"]),
            ("x || cd @/a && y; hit", &["@/a", "/w"]),
            ("cd none || exit 1; hit", &["/w/none"]),
            ("cd none || exit 1 2; hit", &["/w", "/w/none"]),
            ("cd @/a &&\n hit", &["@/a"]),
            ("! cd @/a && hit; hit", &["/w", "/w", "@/a"]),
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
                &["@/a", "/w", "@/a", "/w"],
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
                "for d in @/a @/b; do cd $d; hit; done",
                &["@/a", "@/b", "/w"],
            ),
            (
                "for d in @/a @/b; do cd $d && hit || hit; done",
                &["@/a", "@/b", "@/a", "@/b", "/w"],
            ),
            ("for d in $Y @/a; do cd $d; hit; done", &["?", "@/a", "/w"]),
            (
                "for d in none @/b; do cd $d; hit; done",
                &["/w/none", "@/b", "/w"],
            ),
            (
                "for d in @/a @/b; do env -C $d hit; done; hit",
                &["@/a", "@/b", "/w"],
            ),
            (
                "for c in return true; do f() { cd @/a; $c; cd @/b; }; f; hit; done",
                &["@/b", "@/a", "/w"],
            ),
            (
                "case $x in (1) cd @/a;; (2) cd @/b; hit;; *) hit;; esac; hit",
                &["@/b", "/w", "/w", "@/a", "@/b"],
            ),
            (
                "case $x in 1) (cd @/a; hit);; 2) f() { cd @/b; };; esac; hit",
                &["@/a", "/w", "@/b"],
            ),
            ("f() { cd @/a; hit; }; hit", &["@/a", "@/a", "/w"]),
            ("f()\n{\ncd @/a\n}\nhit", &["@/a", "/w"]),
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
            // Without and with what it reads.
            ("env -C @/a xargs hit", &["@/a", "@/a"]),
            ("env -C \"$X\" hit", &["?"]),
        ]);
        // The code is also visited as part of the outer command.
        assert_hits(&[("env -C @/a bash -c hit", &["@/a", "@/a"])]);
    }

    #[test]
    fn stages_are_read_with_their_input() {
        // The fed reading of a group comes on top of the one in order.
        for (cmd, expect) in [
            (
                "cd /; (echo usr) | xargs hit",
                &[&[][..], &["usr"], &[], &["usr"]][..],
            ),
            ("cd /; echo usr | xargs hit", &[&[], &["usr"]]),
        ] {
            let mut args = Vec::new();
            walk(cmd, &super::super::shell::parse(cmd), None, &mut |visit| {
                if let Visit::Command(VisitedCommand { argv, places, .. }) = visit
                    && argv.head == "hit"
                {
                    assert_eq!(places[0].cwd.as_deref(), Some(Path::new("/")));
                    args.push(argv.args.clone());
                }
            });
            assert_eq!(args, expect, "{cmd}");
        }
    }

    #[test]
    fn stack_entries_are_dropped_without_moving() {
        for (cmd, expect) in [
            // Another entry goes, or the call fails: the shell stays.
            ("pushd /a && { popd +1; hit; }", &["/a"][..]),
            ("pushd /a && popd +1 && hit", &["/a"]),
            ("pushd /a && popd -n && hit", &["/a"]),
            ("pushd /a && popd -n +1 && hit", &["/a"]),
            ("pushd /a && pushd /b && popd +1 && popd && hit", &["?"]),
            // The top, whichever it is, or an error.
            ("pushd /a && popd +0 && hit", &["/w"]),
            ("pushd /a && popd -- && hit", &["/w"]),
            ("pushd /a && popd -0 && hit", &["/a", "/w"]),
            ("pushd /a && { popd 1; hit; }", &["/a", "/w"]),
            ("pushd /a && { popd $N; hit; }", &["/a", "/w"]),
            ("pushd /a && dirs -c && hit", &["/a"]),
            ("pushd /a && { dirs -c && popd; hit; }", &["/a", "?"]),
            ("pushd /a && dirs -v && popd && hit", &["/w"]),
            ("pushd -n /a && hit", &["/w"]),
            ("pushd -n /a && popd && hit", &["/a"]),
            ("pushd /a && pushd -n && hit", &["/a"]),
            ("pushd /a && pushd -n +1 && hit", &["/a"]),
            ("pushd /a && pushd +1 && hit", &["?"]),
            ("pushd /a && pushd 12 && hit", &["/a/12"]),
            ("pushd /a && pushd -n +1 && popd && popd && hit", &["?"]),
            ("pushd /a && pushd -0 && popd && hit", &["?"]),
        ] {
            let mut got = hits(cmd);
            got.sort_unstable();
            got.dedup();
            assert_eq!(got, expect, "{cmd}");
        }
    }

    #[test]
    fn redirects_of_a_group_are_visited_where_it_starts() {
        let mut seen = Vec::new();
        let cmd = "cd /one && { cd /two; } > out";
        walk(cmd, &crate::facts::shell::parse(cmd), None, &mut |visit| {
            if let Visit::Redirect {
                redirect, places, ..
            } = visit
            {
                seen.push((redirect.target.clone(), places[0].cwd.clone()));
            }
        });
        assert_eq!(seen, [("out".to_owned(), Some(PathBuf::from("/one")))]);
    }

    #[test]
    fn places_depth_and_looks_are_bounded() {
        let many: Vec<String> = (0..MAX_PLACES).map(|i| format!("cd /none{i}")).collect();
        let got = hits(&format!("{}; hit", many.join("; ")));
        assert_eq!(got.len(), MAX_PLACES);
        assert!(got.contains(&"?".to_owned()), "{got:?}");
        // `/w` and the root count too.
        let down = |n: usize| hits(&format!("{} true && hit", "cd d && ".repeat(n)));
        assert_ne!(down(MAX_DEPTH - 2), ["?"]);
        assert_eq!(down(MAX_DEPTH - 1), ["?"]);
        let nested = |n: usize| {
            let (open, close) = ("{ ".repeat(n), "}; ".repeat(n));
            hits(&format!("cd /; {open} hit; {close} cd /; hit"))
        };
        assert_eq!(nested(MAX_GROUPS), ["/", "/"]);
        assert_eq!(nested(MAX_GROUPS + 1), ["?", "/"]);
        let (open, close) = ("(".repeat(MAX_GROUPS + 2), ")".repeat(MAX_GROUPS));
        let cmd = format!("cd /; {open} cd /etc; )) && hit {close}; hit");
        assert_eq!(hits(&cmd), ["/etc", "/"]);
        // A directory is still followed when nothing more is looked up.
        assert_eq!(hits(&format!("{} hit", "cd /; ".repeat(MAX_LOOKS))), ["/"]);
        let got = hits(&format!("{} cd /etc; hit", "cd /; ".repeat(MAX_LOOKS)));
        assert_eq!(got, ["/etc", "/"]);
        let got = hits(&format!(
            "cd /one && {} hit",
            "pushd / && ".repeat(MAX_STACK)
        ));
        assert_eq!(got, ["/"]);
        let pops = |n: usize| {
            let (push, pop) = ("pushd / && ".repeat(n), "popd && ".repeat(n));
            hits(&format!("cd /one && {push} {pop} hit"))
        };
        assert_eq!(pops(MAX_STACK), ["/one"]);
        assert_eq!(pops(MAX_STACK + 1), ["?"]);
    }

    #[test]
    fn code_that_may_still_run_is_followed() {
        assert_hits(&[
            ("exit --help; cd @/a; hit", &["@/a"]),
            ("cd @/b; exit; hit; cd @/a; hit", &["@/b", "@/a"]),
            ("cd . . || cd @/a; hit", &["@/a", "/w"]),
            ("cd -Z @/b; hit", &["@/b", "/w"]),
            ("cd @/b || cd @/a; hit", &["@/a", "@/b"]),
            (
                "x=(); if x; then cd @/a; else cd @/b; fi; hit",
                &["@/a", "@/b"],
            ),
            (
                "if x; then cd @/a; \"fi\"; else cd @/b; fi; hit",
                &["@/a", "@/b"],
            ),
            (
                "while x; do cd @/a; if y; then break; fi; cd @/b; done; hit",
                &["@/b", "@/a", "/w"],
            ),
            (
                "f() { cd @/a; return; cd @/b; }; f; hit",
                &["@/b", "@/a", "/w"],
            ),
            ("cd @/a; return; hit", &["@/a"]),
            ("cd @/a; pushd @/b; cd @/a/b; popd; hit", &["@/a"]),
            ("cd @/a; pushd @/b; pushd; hit", &["@/a"]),
            ("cd @/a; pushd @/b; pushd; popd; hit", &["@/b"]),
            ("{ cd @/a; }; hit", &["@/a"]),
            ("{ echo if; cd @/a; }; hit", &["@/a"]),
            ("echo !; cd none && hit", &["/w/none"]),
            ("${IFS} { cd @/a; } | x; hit", &["/w"]),
            ("cd @/a; cat <<E\n$(hit)\nE\n", &["@/a", "@/a"]),
            ("if cd none; then\nhit; fi", &["/w/none"]),
            ("case x in 1) cd @/b; (cd @/a); hit;; esac", &["@/b"]),
            ("cd @/a && cd @/b; hit", &["@/b"]),
            ("x && cd @/a && cd @/b; hit", &["@/b", "@/a", "/w"]),
            ("nsenter -t 1 --wd=@/a hit", &["@/a"]),
            ("nsenter -w@/a hit", &["@/a"]),
        ]);
    }
}
