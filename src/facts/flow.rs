//! Which values a shell variable may have where a command uses it.
//!
//! [`Program::new`] turns the separators and reserved words around each
//! command into [`Op`]s, and a [`Walker`] runs them in source order. At a
//! point that several ways lead to (after `a && X=b`, `if`, `case`, a loop)
//! a variable has the values of all of them; `( )` and the stages of a
//! pipeline give their changes up; a function body runs again at each call,
//! with the arguments of the call.

use super::{
    Argv, DECLARING_BUILTINS, EnvAssignment, Environment, HashMap, Limits, Pipeline, RawSegment,
    Redirect, RedirectOp, Scope, Token, Variant, Vars, add_stage, argv_cost, declares_exported,
    expand_known_vars, expand_targets, head_basename, inherit_env, is_builtin, is_valid_env_key,
    join_pattern_words, literal_script_output, param, parse_with_limits, process_substitution_body,
    redirects_cost, sets_allexport, short_flag_cluster_contains, split_assignment,
    takes_operands_from_stdin, unescape_blanks, unresolved, unwrap_all_prefix_wrappers, var_refs,
};
use crate::facts::output::{self, Output};

use super::streams::{Outputs, is_descriptor};
use std::collections::HashSet;

/// The syntax right before a command, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Mark {
    And,
    Or,
    Pipe,
    /// `;` or a newline.
    End,
    Background,
    Open,
    Close,
    Keyword(Keyword),
    /// `!`.
    Not,
    Coproc,
    Case,
    /// `NAME()` or `function NAME`.
    Function(String),
    /// `NAME=(` or `NAME+=(`.
    Array(Array),
    /// What the group closed just before reads (`done < FILE`).
    Input(Input),
    /// Where its output goes (`done > FILE`).
    Output(Outputs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Keyword {
    OpenBrace,
    CloseBrace,
    If,
    Then,
    Else,
    Fi,
    Loop,
    Do,
    Done,
    Esac,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Array {
    name: String,
    appends: bool,
}

/// The stdin that redirects give.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Input {
    /// What the line spells out.
    pub(super) text: Option<String>,
    pub(super) file: Option<String>,
    /// Part of it comes from a `<(…)` with unknown output.
    pub(super) is_opaque: bool,
    /// It takes the place of the stdin of the group or pipe around. `3< x`
    /// and `<&3` do not, as far as the parser can tell.
    pub(super) is_stdin: bool,
    /// The same for a command that takes values or operands from it.
    pub(super) output: Output,
}

impl Input {
    /// The input of `op target`, or `None` when it redirects no input.
    /// `bodies` are the substitutions in the target.
    pub(super) fn of(
        redirect: &Redirect,
        is_standard: bool,
        bodies: &[String],
        limits: Limits<'_>,
    ) -> Option<Self> {
        let target = &redirect.target;
        match redirect.op {
            RedirectOp::Heredoc => Some(Self {
                text: Some(target.clone()),
                output: Output::plain(target.clone()),
                is_stdin: is_standard,
                ..Self::default()
            }),
            RedirectOp::Stdin => {
                let Some(body) = process_substitution_body(target, "<(", bodies) else {
                    return Some(Self {
                        file: Some(target.clone()),
                        is_stdin: is_standard && !is_descriptor(target),
                        output: Output::unknown(),
                        ..Self::default()
                    });
                };
                let segments = limits
                    .deeper()
                    .map(|inner| parse_with_limits(body, inner).segments);
                let known = segments.as_deref().map(literal_script_output);
                Some(Self {
                    is_opaque: !matches!(known, Some((_, true))),
                    text: known.map(|(text, _)| text.text).filter(|t| !t.is_empty()),
                    file: None,
                    is_stdin: is_standard,
                    output: segments.map_or_else(Output::unknown, |segments| {
                        output::script_output(&segments, 0)
                    }),
                })
            },
            _ => None,
        }
    }

    /// The input after one more redirect. Which descriptor each is for is
    /// not recorded, so a text counts wherever it stands.
    pub(super) fn after(self, before: Option<Self>) -> Self {
        let Some(before) = before else {
            return self;
        };
        let output = if before.output.text.is_empty() {
            self.output
        } else {
            let mut both = before.output;
            if !self.output.text.is_empty() {
                both.add(self.output);
            }
            both
        };
        Self {
            output,
            text: match (before.text, self.text) {
                (Some(before), Some(text)) => Some(before + "\n" + &text),
                (before, text) => before.or(text),
            },
            file: self.file.or(before.file),
            is_opaque: before.is_opaque || self.is_opaque,
            is_stdin: before.is_stdin || self.is_stdin,
        }
    }
}

/// What the parser notes about one command of a pipeline.
#[derive(Debug, Clone, Default)]
pub(super) struct Step {
    pub(super) marks: Vec<Mark>,
    pub(super) input: Option<Input>,
    /// It is no command of the shell itself (`>(…)`).
    pub(super) inert: bool,
}

impl Mark {
    pub(super) const fn of(token: &Token) -> Option<Self> {
        Some(match token {
            Token::And => Self::And,
            Token::Or => Self::Or,
            Token::Semi => Self::End,
            Token::Background => Self::Background,
            Token::GroupOpen => Self::Open,
            Token::GroupClose => Self::Close,
            _ => return None,
        })
    }

    pub(super) const fn closes_group(&self) -> bool {
        matches!(
            self,
            Self::Close
                | Self::Keyword(Keyword::CloseBrace | Keyword::Fi | Keyword::Done | Keyword::Esac)
        )
    }
}

/// The marks for separators and reserved words that were cut from a line.
pub(super) fn marks_of(tokens: &[Token]) -> Vec<Mark> {
    let mut marks = Vec::new();
    let mut rest = tokens;
    while let [token, tail @ ..] = rest {
        rest = tail;
        match (token, tail) {
            (Token::Pipe, _) => marks.push(Mark::Pipe),
            // `function f ()`
            (Token::GroupOpen, [Token::GroupClose, tail @ ..])
                if matches!(marks.last(), Some(Mark::Function(_))) =>
            {
                rest = tail;
            },
            (Token::Word { .. }, _) => {
                let after = tail.iter().map_while(word_text);
                let words: Vec<&str> = word_text(token).into_iter().chain(after).collect();
                rest = tail
                    .get(words.len().saturating_sub(1)..)
                    .unwrap_or_default();
                push_keywords(&words, &mut marks);
            },
            _ => marks.extend(Mark::of(token)),
        }
    }
    marks
}

/// For each segment, the marks before each of its `|`-separated commands.
pub(super) fn segment_marks(segments: &[RawSegment]) -> Vec<Vec<Vec<Mark>>> {
    let mut previous: Vec<&str> = Vec::new();
    let mut out = Vec::with_capacity(segments.len());
    for segment in segments {
        let mut marks = segment.lead.clone();
        if marks.first() == Some(&Mark::Open) {
            if let Some(array) = previous.last().and_then(|word| array_start(word)) {
                marks[0] = Mark::Array(array);
            } else if marks.get(1) == Some(&Mark::Close)
                && let Some(name) = previous.last()
            {
                marks.splice(..2, [Mark::Function((*name).to_string())]);
            }
        }
        let mut commands = Vec::new();
        for command in segment.tokens.split(|token| *token == Token::Pipe) {
            previous = command.iter().map_while(word_text).collect();
            push_keywords(&previous, &mut marks);
            previous = command.iter().filter_map(word_text).collect();
            commands.push(std::mem::replace(&mut marks, vec![Mark::Pipe]));
        }
        out.push(commands);
    }
    out
}

fn word_text(token: &Token) -> Option<&str> {
    match token {
        Token::Word {
            text: Some(text), ..
        } => Some(text),
        _ => None,
    }
}

fn array_start(word: &str) -> Option<Array> {
    let (target, "") = split_assignment(word)? else {
        return None;
    };
    let name = target.strip_suffix('+');
    Some(Array {
        name: name.unwrap_or(target).to_string(),
        appends: name.is_some(),
    })
}

/// The marks for the reserved words a command starts with.
fn push_keywords(words: &[&str], marks: &mut Vec<Mark>) {
    let mut words = words;
    while let [word, rest @ ..] = words {
        words = rest;
        let keyword = match *word {
            "{" => Keyword::OpenBrace,
            "}" => Keyword::CloseBrace,
            "if" => Keyword::If,
            "then" => Keyword::Then,
            "elif" | "else" => Keyword::Else,
            "fi" => Keyword::Fi,
            "while" | "until" => Keyword::Loop,
            "do" => Keyword::Do,
            "done" => Keyword::Done,
            "esac" => Keyword::Esac,
            "for" | "select" => {
                marks.push(Mark::Keyword(Keyword::Loop));
                return;
            },
            "case" => {
                marks.push(Mark::Case);
                return;
            },
            "!" => {
                marks.push(Mark::Not);
                continue;
            },
            "time" | "-p" | "--" => continue,
            "coproc" => {
                marks.push(Mark::Coproc);
                if let [_, "{", ..] = rest {
                    words = &rest[1..];
                }
                continue;
            },
            "function" => {
                // The body may come after a newline.
                if let [name, body @ ..] = rest {
                    marks.push(Mark::Function((*name).to_string()));
                    words = body;
                }
                continue;
            },
            _ => return,
        };
        marks.push(Mark::Keyword(keyword));
    }
}

/// What a [`Walker`] does before a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Op {
    /// The first of several stages of a pipeline starts.
    Stage,
    /// The next stage starts.
    Pipe,
    /// A list that a `&` puts in the background starts.
    Background,
    And,
    Or,
    End,
    OpenSubshell,
    OpenBrace,
    If,
    Then,
    /// `elif` or `else`.
    Else,
    /// A loop, by number.
    Loop(usize),
    Case,
    /// The commands of a `case` pattern start.
    Arm,
    /// They end, and with `;&` the next ones follow.
    ArmEnd {
        falls_through: bool,
    },
    /// `do`: a loop may end here, after its condition.
    Do,
    /// The innermost group ends.
    Close,
    /// A function body starts, by number: read here with unknown arguments.
    Body(usize),
    BodyEnd(usize),
    Array(Array),
    ArrayEnd,
    /// The stdin of the group just opened, and the number of the command
    /// that holds the redirect.
    Input(Input, usize),
    /// Where the output of the group just closed goes.
    Output(Outputs),
}

/// A place in a [`Program`]: before the op `.1` of command `.0`.
type Place = (usize, usize);

#[derive(Clone)]
pub(super) struct Command {
    pub(super) pipeline: usize,
    /// Its index in the pipeline.
    pub(super) stage: usize,
    pub(super) ops: Vec<Op>,
    pub(super) input: Option<Input>,
    /// A function name before `()` or a `case` pattern: nothing runs.
    pub(super) inert: bool,
    /// After a `!`.
    negated: bool,
    /// Its last word is the `NAME=` of the array literal that follows.
    starts_array: bool,
}

#[derive(Clone)]
pub(super) struct Program {
    pub(super) pipelines: Vec<Pipeline>,
    pub(super) commands: Vec<Command>,
    /// The functions defined, by the number in [`Op::Body`].
    pub(super) names: Vec<String>,
    /// Function name to the bodies it may have.
    functions: HashMap<String, Vec<(Place, Place)>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupKind {
    Top,
    Subshell,
    Brace,
    If,
    Loop,
    /// Before the `)` of a pattern.
    Pattern,
    /// After it.
    Arm,
    Array,
}

/// A group the parser is in.
struct Group {
    kind: GroupKind,
    open: Place,
    /// Where the current list and pipeline stage started.
    list: Place,
    stage: Place,
    /// A `|` was seen in the current pipeline.
    piped: bool,
    /// The function whose body it is.
    body: Option<usize>,
}

impl Group {
    const fn new(kind: GroupKind, open: Place, body: Option<usize>) -> Self {
        Self {
            kind,
            open,
            list: open,
            stage: open,
            piped: false,
            body,
        }
    }
}

#[derive(Default)]
struct Builder {
    commands: Vec<Command>,
    ops: Vec<Op>,
    /// Ops that belong before one already written; a later entry goes
    /// before an earlier one for the same place.
    inserts: Vec<(Place, Op)>,
    /// The groups around the current place, and the one just closed when
    /// nothing but its redirects came since.
    groups: Vec<Group>,
    closed: Option<Place>,
    /// The redirect of the next command when it came before the command.
    input: Option<Input>,
    names: Vec<String>,
    /// The function whose body comes next.
    defines: Option<usize>,
    loops: usize,
    /// A `!` was seen before the next command.
    negated: bool,
}

impl Builder {
    fn here(&self) -> Place {
        (self.commands.len(), self.ops.len())
    }

    fn kind(&self) -> GroupKind {
        self.groups
            .last()
            .map_or(GroupKind::Top, |group| group.kind)
    }

    /// A new list, or only a new pipeline, starts here.
    fn start(&mut self, new_list: bool) {
        let here = self.here();
        if let Some(group) = self.groups.last_mut() {
            group.stage = here;
            group.piped = false;
            if new_list {
                group.list = here;
            }
        }
    }

    fn open(&mut self, kind: GroupKind, op: Op) {
        let body = self.defines.take();
        if let Some(body) = body {
            self.ops.push(Op::Body(body));
        }
        self.ops.push(op);
        let open = self.here();
        self.groups.push(Group::new(kind, open, body));
    }

    /// Close the innermost group that `is_kind` accepts, and those in it.
    fn close(&mut self, is_kind: impl Fn(GroupKind) -> bool) {
        let Some(at) = self.groups.iter().rposition(|group| is_kind(group.kind)) else {
            return;
        };
        for group in self.groups.split_off(at).into_iter().rev() {
            self.ops.push(if group.kind == GroupKind::Array {
                Op::ArrayEnd
            } else {
                Op::Close
            });
            self.ops.extend(group.body.map(Op::BodyEnd));
            self.closed = Some(group.open);
        }
    }

    fn mark(&mut self, mark: Mark) {
        if !matches!(mark, Mark::Input(_) | Mark::Output(_)) {
            self.closed = None;
            self.input = None;
        }
        // The `(…)` of a pattern like `@(p|q)` is part of its word.
        if self.kind() == GroupKind::Pattern && mark != Mark::Keyword(Keyword::Esac) {
            if mark == Mark::Close {
                self.ops.push(Op::Arm);
                if let Some(group) = self.groups.last_mut() {
                    group.kind = GroupKind::Arm;
                }
                self.start(true);
            }
            return;
        }
        if self.kind() == GroupKind::Array && mark != Mark::Close {
            return;
        }
        match mark {
            Mark::And => self.link(Op::And),
            Mark::Or => self.link(Op::Or),
            Mark::Pipe => {
                if let Some(group) = self.groups.last_mut()
                    && !std::mem::replace(&mut group.piped, true)
                {
                    self.inserts.push((group.stage, Op::Stage));
                }
                self.ops.push(Op::Pipe);
            },
            Mark::End => self.end(),
            Mark::Background => {
                if let Some(group) = self.groups.last() {
                    self.inserts.push((group.list, Op::Background));
                }
                self.end();
            },
            Mark::Open => self.open(GroupKind::Subshell, Op::OpenSubshell),
            Mark::Close => {
                self.close(|kind| matches!(kind, GroupKind::Subshell | GroupKind::Array));
            },
            Mark::Keyword(keyword) => self.keyword(keyword),
            Mark::Not => self.negated = true,
            // A child shell, like the stages of a pipeline.
            Mark::Coproc => {
                if let Some(group) = self.groups.last_mut()
                    && !std::mem::replace(&mut group.piped, true)
                {
                    self.ops.push(Op::Stage);
                }
            },
            Mark::Case => self.open(GroupKind::Pattern, Op::Case),
            Mark::Function(name) => {
                self.defines = Some(self.names.len());
                self.names.push(name);
            },
            Mark::Array(array) => self.open(GroupKind::Array, Op::Array(array)),
            Mark::Input(input) => {
                if let Some(open) = self.closed {
                    let number = self.commands.len();
                    self.inserts.push((open, Op::Input(input, number)));
                } else {
                    // After the `)` of a `case` pattern.
                    self.input = Some(input);
                }
            },
            Mark::Output(outputs) => {
                self.ops.extend(self.closed.map(|_| Op::Output(outputs)));
            },
        }
    }

    fn link(&mut self, op: Op) {
        self.ops.push(op);
        self.start(false);
    }

    fn end(&mut self) {
        self.link(Op::End);
        self.start(true);
    }

    fn end_arm(&mut self, falls_through: bool) {
        self.ops.push(Op::ArmEnd { falls_through });
        if let Some(group) = self.groups.last_mut() {
            group.kind = GroupKind::Pattern;
        }
    }

    fn keyword(&mut self, keyword: Keyword) {
        match keyword {
            Keyword::OpenBrace => self.open(GroupKind::Brace, Op::OpenBrace),
            Keyword::If => self.open(GroupKind::If, Op::If),
            Keyword::Loop => {
                self.loops += 1;
                self.open(GroupKind::Loop, Op::Loop(self.loops));
            },
            Keyword::Then if self.kind() == GroupKind::If => self.ops.push(Op::Then),
            Keyword::Else if self.kind() == GroupKind::If => self.ops.push(Op::Else),
            Keyword::Do if self.kind() == GroupKind::Loop => self.ops.push(Op::Do),
            Keyword::Then | Keyword::Else | Keyword::Do => {},
            Keyword::CloseBrace => return self.close(|kind| kind == GroupKind::Brace),
            Keyword::Fi => return self.close(|kind| kind == GroupKind::If),
            Keyword::Done => return self.close(|kind| kind == GroupKind::Loop),
            Keyword::Esac => {
                return self.close(|kind| matches!(kind, GroupKind::Pattern | GroupKind::Arm));
            },
        }
        self.start(true);
    }

    fn command(&mut self, (pipeline, stage): (usize, usize), step: Step) {
        let mut marks = step.marks.into_iter().peekable();
        let mut in_case_head = false;
        while let Some(mark) = marks.next() {
            if let (Mark::Function(_), Some(name)) = (&mark, self.commands.last_mut())
                && self.ops.is_empty()
            {
                name.inert = true;
            }
            if let (Mark::Array(_), Some(command)) = (&mark, self.commands.last_mut()) {
                command.starts_array = true;
            }
            in_case_head = mark == Mark::Case;
            // `;;`, `;&` or `;;&`. Elsewhere no separator follows a `;`.
            let is_separator = |mark: &Mark| matches!(mark, Mark::End | Mark::Background);
            if mark == Mark::End
                && self.kind() == GroupKind::Arm
                && let Some(second) = marks.next_if(is_separator)
            {
                let mut falls_through = second == Mark::Background;
                while let Some(more) = marks.next_if(is_separator) {
                    falls_through |= more == Mark::Background;
                }
                self.end_arm(falls_through);
                continue;
            }
            self.mark(mark);
        }
        let inert = step.inert || (self.kind() == GroupKind::Pattern && !in_case_head);
        self.commands.push(Command {
            pipeline,
            stage,
            ops: std::mem::take(&mut self.ops),
            input: step.input.or_else(|| self.input.take()),
            inert,
            negated: std::mem::take(&mut self.negated),
            starts_array: false,
        });
    }
}

impl Program {
    /// `trailing` is the syntax after the last command.
    pub(super) fn new(
        pipelines: Vec<Pipeline>,
        steps: Vec<Vec<Step>>,
        trailing: Vec<Mark>,
    ) -> Self {
        let mut builder = Builder {
            groups: vec![Group::new(GroupKind::Top, (0, 0), None)],
            ..Builder::default()
        };
        for (pipeline, steps) in steps.into_iter().enumerate() {
            for (stage, step) in steps.into_iter().enumerate() {
                builder.command((pipeline, stage), step);
            }
        }
        // No pipeline has this number, so nothing runs here.
        let end = Step {
            marks: trailing,
            ..Step::default()
        };
        builder.command((pipelines.len(), 0), end);
        let Builder {
            mut commands,
            inserts,
            names,
            ..
        } = builder;
        let mut by_command: HashMap<usize, Vec<(usize, Op)>> = HashMap::new();
        for ((command, at), op) in inserts.into_iter().rev() {
            by_command.entry(command).or_default().push((at, op));
        }
        for (command, mut inserts) in by_command {
            let Some(command) = commands.get_mut(command) else {
                continue;
            };
            inserts.sort_by_key(|(at, _)| *at);
            let mut inserts = inserts.into_iter().peekable();
            let old = std::mem::take(&mut command.ops);
            for (at, op) in old.into_iter().enumerate() {
                while let Some((_, op)) = inserts.next_if(|(before, _)| *before <= at) {
                    command.ops.push(op);
                }
                command.ops.push(op);
            }
            command.ops.extend(inserts.map(|(_, op)| op));
        }
        let functions = function_bodies(&commands, &names);
        Self {
            pipelines,
            commands,
            names,
            functions,
        }
    }

    fn argv(&self, command: &Command) -> Option<&Argv> {
        self.pipelines
            .get(command.pipeline)?
            .commands
            .get(command.stage)
    }

    /// The pipelines right before the command `index` that have no command,
    /// only redirects: `> $F`.
    fn bare_pipelines_before(&self, index: usize) -> std::ops::Range<usize> {
        let start = index
            .checked_sub(1)
            .map_or(0, |before| self.commands[before].pipeline + 1);
        start..self.commands[index].pipeline.max(start)
    }

    /// Whether any command may set a variable or call a function, or a
    /// redirect has a target to work out.
    fn needs_walk(&self) -> bool {
        let sets = |argv: &Argv| {
            if argv.head.is_empty() {
                return !argv.env_assignments.is_empty();
            }
            let inner = unwrap_all_prefix_wrappers(argv);
            let head = &*head_basename(&inner.head);
            SETTING_BUILTINS.contains(&head) || DECLARING_BUILTINS.contains(&head)
        };
        let mut redirects = self.pipelines.iter().flat_map(|p| &p.redirects);
        !self.functions.is_empty()
            || redirects.any(|r| param::has_operator(&r.target))
            || self.pipelines.iter().flat_map(|p| &p.commands).any(sets)
    }

    /// What the commands of a pipeline from `command` on cost to copy.
    fn rest_cost(&self, command: &Command) -> usize {
        self.pipelines.get(command.pipeline).map_or(0, |pipeline| {
            let rest = pipeline.commands.iter().skip(command.stage);
            rest.map(argv_cost).sum::<usize>() + redirects_cost(&pipeline.redirects)
        })
    }
}

fn function_bodies(commands: &[Command], names: &[String]) -> HashMap<String, Vec<(Place, Place)>> {
    let mut starts: HashMap<usize, Place> = HashMap::new();
    let mut functions: HashMap<String, Vec<(Place, Place)>> = HashMap::new();
    for (i, command) in commands.iter().enumerate() {
        for (at, op) in command.ops.iter().enumerate() {
            match op {
                Op::Body(body) => {
                    starts.insert(*body, (i, at + 1));
                },
                Op::BodyEnd(body) => {
                    if let (Some(start), Some(name)) = (starts.get(body), names.get(*body)) {
                        let bodies = functions.entry(name.clone()).or_default();
                        bodies.push((*start, (i, at)));
                    }
                },
                _ => {},
            }
        }
    }
    functions
}

/// Builtins other than [`DECLARING_BUILTINS`] that change variables.
const SETTING_BUILTINS: &[&str] = &[
    "read",
    "mapfile",
    "readarray",
    "printf",
    "set",
    "shift",
    "unset",
    "shopt",
    "for",
    "select",
];

/// What happens to the changes made in a [`Frame`] when it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    /// A child shell: they are dropped.
    Subshell,
    /// A list in the background: the same, until its `&`.
    Background,
    /// A pipeline of several stages, each a child shell. zsh runs the last
    /// one in the shell itself, so what that one changes may stay.
    Pipeline,
    /// `a && b`, or `a || b`.
    List {
        is_or: bool,
    },
    Group,
    /// The branches of an `if` after its condition, or the arms of a `case`.
    Branches {
        in_else: bool,
    },
    Loop,
    /// A function call. Arguments and local variables are dropped.
    Call,
}

/// Whether a command with this redirect may not run, as with `< MISSING`.
fn may_fail(redirect: &Redirect) -> bool {
    redirect.op != RedirectOp::Heredoc
        && redirect.target != "/dev/null"
        && !redirect.target.starts_with("<(")
}

/// The values a variable had where a frame was left.
#[derive(Default)]
struct Reached {
    /// Out of [`Frame::exits`], how many times the variable had changed.
    exits: usize,
    /// The last of them.
    last: usize,
    order: usize,
    values: Vec<String>,
}

/// A part of the program that may be left in several places.
struct Frame {
    kind: FrameKind,
    /// A loop runs it again, in the same function call.
    in_loop: bool,
    /// The place before it was dead.
    started_dead: bool,
    /// Which loop a [`FrameKind::Loop`] is.
    loop_id: LoopId,
    /// How many ways out were seen.
    exits: usize,
    reached: HashMap<String, Reached>,
    /// Names a function call declared local, or the variable of a `for`.
    locals: Vec<String>,
    /// What a local variable of the call had while it was still global.
    globals: Assignments,
    /// The stdin around the frame, and what was written before it.
    outer_input: Output,
    outer_output: Option<Output>,
}

/// A loop, by its number and the function calls around it.
type LoopId = (usize, usize);

/// Values that an iteration of each loop leaves for the next one.
type Carried = HashMap<LoopId, HashMap<String, Vec<String>>>;

/// How often the program is read until no loop leaves new values. After
/// that the variables that still change may have any value.
const PASSES_MAX: usize = 3;

/// How many values a variable that keeps growing may hand to the next
/// iteration, where each is combined with all others.
const GROWING_MAX: usize = 8;

/// Function calls within calls that are followed.
const CALL_DEPTH_MAX: usize = 16;

/// How often one function may be in the calls being followed: a call it
/// makes to itself is read once.
const SAME_CALL_MAX: usize = 2;

/// Operands a function or a script knows to be empty beyond those given.
const OPERANDS_KNOWN: usize = 9;

/// List elements that an assignment to one (`A[7]=x`) may create.
const LIST_LEN_MAX: usize = 256;

type Assignments = Vec<(String, Vec<String>)>;

/// One pass of [`super::propagate_assignments`]: the readings of each
/// pipeline, as written or with `assumed_set` (see [`Vars`]).
pub(super) fn propagate(
    program: Program,
    limits: Limits<'_>,
    assumed_set: Option<Vec<String>>,
) -> Vec<Vec<Pipeline>> {
    let budget = limits.vars;
    if assumed_set.is_none() && !program.needs_walk() {
        let mut out: Vec<Vec<Pipeline>> = program.pipelines.into_iter().map(|p| vec![p]).collect();
        let commands = out.iter_mut().flatten().flat_map(|p| &mut p.commands);
        let vars = Vars::default();
        for command in commands {
            name_plainly(command);
            inherit_env(command, Environment::Exported(&vars), limits);
        }
        if budget.overflowed.take() {
            report_overflow(&mut out);
        }
        return out;
    }
    let (left, overflowed) = (budget.left.get(), budget.overflowed.get());
    let mut carried = Carried::new();
    let mut pass = 0;
    loop {
        // Only the last pass counts, so each starts with the same budget.
        budget.left.set(left);
        budget.overflowed.set(overflowed);
        let mut walker = Walker::new(&program, limits, std::mem::take(&mut carried));
        walker.vars.assumed_set.clone_from(&assumed_set);
        let found = walker.run((0, 0), (program.commands.len(), 0));
        let grown = std::mem::take(&mut walker.grown);
        carried = walker.carried;
        if !grown.is_empty() && pass < PASSES_MAX {
            pass += 1;
            if pass == PASSES_MAX {
                for (id, name) in grown {
                    let values = carried.entry(id).or_default().entry(name.clone());
                    values.or_default().push(unknown_value(&name));
                }
            }
            continue;
        }
        let mut out: Vec<Vec<Pipeline>> = vec![Vec::new(); program.pipelines.len()];
        for (pipeline, readings) in found {
            out[pipeline] = readings;
        }
        for (readings, pipeline) in out.iter_mut().zip(program.pipelines) {
            if readings.is_empty() {
                readings.push(pipeline);
            }
        }
        if budget.overflowed.take() {
            report_overflow(&mut out);
        }
        return out;
    }
}

/// `X=…` for an `X+=…` before a command, where `X` has no known value.
fn name_plainly(argv: &mut Argv) {
    for assignment in &mut argv.env_assignments {
        if assignment.key.ends_with('+') {
            assignment.key.pop();
        }
    }
}

/// Make the line one that is not known in full.
pub(super) fn report_overflow(readings: &mut [Vec<Pipeline>]) {
    if let Some(cmd) = readings
        .iter_mut()
        .flatten()
        .find_map(|pipeline| pipeline.commands.first_mut())
    {
        cmd.subst_argv.push(unresolved());
    }
}

/// The text that stands for a value of `name` that is not known.
pub(super) fn unknown_value(name: &str) -> String {
    format!("${{{name}}}")
}

struct Walker<'a> {
    program: &'a Program,
    limits: Limits<'a>,
    vars: Vars,
    /// One for each log in [`Vars::logs`].
    frames: Vec<Frame>,
    calls: Vec<&'a str>,
    /// Function definitions around this place. What they call is read where
    /// they are called.
    definitions: usize,
    /// A call did not fit the budget; the rest of this pipeline follows none.
    gave_up: bool,
    carried: Carried,
    /// Which of them the current pass added to.
    grown: Vec<(LoopId, String)>,
    /// The `NAME=` of the current command has its value in the next one.
    starts_array: bool,
    /// Variables set to a value made from their own.
    growing: HashSet<String>,
    /// Variables that were declared `readonly` somewhere.
    readonly: HashSet<String>,
    /// Variables that a `local` without a value made empty.
    blank: HashSet<String>,
    /// The elements read so far of the array literal around this place.
    array: Option<(&'a Array, Vec<Vec<String>>)>,
    /// The stdin here.
    input: Output,
    /// What this stage wrote so far, while a later one may read it.
    output: Option<Output>,
    /// The last command was a plain assignment, which cannot fail.
    cannot_fail: bool,
    /// An `exit`, `return` or `break` ran: no way on starts here.
    is_dead: bool,
}

/// The pipeline being put together.
struct Current {
    pipeline: usize,
    redirects: Vec<Redirect>,
    variants: Vec<Variant>,
    unread: usize,
}

impl<'a> Walker<'a> {
    fn new(program: &'a Program, limits: Limits<'a>, carried: Carried) -> Self {
        Self {
            program,
            limits,
            vars: Vars::default(),
            frames: Vec::new(),
            calls: Vec::new(),
            definitions: 0,
            gave_up: false,
            carried,
            grown: Vec::new(),
            starts_array: false,
            growing: HashSet::new(),
            readonly: HashSet::new(),
            blank: HashSet::new(),
            array: None,
            input: Output::unknown(),
            output: None,
            cannot_fail: false,
            is_dead: false,
        }
    }

    /// Run the program between two places. Returns the readings of each
    /// pipeline in it, by its number.
    fn run(&mut self, from: Place, to: Place) -> Vec<(usize, Vec<Pipeline>)> {
        let depth = self.frames.len();
        let program = self.program;
        let mut out = Vec::new();
        let mut current: Option<Current> = None;
        for (i, command) in program.commands.iter().enumerate().skip(from.0) {
            let end = if i == to.0 { to.1 } else { command.ops.len() };
            let start = if i == from.0 { from.1 } else { 0 };
            let bare = program.bare_pipelines_before(i);
            let mut bare: Vec<_> = bare.map(|p| (p, self.redirects(p))).collect();
            for op in command.ops.get(start..end).unwrap_or_default() {
                self.op(op);
            }
            for (pipeline, redirects) in &mut bare {
                // `(F=a) > $F`: the ops end the group.
                let after = self.redirects(*pipeline);
                if after != *redirects {
                    redirects.extend(after);
                }
            }
            out.extend(bare.into_iter().map(|(pipeline, redirects)| {
                let commands = Vec::new();
                (
                    pipeline,
                    vec![Pipeline {
                        commands,
                        redirects,
                    }],
                )
            }));
            if i == to.0 || program.argv(command).is_none() {
                break;
            }
            if let Some(done) = current.take_if(|c| c.pipeline != command.pipeline) {
                out.push(self.finish_pipeline(done));
            }
            let current = current.get_or_insert_with(|| Current {
                pipeline: command.pipeline,
                redirects: self.redirects(command.pipeline),
                variants: vec![Variant::default()],
                unread: program.rest_cost(command),
            });
            self.command(command, current);
            if self.set_defaults() {
                // `echo ${F:=a} > $F`: the words come before the redirects.
                current.redirects.extend(self.redirects(command.pipeline));
            }
        }
        out.extend(current.map(|done| self.finish_pipeline(done)));
        // Every group of a function body is closed in it.
        debug_assert!(self.calls.is_empty() || self.frames.len() == depth);
        out
    }

    /// The redirects of a pipeline, with what their targets may be here.
    fn redirects(&self, pipeline: usize) -> Vec<Redirect> {
        let redirects = &self.program.pipelines[pipeline].redirects;
        expand_targets(redirects, &self.vars, &[], self.limits.vars)
    }

    /// Carry out the `${X:=w}` seen since the last call, if any.
    fn set_defaults(&mut self) -> bool {
        let defaults = self.vars.defaults.take();
        let any = !defaults.is_empty();
        for (name, values) in defaults {
            self.store(self.assigned(&name, values), false);
        }
        any
    }

    fn finish_pipeline(&mut self, done: Current) -> (usize, Vec<Pipeline>) {
        let mut readings: Vec<Pipeline> = done
            .variants
            .into_iter()
            .map(|variant| Pipeline {
                commands: variant.stages,
                redirects: done.redirects.clone(),
            })
            .collect();
        if self.calls.is_empty() {
            self.gave_up = false;
            if self.limits.vars.overflowed.take() {
                report_overflow(std::slice::from_mut(&mut readings));
            }
        }
        (done.pipeline, readings)
    }

    fn op(&mut self, op: &'a Op) {
        let cannot_fail = std::mem::take(&mut self.cannot_fail);
        match op {
            Op::Stage => {
                self.push(FrameKind::Pipeline, 0);
                self.output = Some(Output::default());
            },
            Op::Pipe => {
                self.settle(|kind| matches!(kind, FrameKind::Pipeline));
                self.vars.undo();
                self.is_dead = false;
                self.input = self.output.replace(Output::default()).unwrap_or_default();
            },
            Op::Background => self.push(FrameKind::Background, 0),
            Op::And | Op::Or => self.link(*op == Op::Or, cannot_fail),
            Op::End => self.end_list(),
            Op::OpenSubshell => self.push(FrameKind::Subshell, 0),
            Op::OpenBrace | Op::If | Op::Case => self.push(FrameKind::Group, 0),
            Op::Then => {
                self.end_list();
                self.push(FrameKind::Branches { in_else: false }, 0);
            },
            Op::Else => {
                self.end_list();
                self.next_branch();
                if let Some(frame) = self.frames.last_mut()
                    && let FrameKind::Branches { in_else } = &mut frame.kind
                {
                    *in_else = true;
                }
            },
            Op::Arm => {
                if !matches!(self.top(), Some(FrameKind::Branches { .. })) {
                    self.push(FrameKind::Branches { in_else: false }, 0);
                }
            },
            Op::ArmEnd { falls_through } => {
                self.end_list();
                if *falls_through {
                    // The next arm also runs when its own pattern matches.
                    if let Some(frame) = self.frames.last_mut() {
                        frame.exits += 1;
                    }
                    self.finish();
                } else {
                    self.next_branch();
                }
            },
            Op::Do => {
                self.end_list();
                self.leave(self.frames.len().wrapping_sub(1));
            },
            Op::Loop(id) => self.open_loop((*id, self.calls.len())),
            Op::Close => self.close(),
            Op::Body(_) => {
                self.push(FrameKind::Subshell, 0);
                self.forget_operands();
                self.definitions += 1;
            },
            Op::BodyEnd(_) => {
                self.finish();
                self.definitions -= 1;
            },
            Op::Array(array) => self.array = Some((array, Vec::new())),
            Op::ArrayEnd => self.end_array(),
            Op::Input(input, _) => self.input = self.read_input(input),
            Op::Output(_) => {},
        }
    }

    fn top(&self) -> Option<FrameKind> {
        self.frames.last().map(|frame| frame.kind)
    }

    fn push(&mut self, kind: FrameKind, exits: usize) {
        let in_loop = match kind {
            FrameKind::Loop => true,
            FrameKind::Call => false,
            _ => self.is_in_loop(),
        };
        self.vars.logs.push(HashMap::new());
        self.frames.push(Frame {
            kind,
            in_loop,
            // Read what is in it like any other code all the same.
            started_dead: std::mem::take(&mut self.is_dead),
            loop_id: LoopId::default(),
            exits,
            reached: HashMap::new(),
            locals: Vec::new(),
            globals: Assignments::new(),
            outer_input: self.input.clone(),
            outer_output: if kind == FrameKind::Pipeline {
                self.output.take()
            } else {
                None
            },
        });
    }

    /// Finish the lists and pipelines on top, up to one that `stays`.
    fn settle(&mut self, stays: impl Fn(FrameKind) -> bool) {
        while let Some(
            kind @ (FrameKind::Pipeline | FrameKind::List { .. } | FrameKind::Background),
        ) = self.top()
            && !stays(kind)
        {
            self.finish();
        }
    }

    fn end_list(&mut self) {
        self.settle(|_| false);
    }

    fn link(&mut self, is_or: bool, cannot_fail: bool) {
        self.settle(|kind| !matches!(kind, FrameKind::Pipeline));
        match self.top() {
            // `a && b && c`: `b` failing is one more way out.
            Some(FrameKind::List { is_or: false }) if !is_or => {
                if !cannot_fail {
                    self.leave(self.frames.len() - 1);
                }
                return;
            },
            Some(FrameKind::List { .. }) => self.finish(),
            _ => {},
        }
        if !is_or && cannot_fail {
            return;
        }
        self.push(FrameKind::List { is_or }, 1);
    }

    /// One way through the branches ends; the next starts where it did.
    fn next_branch(&mut self) {
        if let Some(FrameKind::Branches { .. }) = self.top() {
            self.leave(self.frames.len() - 1);
            self.vars.undo();
            self.is_dead = false;
        }
    }

    fn close(&mut self) {
        self.end_list();
        while let Some(FrameKind::Branches { in_else }) = self.top() {
            // Without an `else`, or a pattern that matches, none runs.
            if !in_else {
                self.next_branch();
            }
            self.finish();
        }
        if self.top() == Some(FrameKind::Loop) {
            self.carry();
        }
        self.finish();
    }

    fn open_loop(&mut self, id: LoopId) {
        self.push(FrameKind::Loop, 1);
        if let Some(frame) = self.frames.last_mut() {
            frame.loop_id = id;
        }
        for (name, mut values) in self.carried.get(&id).cloned().unwrap_or_default() {
            if let Some(now) = self.vars.by_name.get(&name) {
                values.splice(..0, now.values.iter().cloned());
            }
            self.vars.set(name, unique(values));
        }
    }

    /// Note what this iteration of the innermost loop leaves for the next.
    fn carry(&mut self) {
        let (Some(frame), Some(log)) = (self.frames.last(), self.vars.logs.last()) else {
            return;
        };
        let id = frame.loop_id;
        let budget = self.limits.vars;
        let carried = self.carried.entry(id).or_default();
        for (name, before) in log {
            if frame.locals.contains(name) {
                continue;
            }
            let now = self.vars.by_name.get(name).map(|v| v.values.as_slice());
            let left = frame.reached.get(name).map(|r| r.values.as_slice());
            let before = before.as_ref().map_or(&[][..], |v| v.values.as_slice());
            let known = carried.get(name).map_or(&[][..], Vec::as_slice);
            let known: HashSet<&String> = before.iter().chain(known).collect();
            let mut new: Vec<String> = [now, left]
                .into_iter()
                .flatten()
                .flatten()
                .filter(|value| !known.contains(value))
                .cloned()
                .collect();
            if self.growing.contains(growing_name(name)) {
                // `i=$(($i+1))` stays a number.
                new.retain(|value| !value.contains("$(("));
            }
            if new.is_empty() {
                continue;
            }
            if self.growing.contains(growing_name(name)) {
                // `X=$X$d` has a new value every time: after one more round
                // it may be anything.
                if carried.contains_key(name) {
                    continue;
                }
                if new.len() > GROWING_MAX {
                    new.clear();
                }
                new.push(unknown_value(name));
            }
            if !budget.take(new.iter().map(String::len).sum(), budget.reserve()) {
                return;
            }
            carried.entry(name.clone()).or_default().extend(new);
            self.grown.push((id, name.clone()));
        }
    }

    /// The frame at `at` may be left here.
    fn leave(&mut self, at: usize) {
        if self.is_dead {
            return;
        }
        let Some(frame) = self.frames.get_mut(at) else {
            return;
        };
        frame.exits += 1;
        let budget = self.limits.vars;
        let reserve = budget.reserve();
        for name in self.vars.logs[at..].iter().flat_map(HashMap::keys) {
            let Some(variable) = self.vars.by_name.get(name) else {
                continue;
            };
            if !budget.take(variable.cost(), reserve) {
                return;
            }
            let reached = frame.reached.entry(name.clone()).or_default();
            if reached.last == frame.exits {
                continue;
            }
            reached.last = frame.exits;
            reached.exits += 1;
            reached.order = reached.order.max(variable.order);
            reached.values.extend(variable.values_or_unknown(name));
        }
    }

    /// End the innermost frame.
    fn finish(&mut self) {
        let last = self.frames.len().wrapping_sub(1);
        let Some(kind) = self.top() else {
            return;
        };
        match kind {
            FrameKind::Subshell | FrameKind::Background => self.vars.undo(),
            FrameKind::Pipeline => {
                self.leave(last);
                if let Some(frame) = self.frames.last_mut() {
                    frame.exits += 1;
                }
            },
            _ if self.frames.last().is_some_and(|f| f.exits > 0) => self.leave(last),
            _ => {},
        }
        let Some(frame) = self.frames.pop() else {
            return;
        };
        let was_dead = self.is_dead;
        let is_child = matches!(
            kind,
            FrameKind::Subshell | FrameKind::Background | FrameKind::Pipeline
        );
        self.is_dead = frame.started_dead || (was_dead && frame.exits == 0 && !is_child);
        self.input = frame.outer_input;
        if kind == FrameKind::Pipeline {
            let own = self.output.take().unwrap_or_default();
            self.output = frame.outer_output.map(|mut outer| {
                outer.add(own);
                outer
            });
        }
        let mut entry = self.vars.logs.pop().unwrap_or_default();
        let mut reached: Vec<(String, Reached)> = frame.reached.into_iter().collect();
        if kind == FrameKind::Call {
            let is_dropped = |name: &String| {
                is_operand(name) || frame.locals.iter().any(|local| local == base_name(name))
            };
            for (name, before) in entry.extract_if(|name, _| is_dropped(name)) {
                self.vars.end(name, before);
            }
            reached.retain(|(name, _)| !is_dropped(name));
        }
        reached.sort_by(|a, b| a.0.cmp(&b.0));
        let budget = self.limits.vars;
        let reserve = budget.reserve();
        for (name, mut reached) in reached {
            let changed = entry.remove(&name);
            let now = self.vars.by_name.get(&name);
            let order = now.map_or(0, |v| v.order).max(reached.order);
            let before = changed.as_ref().map_or(now, Option::as_ref);
            if reached.exits < frame.exits
                && let Some(before) = before
                && budget.take(before.cost(), reserve)
            {
                let values = before.values_or_unknown(&name);
                reached.values.splice(..0, values.collect::<Vec<_>>());
            }
            if let Some(before) = changed {
                self.vars.put(name.clone(), before);
            }
            self.vars.set_at(name, unique(reached.values), order);
        }
        if was_dead && frame.exits > 0 {
            // Every way out was before these changes.
            for (name, before) in entry {
                self.vars.put(name, before);
            }
        } else {
            self.vars.keep(entry);
        }
        self.store(frame.globals, true);
    }

    fn expand(&self, word: &str) -> Vec<String> {
        expand_known_vars(word, &self.vars, &[], self.limits.vars).texts
    }

    fn read_input(&self, input: &Input) -> Output {
        let mut input = input.output.clone();
        for part in &mut input.text {
            part.text = self.expand(&part.text).join("\n");
        }
        input
    }

    /// Run one command of the pipeline `current`.
    fn command(&mut self, command: &'a Command, current: &mut Current) {
        let Some(source) = self.program.argv(command) else {
            return;
        };
        let budget = self.limits.vars;
        let cost = argv_cost(source);
        current.unread = current.unread.saturating_sub(cost);
        if !self.calls.is_empty() && !budget.take(cost, budget.reserve()) {
            self.gave_up = true;
            return;
        }
        let in_array = self.array.is_some();
        self.starts_array = command.starts_array;
        let mut cmd = source.clone();
        let plain = (cmd.head.is_empty() && !in_array && !command.inert)
            .then(|| std::mem::take(&mut cmd.env_assignments));
        let brought_back = if runs_text_from_elsewhere(source) {
            self.vars.bring_back(budget)
        } else {
            Vec::new()
        };
        if self.vars.by_name.is_empty() && self.vars.assumed_set.is_none() {
            if !in_array {
                name_plainly(&mut cmd);
            }
            let only = &mut current.variants[0];
            only.cost += cost;
            only.origins = (0..=cmd.args.len()).collect();
            only.stages.push(cmd);
        } else {
            let scope = Scope {
                vars: &self.vars,
                limits: self.limits,
                splits: in_array || matches!(source.head.as_str(), "for" | "select"),
            };
            let variants = std::mem::take(&mut current.variants);
            current.variants = add_stage(variants, &cmd, scope, current.unread);
        }
        for (name, before) in brought_back {
            self.vars.put(name, before);
        }
        if !in_array && !command.inert {
            for variant in &mut current.variants {
                variant.inherit(&self.vars, self.limits);
            }
        }
        let words = std::iter::once(&source.head).chain(&source.args);
        let words = words.map(String::as_str);
        if let Some(name) = self.array.as_ref().map(|(array, _)| array.name.as_str()) {
            self.note_growing(name, words);
        } else if source.head == "set" {
            self.note_growing("@", words);
        }
        let variants = &mut current.variants;
        if let Some((_, elements)) = &mut self.array {
            let from = elements.len();
            for variant in variants.iter() {
                let mut at = from;
                for (index, values) in array_elements(variant) {
                    at = index.unwrap_or(at);
                    if elements.len() <= at {
                        elements.resize(at + 1, Vec::new());
                    }
                    elements[at].extend(values);
                    at += 1;
                }
            }
            return;
        }
        if command.inert {
            return;
        }
        if let Some(plain) = plain {
            self.cannot_fail = source.subst_argv.is_empty() && !command.negated;
            let assigned = self.assign_in_order(plain);
            if let Some(stage) = variants[0].stages.last_mut() {
                stage.env_assignments = assigned;
            }
            return;
        }
        let own_input = command.input.as_ref().map(|input| self.read_input(input));
        let outer_input = own_input.map(|own| std::mem::replace(&mut self.input, own));
        self.record_assignments(command.pipeline, source, variants);
        self.leave_early(command.pipeline, variants);
        self.call_functions(variants);
        if let Some(mut output) = self.output.take() {
            for variant in variants.iter() {
                let Some(argv) = variant.stages.last() else {
                    continue;
                };
                // What a function writes was added by the commands in it.
                if self.program.functions.contains_key(&argv.head) && !self.gave_up {
                    continue;
                }
                let written = written_by(&unwrap_all_prefix_wrappers(argv), &self.input);
                let size = written.text.iter().map(|part| part.text.len()).sum();
                if budget.take(size, budget.reserve()) {
                    output.add(written);
                }
            }
            self.output = Some(output);
        }
        if let Some(outer_input) = outer_input {
            self.input = outer_input;
        }
    }

    /// `break` and `return` carry the values of this place out of a loop or
    /// a function, and nothing goes on here after them or an `exit`.
    fn leave_early(&mut self, pipeline: usize, variants: &[Variant]) {
        let [Variant { stages, .. }] = variants else {
            return;
        };
        let Some(argv) = stages.last() else {
            return;
        };
        let inner = unwrap_all_prefix_wrappers(argv);
        let out_of = match inner.head.as_str() {
            "break" | "continue" => FrameKind::Loop,
            "return" => FrameKind::Call,
            "exit" => FrameKind::Group,
            _ => return,
        };
        // `break 2` leaves two loops, and none around the function call.
        let levels = match inner.args.as_slice() {
            _ if out_of == FrameKind::Call => 1,
            [] => 1,
            [levels] => levels.parse().unwrap_or(usize::MAX),
            _ => usize::MAX,
        };
        let call = self.frames.iter().rposition(|f| f.kind == FrameKind::Call);
        let left: Vec<usize> = (call.unwrap_or(0)..self.frames.len())
            .rev()
            .filter(|at| inner.head != "exit" && self.frames[*at].kind == out_of)
            .take(levels)
            .collect();
        // With arguments or redirects that make them fail, they do nothing.
        let is_status = |arg: &String| arg == "$?" || arg.bytes().all(|b| b.is_ascii_digit());
        let is_sure = argv.head == inner.head
            && argv.env_assignments.is_empty()
            && self.program.pipelines[pipeline].redirects.is_empty()
            && !self.program.functions.contains_key(&argv.head)
            && match argv.args.as_slice() {
                [] => true,
                [status] => out_of != FrameKind::Loop && is_status(status),
                _ => false,
            };
        for at in &left {
            self.leave(*at);
        }
        self.is_dead |= is_sure && (!left.is_empty() || argv.head == "exit");
    }

    /// Run the assignments of a command without a name in order: `Y=$X`
    /// sees the `X=/` before it. Returns them as `env_entries` does.
    fn assign_in_order(&mut self, assignments: Vec<EnvAssignment>) -> Vec<EnvAssignment> {
        let mut out = Vec::with_capacity(assignments.len());
        for assignment in assignments {
            let key = plain_target(&assignment.key);
            let text = self.vars.assigned_text(&assignment);
            self.note_growing(key, [text.as_ref()]);
            let values = self.assigned_values(&assignment);
            self.set_defaults();
            self.blank.remove(key);
            out.extend(values.iter().map(|value| EnvAssignment {
                key: key.to_string(),
                value: value.clone(),
            }));
            self.store(self.assigned(key, values), false);
        }
        out
    }

    /// The values `assignment` may give, with a `"$*"` in it as one text.
    fn assigned_values(&self, assignment: &EnvAssignment) -> Vec<String> {
        let text = self.vars.assigned_text(assignment);
        let joined = self.join_lists(&text);
        let mut values = self.expand(&text);
        values.extend(joined.into_iter().flat_map(|text| self.expand(&text)));
        unique(values)
    }

    /// `text` with one value of each element for every `$*` and `${A[@]}`,
    /// or `None` when it has no known list.
    fn join_lists(&self, text: &str) -> Option<String> {
        let mut joined = None;
        for (span, name) in var_refs(text).collect::<Vec<_>>().into_iter().rev() {
            let list = match name {
                "@" | "*" => Some("@"),
                _ => name
                    .strip_suffix("[@]")
                    .or_else(|| name.strip_suffix("[*]")),
            };
            let Some((list, len)) = list.and_then(|l| Some((l, self.vars.list_len(l)?))) else {
                continue;
            };
            let budget = self.limits.vars;
            let all = self.vars.values(&all_name(list));
            if !budget.take(all.iter().map(String::len).sum(), budget.reserve()) {
                continue;
            }
            let elements = (0..len).map(|i| {
                let name = element_name(list, i);
                let values = self.vars.values(&name).into_iter();
                values.last().unwrap_or_else(|| unknown_value(&name))
            });
            let elements = elements.collect::<Vec<_>>().join(" ");
            joined
                .get_or_insert_with(|| text.to_string())
                .replace_range(span, &elements);
        }
        joined
    }

    /// Set variables. With `is_weak` the command may not have run, or may
    /// have failed: the old values stay possible.
    fn store(&mut self, assignments: Assignments, is_weak: bool) {
        for (name, mut values) in assignments {
            if (is_weak || self.readonly.contains(base_name(&name)))
                && let Some(old) = self.vars.by_name.get(&name)
            {
                if values.is_empty() {
                    values.push(unknown_value(&name));
                }
                values.splice(..0, old.values_or_unknown(&name).collect::<Vec<_>>());
                values = unique(values);
            }
            self.vars.set(name, values);
        }
    }

    /// Everything that changes when `target` (`X` or `X[1]`) is set.
    fn assigned(&self, target: &str, values: Vec<String>) -> Assignments {
        if self.starts_array && values.iter().all(String::is_empty) {
            return Vec::new();
        }
        let element = target.strip_suffix(']').and_then(|t| t.split_once('['));
        let (list, index) = element.unwrap_or((target, "0"));
        let len = self.vars.list_len(list);
        if element.is_none() && len.is_none() {
            return vec![(target.to_string(), values)];
        }
        let budget = self.limits.vars;
        let mut all = self.vars.values(&all_name(list));
        let fits = budget.take(all.iter().map(String::len).sum(), budget.reserve());
        all.extend(values.iter().cloned());
        let mut out = Vec::new();
        if fits {
            out.push((all_name(list), unique(all)));
        }
        if let Some(index) = element_index(index) {
            let len = len.unwrap_or(0).max(index + 1);
            out.push((len_name(list), vec![len.to_string()]));
            out.push((element_name(list, index), values));
        } else {
            // It may be any of them.
            for i in 0..len.unwrap_or(0) {
                let name = element_name(list, i);
                let old = self.vars.values(&name);
                let cost = old.iter().chain(&values).map(String::len).sum();
                if !budget.take(cost, budget.reserve()) {
                    break;
                }
                out.push((name, unique([old, values.clone()].concat())));
            }
        }
        out
    }

    /// The assignments that make `elements` the list `list`, after the
    /// first `kept` ones it has.
    fn list(&self, list: &str, kept: usize, elements: Vec<Vec<String>>) -> Assignments {
        let old = self.vars.list_len(list).unwrap_or(0);
        let len = kept + elements.len();
        let mut all = if kept > 0 {
            let plain = self.vars.list_len(list).is_none();
            self.vars.values(&if plain {
                list.to_string()
            } else {
                all_name(list)
            })
        } else {
            Vec::new()
        };
        all.extend(elements.iter().flatten().cloned());
        let known = old.max(if list == "@" { OPERANDS_KNOWN } else { 1 });
        let blanks = (len..known).map(|_| vec![String::new()]);
        let mut out: Assignments = elements
            .into_iter()
            .chain(blanks)
            .enumerate()
            .map(|(i, values)| (element_name(list, kept + i), values))
            .collect();
        out.push((len_name(list), vec![len.to_string()]));
        if list == "@" {
            out.push(("*".to_string(), all.clone()));
        }
        out.push((all_name(list), all));
        out
    }

    fn end_array(&mut self) {
        let Some((array, elements)) = self.array.take() else {
            return;
        };
        let name = array.name.as_str();
        let kept = if array.appends {
            // `X=a; X+=(b)` keeps the plain value as the first element.
            let plain = self.vars.by_name.get(name);
            let plain = plain.is_some_and(|v| v.values.iter().any(|value| !value.is_empty()));
            self.vars.list_len(name).unwrap_or_else(|| plain.into())
        } else {
            0
        };
        let budget = self.limits.vars;
        let old = self.vars.values(&all_name(name));
        let cost = elements.iter().flatten().chain(&old).map(String::len).sum();
        if budget.take(cost, budget.reserve()) {
            self.store(self.list(name, kept, elements), false);
        }
    }

    /// The operands of a caller are not those of the function.
    fn forget_operands(&mut self) {
        if let Some(len) = self.vars.list_len("@") {
            let operands = (0..len.max(OPERANDS_KNOWN)).map(|i| element_name("@", i));
            let names = operands.chain([len_name("@"), "@".to_string(), "*".to_string()]);
            for name in names {
                self.vars.set(name, Vec::new());
            }
        }
    }

    /// Record what the last stage of each variant assigns. A name keeps the
    /// values of all variants, and within one variant the last assignment.
    fn record_assignments(&mut self, pipeline: usize, source: &Argv, variants: &[Variant]) {
        let mut assigned: Assignments = Vec::new();
        // Where in `assigned` a name is, and the variant that set it last.
        let mut latest: HashMap<String, (usize, usize)> = HashMap::new();
        for (i, variant) in variants.iter().enumerate() {
            for (name, mut values) in self.assignments_of(source, variant) {
                match latest.get_mut(&name) {
                    Some((at, by)) if *by != i => {
                        assigned[*at].1.append(&mut values);
                        *by = i;
                    },
                    _ => {
                        latest.insert(name.clone(), (assigned.len(), i));
                        assigned.push((name, values));
                    },
                }
            }
        }
        let redirects = &self.program.pipelines[pipeline].redirects;
        let is_weak = redirects.iter().any(may_fail)
            || !variants.iter().all(|variant| self.runs_builtin(variant));
        self.store(assigned, is_weak);
        for variant in variants {
            self.note_attributes(variant);
        }
    }

    /// Whether the last stage names a builtin directly: `env unset X` and
    /// `/bin/unset X` change nothing, nor may a function of that name.
    fn runs_builtin(&self, variant: &Variant) -> bool {
        variant.stages.last().is_none_or(|argv| {
            is_builtin(argv)
                && !self
                    .program
                    .functions
                    .contains_key(&unwrap_all_prefix_wrappers(argv).head)
        })
    }

    /// Note the variables that are `readonly` from here on, and those that
    /// `.` and `eval` may have set.
    fn note_attributes(&mut self, variant: &Variant) {
        let Some(argv) = variant.stages.last() else {
            return;
        };
        let cmd = unwrap_all_prefix_wrappers(argv);
        match &*head_basename(&cmd.head) {
            "." | "source" | "eval" => {
                for name in &self.blank {
                    if self.vars.values(name) == [""] {
                        self.vars.set(name.clone(), Vec::new());
                    }
                }
            },
            head @ ("readonly" | "declare" | "typeset" | "export")
                if head == "readonly" || cmd.flags().any(|flag| flag.contains('r')) =>
            {
                let names = cmd.args.iter().map(|arg| {
                    let target = split_assignment(arg).map_or(arg.as_str(), |(target, _)| target);
                    base_name(plain_target(target)).to_string()
                });
                self.readonly.extend(names);
            },
            _ => {},
        }
    }

    fn assignments_of(&mut self, source: &Argv, variant: &Variant) -> Assignments {
        let Some(cmd) = variant.stages.last() else {
            return Vec::new();
        };
        // `command export D=/` / `builtin set -- /` still run the builtin.
        let cmd = unwrap_all_prefix_wrappers(cmd);
        match &*head_basename(&cmd.head) {
            head if DECLARING_BUILTINS.contains(&head) => {
                let mut out = self.declared(head, variant, &cmd);
                // Its words already have a `"$*"` taken apart.
                for (target, text) in source.args.iter().filter_map(|arg| split_assignment(arg)) {
                    let known = out
                        .iter_mut()
                        .rfind(|(name, _)| name == plain_target(target));
                    if let Some(((_, values), joined)) = known.zip(self.join_lists(text)) {
                        values.extend(self.expand(&joined));
                    }
                }
                out
            },
            // Every `read` of a pipeline copies the same here-string, hence
            // the budget.
            "read" => {
                let input = self.affordable_input();
                self.read(&cmd, input)
            },
            "mapfile" | "readarray" => {
                let (_, names) = split_options(&cmd.args, "dnOsuCc");
                let name = names.first().map_or("MAPFILE", String::as_str);
                let input = self.affordable_input();
                if input.text.is_empty() {
                    return self.unknown(name);
                }
                let parts = input.into_text();
                let lines = parts.iter().flat_map(|part| lines_of(&part.text));
                self.list(name, 0, lines.map(|line| vec![line.to_string()]).collect())
            },
            "printf" => {
                let (options, operands) = split_options(&cmd.args, "v");
                let (Some(('v', name)), [format, args @ ..]) = (options.last(), operands) else {
                    return Vec::new();
                };
                let mut values = vec![render_printf(format, args)];
                // Several values of one variable look like arguments.
                values.extend(args.iter().map(|arg| render_printf(format, &[arg])));
                self.assigned(name, unique(values))
            },
            // `shopt -so allexport` is `set -o allexport`.
            "shopt" => {
                if cmd.args.iter().any(|a| a == "allexport") {
                    // Without `-s` or `-u` it only asks for the state.
                    let has = |flag| cmd.flags().any(|o| short_flag_cluster_contains(o, flag));
                    self.set_allexport(has('s') || (self.vars.allexport && !has('u')));
                }
                Vec::new()
            },
            "set" => {
                if let Some(on) = sets_allexport(&cmd.args) {
                    self.set_allexport(on);
                }
                let Some(from) = set_operands(&cmd.args) else {
                    return Vec::new();
                };
                self.list("@", 0, args_by_source(variant, &cmd, from))
            },
            "shift" => self.shifted(&cmd),
            "unset" => {
                let (options, names) = split_options(&cmd.args, "");
                if options.iter().any(|(letter, _)| *letter == 'f') {
                    return Vec::new();
                }
                // It fails for a `readonly` one, so the value stays possible.
                let known = names.iter().filter_map(|name| {
                    let values = &self.vars.by_name.get(name)?.values;
                    let blank = std::iter::once(String::new());
                    (!values.is_empty() && self.vars.list_len(name).is_none())
                        .then(|| (name.clone(), values.iter().cloned().chain(blank).collect()))
                });
                known.collect()
            },
            "for" | "select" => self.loop_variable(&cmd),
            _ => Vec::new(),
        }
    }

    /// `set -a` or `set +a`. In a group the latter may not hold after it.
    fn set_allexport(&mut self, on: bool) {
        self.vars.allexport = on || (self.vars.allexport && !self.frames.is_empty());
    }

    fn declared(&mut self, head: &str, variant: &Variant, cmd: &Argv) -> Assignments {
        let mut out = Assignments::new();
        // `export X={a,b}` is `export X=a X=b`, and comes with the word as
        // written, which bash does not assign.
        let mut previous: Option<(String, Vec<String>)> = None;
        if declares_exported(head, &cmd.args) {
            // `A=0 export A` keeps the value.
            out.extend(prefix_assignments(cmd));
            for arg in &cmd.args {
                let target = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
                self.vars.export(plain_target(target));
            }
        }
        let is_global = cmd.flags().any(|flag| flag.contains('g'));
        let is_local = matches!(head, "local" | "declare" | "typeset") && !is_global;
        for texts in args_by_source(variant, cmd, 0) {
            let mut targets: Vec<(String, Vec<String>)> = Vec::new();
            for text in &texts {
                let (target, value) = match split_assignment(text) {
                    Some((target, value)) => (target, value),
                    // `local X` hides an outer `X`.
                    None if head == "local" && is_valid_env_key(text) => {
                        self.blank.insert(text.clone());
                        (text.as_str(), "")
                    },
                    None => continue,
                };
                let mut values = self.assigned_values(&EnvAssignment {
                    key: target.to_string(),
                    value: value.to_string(),
                });
                match targets.last_mut() {
                    Some((last, known)) if last == target => known.append(&mut values),
                    _ => targets.push((target.to_string(), values)),
                }
            }
            for (target, mut values) in targets {
                if let Some((last, known)) = previous.take()
                    && last == target
                    && values.iter().any(|value| value.contains('{'))
                {
                    values = unique([known, values].concat());
                }
                previous = Some((target.clone(), values.clone()));
                let target = plain_target(&target);
                if is_local {
                    self.make_local(base_name(target));
                }
                out.extend(self.assigned(target, values));
            }
        }
        out
    }

    /// `name` is local to the function call from here on. Where that is not
    /// certain (`t && local X`) it stays global, which loses no value.
    fn make_local(&mut self, name: &str) {
        let Some(at) = self.frames.iter().rposition(|f| f.kind == FrameKind::Call) else {
            return;
        };
        let is_certain = self.frames[at + 1..]
            .iter()
            .all(|f| f.kind == FrameKind::Group);
        if !is_certain || self.frames[at].locals.iter().any(|local| local == name) {
            return;
        }
        let changed = self.vars.logs[at..].iter().flat_map(HashMap::keys);
        let changed: HashSet<&String> = changed.filter(|n| base_name(n) == name).collect();
        let now = changed.into_iter().filter_map(|n| {
            let variable = self.vars.by_name.get(n)?;
            Some((n.clone(), variable.values_or_unknown(n).collect()))
        });
        let now: Assignments = now.collect();
        let frame = &mut self.frames[at];
        let left = frame.reached.extract_if(|n, _| base_name(n) == name);
        let left: Assignments = left.map(|(n, reached)| (n, reached.values)).collect();
        frame.globals.extend(now);
        frame.globals.extend(left);
        frame.locals.push(name.to_string());
    }

    /// `name` and its elements may get values the line does not show. A
    /// `read` that fails leaves the old ones.
    fn unknown(&self, name: &str) -> Assignments {
        let names = [name.to_string(), all_name(name)];
        let known = names.into_iter().filter_map(|name| {
            let mut values = self.vars.by_name.get(&name)?.values.clone();
            if self.blank.contains(&name) {
                values.retain(|value| !value.is_empty());
            }
            if !values.is_empty() {
                values.push(unknown_value(&name));
            }
            Some((name, unique(values)))
        });
        known.collect()
    }

    /// The stdin here, or an unknown one when a copy does not fit the budget.
    fn affordable_input(&self) -> Output {
        let budget = self.limits.vars;
        let size = self.input.text.iter().map(|part| part.text.len()).sum();
        if budget.take(size, budget.reserve()) {
            self.input.clone()
        } else {
            Output::unknown()
        }
    }

    /// `read [-r] NAME… <<< VALUE`. In a loop each line is read in turn, so
    /// a name gets its field of every line. What is not known of the input
    /// may be in any of them.
    fn read(&self, cmd: &Argv, input: Output) -> Assignments {
        let (options, names) = split_options(&cmd.args, "adinNptu");
        let value_of = |letter| options.iter().find(|(l, _)| *l == letter).map(|(_, v)| *v);
        let default = ["REPLY".to_string()];
        let names = if names.is_empty() { &default } else { names };
        let mut input = if value_of('u').is_none_or(|fd| fd == "0") {
            input
        } else {
            Output::unknown()
        };
        // These cut the input in a way that is not followed.
        input.unknown |= value_of('n').or_else(|| value_of('N')).is_some()
            || value_of('d').is_some_and(|d| !d.is_empty());
        let text = std::mem::take(&mut input.text);
        let stand_ins: Vec<String> = input.into_text().into_iter().map(|i| i.text).collect();
        let own = cmd.env_assignments.iter().find(|a| a.key == "IFS");
        let separators = own.map_or_else(
            || {
                let set = self
                    .vars
                    .by_name
                    .get("IFS")
                    .filter(|v| !v.values.is_empty());
                set.map_or_else(|| " \t\n".to_string(), |v| v.values.concat())
            },
            |ifs| ifs.value.clone(),
        );
        let whole = text.iter().filter(|_| value_of('d').is_some());
        let whole = whole.map(|part| part.text.trim());
        let lines = text.iter().flat_map(|part| lines_of(&part.text));
        let lines = lines.chain(whole);
        if let Some(array) = value_of('a') {
            if text.is_empty() {
                return self.unknown(array);
            }
            let mut elements: Vec<Vec<String>> = Vec::new();
            for line in lines {
                for (i, field) in fields(line, &separators, usize::MAX)
                    .into_iter()
                    .enumerate()
                {
                    match elements.get_mut(i) {
                        Some(known) => known.push(field.to_string()),
                        None => elements.push(vec![field.to_string()]),
                    }
                }
            }
            return self.list(array, 0, elements);
        }
        let mut out: Assignments = Vec::new();
        for (i, name) in names.iter().enumerate() {
            if is_valid_env_key(name) {
                let mut values: Vec<String> = Vec::new();
                if text.is_empty() {
                    // It may have failed.
                    values.extend(self.vars.values(name));
                    values.retain(|value| !(value.is_empty() && self.blank.contains(name)));
                }
                values.extend(lines.clone().map(|text| {
                    let field = fields(text, &separators, names.len()).get(i).copied();
                    field.unwrap_or_default().to_string()
                }));
                values.extend(stand_ins.iter().cloned());
                out.push((name.clone(), unique(values)));
            }
        }
        out
    }

    /// Note whether `name` is set from its own value by a loop, which then
    /// has a new one each time.
    fn note_growing<'w>(&mut self, name: &str, words: impl IntoIterator<Item = &'w str>) {
        let variable = growing_name(name);
        if self.is_in_loop()
            && words
                .into_iter()
                .flat_map(var_refs)
                .any(|(_, used)| growing_name(used) == variable)
        {
            self.growing.insert(variable.to_string());
        }
    }

    /// Whether a loop runs this place again, in the same function call.
    fn is_in_loop(&self) -> bool {
        self.frames.last().is_some_and(|frame| frame.in_loop)
    }

    fn shifted(&self, cmd: &Argv) -> Assignments {
        let Some(len) = self.vars.list_len("@") else {
            return Vec::new();
        };
        let operand = |i| self.vars.values(&element_name("@", i));
        let budget = self.limits.vars;
        let cost = self.vars.values("@").iter().map(String::len).sum::<usize>();
        let by = cmd.args.first().map_or(Some(1), |by| by.parse().ok());
        if self.is_in_loop() || by.is_none() {
            // Each iteration moves them on: `$1` may be any of them.
            if !budget.take(cost.saturating_mul(len), budget.reserve()) {
                return Vec::new();
            }
            let mut later: Vec<String> = Vec::new();
            let mut elements: Vec<Vec<String>> = Vec::new();
            for i in (0..len).rev() {
                later.splice(..0, operand(i));
                later = unique(later);
                elements.push(later.clone());
            }
            elements.reverse();
            return self.list("@", 0, elements);
        }
        if !budget.take(cost, budget.reserve()) {
            return Vec::new();
        }
        let by = by.filter(|by| *by <= len).unwrap_or(0);
        self.list("@", 0, (by..len).map(operand).collect())
    }

    fn loop_variable(&mut self, cmd: &Argv) -> Assignments {
        let (name, values) = match cmd.args.as_slice() {
            [name, keyword, values @ ..] if keyword == "in" => (name, values.to_vec()),
            // Without `in`, the loop is over `"$@"`.
            [name] => (name, self.vars.values("@")),
            _ => return Vec::new(),
        };
        if !is_valid_env_key(name) {
            return Vec::new();
        }
        if let Some(frame) = self.frames.last_mut() {
            frame.locals.push(name.clone());
        }
        vec![(name.clone(), values)]
    }

    /// Read the bodies of the functions that the last stages call, and add
    /// what runs there to the calls.
    fn call_functions(&mut self, variants: &mut [Variant]) {
        if self.program.functions.is_empty() || self.definitions > 0 {
            return;
        }
        let several = variants.len() > 1;
        for variant in variants {
            let operands = variant
                .stages
                .last()
                .map(|argv| args_by_source(variant, argv, 0));
            let Some((argv, operands)) = variant.stages.last_mut().zip(operands) else {
                continue;
            };
            self.call_nested(argv);
            if several {
                self.push(FrameKind::Group, 1);
            }
            self.call(argv, operands);
            if several {
                self.finish();
            }
        }
    }

    /// [`Self::call`] for the commands inside `argv`, in child shells except
    /// for the code that `eval` and a few others run.
    fn call_nested(&mut self, argv: &mut Argv) {
        let runs_here = {
            let inner = unwrap_all_prefix_wrappers(argv);
            let head = &*head_basename(&inner.head);
            matches!(head, "eval" | "trap" | "mapfile" | "readarray")
        };
        let inner = argv.inner_argv.iter_mut().map(|inner| (inner, runs_here));
        let substituted = argv.subst_argv.iter_mut().map(|inner| (inner, false));
        for (inner, runs_here) in inner.chain(substituted) {
            self.call_nested(inner);
            let operands = inner.args.iter().map(|arg| vec![arg.clone()]).collect();
            if runs_here {
                self.push(FrameKind::Group, 1);
            } else {
                self.push(FrameKind::Subshell, 0);
            }
            self.call(inner, operands);
            self.finish();
        }
    }

    fn call(&mut self, argv: &mut Argv, operands: Vec<Vec<String>>) {
        let program = self.program;
        let Some((name, bodies)) = program.functions.get_key_value(&argv.head) else {
            return;
        };
        let name = name.as_str();
        if self.gave_up || self.calls.iter().filter(|call| **call == name).count() >= SAME_CALL_MAX
        {
            return;
        }
        let budget = self.limits.vars;
        let cost = operands.iter().flatten().map(String::len).sum();
        if self.calls.len() >= CALL_DEPTH_MAX || !budget.take(cost, budget.reserve()) {
            budget.overflowed.set(true);
            self.gave_up = true;
            return;
        }
        self.calls.push(name);
        self.push(FrameKind::Call, 0);
        for (name, values) in self.list("@", 0, operands) {
            self.vars.set(name, values);
        }
        // `X=a f`, with an entry for each value.
        for (name, values) in prefix_assignments(argv) {
            self.vars.export(&name);
            if let Some(frame) = self.frames.last_mut() {
                frame.locals.push(name.clone());
            }
            self.vars.set(name, values);
        }
        // Which definition is in force is not worked out.
        let alternatives = bodies.len() > 1;
        if alternatives {
            self.push(FrameKind::Branches { in_else: false }, 0);
        }
        for (start, end) in bodies {
            if alternatives && start != &bodies[0].0 {
                self.next_branch();
            }
            for pipeline in self.run(*start, *end).into_iter().flat_map(|(_, p)| p) {
                add_pipeline(argv, pipeline);
            }
        }
        if alternatives {
            self.finish();
        }
        self.finish();
        self.calls.pop();
    }
}

/// Whether `argv` runs text that the parser brought to it from a pipe, a file
/// or an alias. The code of `sh -c` is not told apart from that.
fn runs_text_from_elsewhere(argv: &Argv) -> bool {
    !argv.inner_code.is_empty()
        || (!argv.subst_argv.is_empty()
            && takes_operands_from_stdin(&unwrap_all_prefix_wrappers(argv)))
}

/// The `X=a` in front of a command, which has an entry for each value.
fn prefix_assignments(argv: &Argv) -> Assignments {
    let by_name = argv.env_assignments.chunk_by(|a, b| a.key == b.key);
    by_name
        .map(|entries| {
            let values = entries.iter().map(|entry| entry.value.clone()).collect();
            (plain_target(&entries[0].key).to_string(), values)
        })
        .collect()
}

/// Add a pipeline of a function body to the command that calls it. One of
/// several stages is kept together as in [`Argv::subst_argv`].
fn add_pipeline(argv: &mut Argv, pipeline: Pipeline) {
    argv.inner_redirects.extend(pipeline.redirects);
    if pipeline.commands.len() > 1 {
        argv.subst_argv.push(Argv {
            inner_argv: pipeline.commands,
            ..Argv::default()
        });
    } else {
        argv.inner_argv.extend(pipeline.commands);
    }
}

/// `values` without repetitions, in order.
fn unique(mut values: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    values.retain(|value| seen.insert(value.clone()));
    values
}

/// The name [`Vars`] keeps an element under. The first one of an array is
/// the variable itself, as in bash; the operands are `1`, `2`, ….
pub(super) fn element_name(list: &str, index: usize) -> String {
    match index {
        _ if list == "@" => (index + 1).to_string(),
        0 => list.to_string(),
        _ => format!("{list}[{index}]"),
    }
}

/// The element an index names, unless it is not a number or a huge one.
fn element_index(text: &str) -> Option<usize> {
    text.parse().ok().filter(|index| *index < LIST_LEN_MAX)
}

/// The name that has every element as a value.
pub(super) fn all_name(list: &str) -> String {
    if list == "@" {
        list.to_string()
    } else {
        format!("{list}[*]")
    }
}

/// The name that has the number of elements as its value.
pub(super) fn len_name(list: &str) -> String {
    format!("#{list}")
}

/// The variable a name in [`Vars`] belongs to.
fn base_name(name: &str) -> &str {
    let name = name.strip_prefix('#').unwrap_or(name);
    name.split_once('[').map_or(name, |(list, _)| list)
}

/// [`base_name`], with one name for all operands.
fn growing_name(name: &str) -> &str {
    if is_operand(name) {
        "@"
    } else {
        base_name(name)
    }
}

pub(super) fn is_operand(name: &str) -> bool {
    let name = base_name(name);
    matches!(name, "@" | "*") || name.starts_with(|c: char| c.is_ascii_digit())
}

/// `X` for the `X+` of `X+=…`.
fn plain_target(target: &str) -> &str {
    target.strip_suffix('+').unwrap_or(target)
}

/// The arguments of the last stage from the `from`th on, grouped by the
/// word they came from.
fn args_by_source(variant: &Variant, cmd: &Argv, from: usize) -> Vec<Vec<String>> {
    let dropped = variant.origins.len().saturating_sub(cmd.args.len());
    let origins = &variant.origins[dropped..];
    let args: Vec<(&String, &usize)> = cmd.args.iter().zip(origins).skip(from).collect();
    let groups = args.chunk_by(|a, b| a.1 == b.1);
    let words = groups.map(|group| group.iter().map(|(text, _)| (*text).clone()).collect());
    join_pattern_words(words.collect())
}

/// The words of an array literal, which the parser read as a command, with
/// the number of a `[1]=value`.
fn array_elements(variant: &Variant) -> Vec<(Option<usize>, Vec<String>)> {
    let Some(cmd) = variant.stages.last() else {
        return Vec::new();
    };
    let assigned = cmd.env_assignments.iter();
    let mut out: Vec<Vec<String>> = assigned
        .map(|a| vec![format!("{}={}", a.key, a.value)])
        .collect();
    let words = Argv {
        args: std::iter::once(&cmd.head)
            .chain(&cmd.args)
            .cloned()
            .collect(),
        ..Argv::default()
    };
    out.extend(args_by_source(variant, &words, 0));
    let keyed = |mut values: Vec<String>| {
        let mut index = None;
        for value in &mut values {
            // `[key]=value`
            if let Some((key, element)) = value.strip_prefix('[').and_then(|v| v.split_once("]=")) {
                index = element_index(key);
                *value = element.to_string();
            }
        }
        (index, values)
    };
    out.into_iter().map(keyed).collect()
}

/// Short options with their values, and the operands. `with_value` lists
/// the letters that take one.
fn split_options<'w>(args: &'w [String], with_value: &str) -> (Vec<(char, &'w str)>, &'w [String]) {
    let mut options = Vec::new();
    let mut rest = args;
    while let [arg, tail @ ..] = rest {
        let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) else {
            break;
        };
        rest = tail;
        if cluster == "-" {
            break;
        }
        let taking = cluster.find(|c| with_value.contains(c));
        let flags = &cluster[..taking.unwrap_or(cluster.len())];
        options.extend(flags.chars().map(|letter| (letter, "")));
        let mut taking = taking.map_or("", |at| &cluster[at..]).chars();
        if let Some(letter) = taking.next() {
            let mut value = taking.as_str();
            if let ("", [next, tail @ ..]) = (value, rest) {
                value = next;
                rest = tail;
            }
            options.push((letter, value));
        }
    }
    (options, rest)
}

/// Where the operands of `set` start, or `None` when it only sets options.
fn set_operands(args: &[String]) -> Option<usize> {
    let mut rest = args;
    while let [arg, tail @ ..] = rest {
        match arg.as_str() {
            "--" => return Some(args.len() - tail.len()),
            "-" => {
                rest = tail;
                break;
            },
            // `set -eo pipefail`
            option if option.starts_with(['-', '+']) => {
                rest = tail.get(option.matches('o').count()..).unwrap_or(&[]);
            },
            _ => break,
        }
    }
    (!rest.is_empty()).then(|| args.len() - rest.len())
}

/// The lines of `text`, or what `\0` separates in it.
fn lines_of(text: &str) -> impl Iterator<Item = &str> + Clone {
    text.split(['\n', '\0']).filter(|line| !line.is_empty())
}

/// `line` cut into at most `max` fields, the last of which has the rest.
fn fields<'t>(line: &'t str, separators: &str, max: usize) -> Vec<&'t str> {
    let separates = |c: char| separators.contains(c);
    let is_blank = |c: char| separates(c) && c.is_whitespace();
    let mut rest = line.trim_matches(is_blank);
    let mut out = Vec::new();
    while !rest.is_empty() && out.len() + 1 < max {
        let (field, tail) = rest.split_once(separates).unwrap_or((rest, ""));
        out.push(field);
        rest = tail.trim_start_matches(is_blank);
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

/// What `printf FORMAT ARGS…` writes, widths and number formats aside.
fn render_printf<S: AsRef<str>>(format: &str, args: &[S]) -> String {
    let mut out = String::new();
    let mut args = args.iter().map(AsRef::as_ref);
    loop {
        let before = args.len();
        let mut rest = format;
        while let Some((text, conversion)) = rest.split_once('%') {
            out.push_str(text);
            let end = conversion.find(|c: char| c.is_ascii_alphabetic() || c == '%');
            let (spec, tail) = conversion.split_at(end.map_or(conversion.len(), |end| end + 1));
            out.push_str(if spec.ends_with('%') {
                "%"
            } else {
                args.next().unwrap_or_default()
            });
            rest = tail;
        }
        out.push_str(rest);
        // The format is used again while arguments are left.
        if args.len() == 0 || args.len() == before {
            return unescape_blanks(&out).replace("\\0", "\0");
        }
    }
}

/// Builtins and reserved words that write nothing, besides those that
/// [`output::is_silent`] knows.
const WRITES_NOTHING: &[&str] = &[
    "break",
    "case",
    "continue",
    "declare",
    "done",
    "esac",
    "exit",
    "fi",
    "for",
    "local",
    "mapfile",
    "read",
    "readarray",
    "readonly",
    "return",
    "select",
    "shift",
    "shopt",
    "typeset",
    "unset",
    "}",
];

/// What `argv`, a command without its prefix wrappers, writes to stdout.
fn written_by(argv: &Argv, input: &Output) -> Output {
    let head = &*argv.head_basename();
    if WRITES_NOTHING.contains(&head) || output::is_silent(argv) {
        return Output::default();
    }
    if head == "printf" {
        let (options, operands) = split_options(&argv.args, "v");
        if options.iter().any(|(letter, _)| *letter == 'v') {
            return Output::default();
        }
        let mut out = output::stage_output(argv, Output::default(), 0);
        if let ([], [format, args @ ..]) = (out.text.as_slice(), operands) {
            out.add(Output::plain(render_printf(format, args)));
        }
        return out;
    }
    output::stage_output(argv, input.clone(), 0)
}

#[cfg(test)]
mod tests {
    use super::super::parse;
    use super::*;

    /// The commands named `run` in `code`, each as its arguments.
    fn runs(code: &str) -> Vec<String> {
        let bash = parse(code);
        let commands = bash.commands();
        let runs = commands.iter().filter(|c| c.head == "run");
        unique(runs.map(|c| c.args.join(" ")).collect())
    }

    fn check(cases: &[(&str, &[&str])]) {
        for (code, want) in cases {
            assert_eq!(runs(code), *want, "{code}");
        }
    }

    #[test]
    fn text_from_elsewhere_has_the_variables_of_where_it_was_written() {
        check(&[
            ("for d in a; do echo \"run $d\"; done | sh", &["a"]),
            ("{ d=a; echo $d; } | xargs run", &["", "a"]),
            ("{ d=a; echo $d; } | sudo xargs run", &["", "a"]),
            ("{ d=a; echo $d; } | parallel run", &["", "a"]),
            ("d=b; ( d=a; echo \"run $d\" ) | sh", &["a b"]),
            ("( d=a; echo \"run $d\" > x.sh ); sh x.sh", &["a"]),
            ("( d=a; alias k=\"run $d\" ); k", &["a"]),
            (
                "f() { local d=a; echo \"run $d\" > x.sh; }; f; sh x.sh",
                &["a"],
            ),
            // Assigned here after the child shell ended.
            ("( d=a; t $d ); d=b; echo \"run $d\" | sh", &["b"]),
            // Any other command has only what is set where it runs.
            ("( d=a; t $d ); run $d; echo \"run $d\" | sh", &["$d", "a"]),
            ("( d=a; t $d ); run $d $(t)", &["$d $(t)"]),
            ("f() { t $1; }; f a; echo 'run $1' | sh", &["$1"]),
            // The last assignment counts, not the last shell to end.
            ("( d=a; ( d=b; echo \"run $d\" ) ) | sh", &["b"]),
        ]);
    }

    #[test]
    fn a_value_from_a_branch_that_may_not_run_is_added() {
        check(&[
            ("X=a; X=b; run $X", &["b"]),
            ("X=a; [ 1 = 2 ] && X=b; run $X", &["a b"]),
            ("X=a; test 1 || X=b; run $X", &["a b"]),
            ("X=a; false && X=b && X=c; run $X", &["a c"]),
            ("X=a; t && X=b && t && X=c; run $X", &["a b c"]),
            // Inside the list, the assignment did run.
            ("X=a; cd d && X=b && run $X", &["b"]),
            ("X=a; cd d && X=b || run $X", &["a b"]),
            ("X=a; t || X=b && run $X", &["a b"]),
            ("X=a; t || X=b && X=c; run $X", &["c"]),
            // A plain assignment does not fail.
            ("X=a && X=b; run $X", &["b"]),
            ("X=a && X=b && X=c; run $X", &["c"]),
            ("X=a; t && X=b && X=c; run $X", &["a c"]),
            ("X=a; X=$(t) && X=b; run $X", &["$(t) b"]),
            ("X=a; if t; then X=b; fi; run $X", &["a b"]),
            ("X=a; if t; then X=b; else X=c; fi; run $X", &["b c"]),
            ("X=a; if t; then X=b; else run $X; fi", &["a"]),
            (
                "X=a; if t; then X=b; elif u; then X=c; fi; run $X",
                &["b a c"],
            ),
            (
                "X=a; if t; then X=b; elif u; then X=c; else X=d; fi; run $X",
                &["b c d"],
            ),
            ("X=a; if X=b; then t; else run $X; fi; run $X", &["b"]),
            ("X=a; if t; then { X=b; }; fi; run $X", &["a b"]),
            ("if t; then X=b; fi; run $X", &["b"]),
            ("X=a; { X=b; }; run $X", &["b"]),
            ("{ local X; read X; }; run $X", &["$(cat)"]),
            // No shell accepts these; a stray word opens no branch.
            ("X=a; { X=c; then X=b; }; run $X", &["b"]),
            ("X=a; { X=c; do X=b; }; run $X", &["b"]),
            ("X=a; case 1 in p) X=b; else X=c;; esac; run $X", &["a c"]),
            ("X=a; ({ X=b; }; X=c); run $X", &["a"]),
            ("X=a; (if t; then X=b; fi; X=c); run $X", &["a"]),
            ("time if t; then X=b; else X=c; fi; run $X", &["b c"]),
            ("X=a; t && { X=b; u; }; run $X", &["a b"]),
            ("X=a; ! t && X=b; run $X", &["a b"]),
        ]);
    }

    #[test]
    fn the_arms_of_a_case_are_alternatives() {
        check(&[
            (
                "X=a; case $1 in p) X=b;; q) run $X;; esac; run $X",
                &["a", "a b"],
            ),
            (
                "X=a; case $1 in (p) X=b;; (q|r) X=c;; esac; run $X",
                &["a b c"],
            ),
            (
                "X=a; case $1 in\np)\n X=b\n ;;\nq) X=c\nesac\nrun $X",
                &["a b c"],
            ),
            ("X=a; case $1 in @(p|q)) X=b;; esac; run $X", &["a b"]),
            ("X=a; case $1 in p) X=b;& q) run $X;; esac", &["a b"]),
            ("X=a; case $1 in p) X=b;;& q) run $X;; esac", &["a b"]),
            ("X=a; case $1 in p) X=b; X=c;; esac; run $X", &["a c"]),
            // The `)` of a pattern closes no group around the `case`.
            ("X=a; (case $1 in @(p|q)) t;; esac; X=c); run $X", &["a"]),
        ]);
    }

    #[test]
    fn a_loop_hands_values_to_its_next_iteration() {
        check(&[
            ("X=a; for d in 1 2; do run $X; X=b; done", &["a b"]),
            ("X=a; while t; do run $X; X=b; done; run $X", &["a b"]),
            ("X=a; until t; do X=b; done; run $X", &["a b"]),
            (
                "X=a; for d in 1; do X=b; t && break; X=c; done; run $X",
                &["a c b"],
            ),
            (
                "X=a; for d in 1 2; do run $X; X=b; t && continue; X=c; done",
                &["a c b"],
            ),
            ("for d in 1 2; do X=$d; done; run $X", &["1 2"]),
            // A value that keeps growing ends as any value.
            (
                "X=; for c in r m; do X=$X$c; done; run $X",
                &[" r m ${X} rr rm mr mm ${X}r ${X}m"],
            ),
            ("X=; for c in a; do X=$X$c; run $X; done", &["a aa ${X}a"]),
            (
                r#"set a; for i in 1 2; do set -- "$@" b; done; run "$@""#,
                &["a  b ${2}  b ${3}"],
            ),
            (
                r#"A=(a); while t; do A=("${A[@]}" b); done; run "${A[@]}""#,
                &["a b ${A[1]} b ${A[2]}"],
            ),
            ("i=0; while t; do run $i; i=$(($i+1)); done", &["0"]),
            (
                "X=; for c in 1 2 3 4 5 6 7 8 9; do X+=$c; done; run $X",
                &[" ${X} 1 2 3 4 5 6 7 8 9 ${X}1 ${X}2 ${X}3 ${X}4 ${X}5 ${X}6 ${X}7 ${X}8 ${X}9"],
            ),
            (
                "a=1; b=2; c=3; while t; do run $a; a=$b; b=$c; c=4; done",
                &["1 2 3 4 ${a}"],
            ),
        ]);
    }

    #[test]
    fn nothing_goes_on_after_an_exit() {
        check(&[
            ("X=a; t && { X=b; exit; }; run $X", &["a"]),
            ("X=a; t || { X=b; exit 1; }; run $X", &["a"]),
            ("X=a; if t; then X=b; exit $?; fi; run $X", &["a"]),
            ("X=a; if t; then X=b; exit; else X=c; fi; run $X", &["c"]),
            ("X=a; if t; then X=b; else X=c; exit; fi; run $X", &["b"]),
            (
                "X=a; case 1 in 1) X=b; exit;; 2) X=c;; esac; run $X",
                &["a c"],
            ),
            ("X=a; die() { X=b; exit 1; }; t || die; run $X", &["a"]),
            ("X=a; for d in 1; do X=b; break; done; run $X", &["a b"]),
            (
                "X=a; for d in 1; do t && { X=b; break; }; X=c; done; run $X",
                &["a c b"],
            ),
            (
                "X=a; for d in 1; do t && { X=b; break 2; }; done; run $X",
                &["a b"],
            ),
            (
                "X=a; f() { t && { X=b; return 0; }; X=c; }; f; run $X",
                &["b c"],
            ),
            ("X=a; f() { X=b; return; X=c; }; f; run $X", &["b"]),
            // It ends the child shell only.
            ("X=a; (X=b; exit); run $X", &["a"]),
            ("X=a; (exit); X=b; run $X", &["b"]),
            ("X=a; exit | t; X=b; t && X=c; run $X", &["b c"]),
            ("X=a; t | exit; X=b; t && X=c; run $X", &["b c"]),
            // What comes after it is read as if it ran.
            ("exit; X=a; t && X=b; run $X", &["a b"]),
            // It may not be the builtin, or fail.
            ("X=a; exit() { :; }; t && { X=b; exit; }; run $X", &["a b"]),
            ("X=a; t && { X=b; exit 1 2; }; run $X", &["a b"]),
            ("X=a; t && { X=b; exit $s; }; run $X", &["a b"]),
            ("X=a; t && { X=b; exit > /a/b; }; run $X", &["a b"]),
            ("X=a; t && { X=b; break; }; run $X", &["a b"]),
            ("X=a; t && { X=b; return; }; run $X", &["a b"]),
            ("X=a; t && { X=b; A=1 exit; }; run $X", &["a b"]),
        ]);
    }

    #[test]
    fn a_child_shell_keeps_its_changes() {
        check(&[
            ("X=a; (X=b; run $X); run $X", &["b", "a"]),
            ("X=a; X=b | t; run $X", &["a"]),
            ("X=a; X=b | run $X", &["a"]),
            ("X=a; { X=b; run $X; } | t; run $X", &["b", "a"]),
            // zsh runs the last stage itself.
            ("X=a; t | X=b; run $X", &["a b"]),
            ("X=a; X=b & run $X", &["a"]),
            ("X=a; t; X=b & run $X", &["a"]),
            ("X=a; X=b\nt & run $X", &["b"]),
            ("X=a; t && (X=b) && run $X", &["a"]),
        ]);
    }

    #[test]
    fn a_function_body_gets_the_arguments_of_each_call() {
        check(&[
            (r#"f() { run "$1"; }; f a"#, &["$1", "a"]),
            (r#"f() { run "$@"; }; f a b"#, &["$@", "a b"]),
            (r#"f() { run "$2" end; }; f a"#, &["$2 end", " end"]),
            (r"f () ( run $1 ); f a; f b", &["$1", "a", "b"]),
            ("function f { run $1; }; f a", &["$1", "a"]),
            ("function f() { run $1; }; f a", &["$1", "a"]),
            ("f()\n{\n run $1\n}\nf a", &["$1", "a"]),
            (
                "f() { local d=$1; run $d; }; f a; run $d",
                &["$1", "a", "$d"],
            ),
            ("d=x; f() { local d=a; t; }; f; run $d", &["x"]),
            ("d=x; f() { local d; run $d; }; f; run $d", &["", "x"]),
            ("d=x; f() { declare d=a; }; f; run $d", &["x"]),
            ("d=x; f() { declare -g d=a; }; f; run $d", &["a"]),
            ("d=x; f() { local d=(a b); }; f; run ${d[1]}", &["x"]),
            // The definition alone changes nothing.
            ("X=a; f() { X=b; }; run $X; f; run $X", &["a", "b"]),
            (
                "f() { shift; run $1; }; for i in 1 2; do f a b; done",
                &["$1", "b"],
            ),
            (
                "X=f; t && X=g; f() { Y=a; }; g() { Y=b; }; $X; run $Y",
                &["a b"],
            ),
            ("f() { X=a; }; f() { X=b; }; f; run $X", &["a b"]),
            ("f() { run $X $Y; }; X=a Y=b f", &["$X $Y", "a b"]),
            ("f() { t | run $1; }; f a", &["$1", "a"]),
            ("X[1]=b; run ${X[@]}", &["${X} b"]),
            (
                "for c in export declare; do $c X=$c; done; run $X",
                &["export declare"],
            ),
            ("X=a; f() { X=b; t && return; X=c; }; f; run $X", &["b c"]),
            ("f() { shift; run $1; }; f a b", &["$1", "b"]),
            ("f() { shift 2; run $1; }; f a b c", &["$1", "c"]),
            (
                "f() { while t; do run $1; shift; done; }; f a b c d e",
                &["$1", "a b c d e"],
            ),
            ("f() { for d; do run $d; done; }; f a b", &["$d", "a b"]),
            ("f() { g $1; }; g() { run $1; }; f a", &["$1", "a"]),
            ("set -- x; f() { run $1; }; f a; run $1", &["$1", "a", "x"]),
            (
                "for d in a b; do f $d; done; f() { run $1; }",
                &["a b", "$1"],
            ),
            ("f() { run $1; }; t $(f a)", &["$1", "a"]),
            ("f() { run $1; }; X=f; $X a", &["$1", "a"]),
            (r#"f() { "$@"; }; f run a"#, &["a"]),
            (r#"f() { eval "$1"; }; f 'run a'"#, &["a"]),
            // Either definition may be the one.
            (
                "f() { run 1$1; }; f() { run 2$1; }; f a",
                &["1$1", "2$1", "1a", "2a"],
            ),
            ("f() { run $1; t || f b; }; f a", &["$1", "a", "b"]),
        ]);
    }

    #[test]
    fn arrays_keep_their_elements_apart() {
        check(&[
            (r#"A=(a b); run "${A[@]}""#, &["a b"]),
            (
                r#"A=(a b); run "${A[*]}" ${A[1]} ${A[0]} $A"#,
                &["a b b a a"],
            ),
            (r#"A=(run a b); "${A[@]}""#, &["a b"]),
            (r#"declare -a A=(a b); run "${A[@]}""#, &["a b"]),
            (r#"A=(a); A+=(b c); run "${A[@]}""#, &["a b c"]),
            (r#"A=(); A+=(b); run "${A[@]}""#, &["b"]),
            (r#"A=(a); A+=(b); run "${A[$i]}""#, &["a b"]),
            ("A=(a b); unset A; run x$A", &["xa"]),
            (r#"A+=(b); run "${A[@]}""#, &["b"]),
            (r#"A=a; A+=(b); run "${A[@]}""#, &["a b"]),
            (r#"A=(a b); A[1]=c; A[2]=d; run "${A[@]}""#, &["a c d"]),
            (r#"A=(a b); A=c; run "${A[@]}""#, &["c b"]),
            (r#"A=(a b); A=(c); run "${A[@]}""#, &["c"]),
            (r#"A=(a b); run "${A[$i]}""#, &["a b"]),
            (r#"declare -A A=([k]=a [l]=b); run "${A[k]}""#, &["a b"]),
            (r#"A[k]=a; run "${A[k]}""#, &["a"]),
            ("A=(a\nb\n); run ${A[1]}", &["b"]),
            (r#"t && A=(a) ; run "${A[@]}""#, &["a"]),
            (
                r#"for d in "${A[@]}"; do t; done; A=(a b); for d in "${A[@]}"; do run $d; done"#,
                &["a b"],
            ),
            (r#"X="a b"; A=($X); run "${A[@]}""#, &["a b a b"]),
        ]);
    }

    #[test]
    fn appending_keeps_the_old_value() {
        check(&[
            ("d=a; d+=b; run $d", &["ab"]),
            ("d+=b; run $d", &["b"]),
            ("d=a; t && d+=b; run $d", &["a ab"]),
            ("d=a; export d+=b; run $d", &["ab"]),
            ("A=(a b); A[1]+=c; run ${A[1]}", &["bc"]),
            ("d=a; d+=b run $d", &["a"]),
            ("A[0]=x run a", &["a"]),
        ]);
    }

    #[test]
    fn builtins_that_assign() {
        check(&[
            ("printf -v d %s a; run $d", &["a"]),
            ("printf -vd %s a; run $d", &["a"]),
            ("printf -v d -- a; run $d", &["a"]),
            ("printf -v d '%s/%s%%' a b; run $d", &["a/b% a/% b/%"]),
            ("printf -v d '%-5s' a; run $d", &["a"]),
            (
                "{ printf -v e a; echo b; } | while read d; do run $d; done",
                &["b"],
            ),
            ("mapfile -t A <<< a; run ${A[0]}", &["a"]),
            ("readarray -t -n 2 A <<E\na\nb\nE\nrun ${A[1]}", &["b"]),
            ("mapfile <<< a; run ${MAPFILE[0]}", &["a"]),
            ("while read d; do run $d; done <<< a", &["a"]),
            ("while read -r d; do run $d; done <<E\na\nb\nE", &["a b"]),
            ("read -r d < <(echo a); run $d", &["a"]),
            ("X=a; read d <<< $X; run $d", &["a"]),
            ("echo a | while read d; do run $d; done", &["a"]),
            (
                "printf '%s\\n' a b | while read d; do run $d; done",
                &["a b"],
            ),
            ("X=a; echo $X | { read d; run $d; }", &["a"]),
            ("(read d; run $d) <<< a", &["a"]),
            ("f() { read d; run $d; }; f <<< a", &["$(cat)", "a"]),
            ("f() { echo a; }; f | while read d; do run $d; done", &["a"]),
            ("read a b <<< 'x y z'; run $b", &["y z"]),
            ("IFS=: read a b <<< 'x:y:z'; run $a $b", &["x y:z"]),
            ("IFS= read -r a <<< ' x y'; run $a", &[" x y"]),
            ("IFS=:; read a b <<< x:y; run $a", &["x"]),
            ("printf -- '%s' a | while read d; do run $d; done", &["a"]),
            ("read <<< a; run $REPLY", &["a"]),
            ("read -ra A <<< 'a b'; run ${A[1]}", &["b"]),
            ("read -p prompt d <<< a; run $d", &["a"]),
            ("d=a; read d < f; run $d", &["a $(cat)"]),
            ("d=a; read -u 3 d <<< b; run $d", &["a $(cat)"]),
            ("d=a; t && read d; run $d", &["a $(cat)"]),
            ("d=a; unset d; run x$d", &["xa x"]),
            ("f=a; unset -f f; run $f", &["a"]),
        ]);
    }

    #[test]
    fn a_command_that_may_fail_keeps_the_old_values() {
        check(&[
            ("mapfile d < f; run $d", &["$d"]),
            ("d=a; mapfile d < f; run $d", &["a ${d}"]),
            ("readonly d=a; d=b; run $d", &["a b"]),
            ("d=a; declare -r d; printf -v d b; run $d", &["a b"]),
            ("d=a; printf -v d b > f; run $d", &["a b"]),
            ("d=a; printf -v d b 2> /dev/null; run $d", &["b"]),
            ("set a b; shift < f; run $1", &["a b"]),
            // These run another program, or the function.
            ("d=a; /bin/printf -v d b; run $d", &["a b"]),
            ("set a b; env shift; run $1", &["a b"]),
            ("set a b; command shift; run $1", &["b"]),
            ("shift() { t; }; set a b; shift; run $1", &["a b"]),
        ]);
    }

    #[test]
    fn a_variable_is_local_from_its_declaration_on() {
        check(&[
            ("X=a; f() { t && local X; X=b; }; f; run $X", &["b"]),
            ("X=a; f() { X=b; }; f() { X=c; }; f; run $X", &["b c"]),
            ("X=a; f() { local Y=b; local X=c; }; f; run $X", &["a"]),
            ("X=a; f() { (local X); X=b; }; f; run $X", &["b"]),
            ("X=a; f() { X=b; local X=c; }; f; run $X", &["a b"]),
            (
                "X=a; f() { X=b; t && return; local X=c; }; f; run $X",
                &["a b"],
            ),
            (
                "X=a; f() { X=b; t && return; X=c; local X=d; }; f; run $X",
                &["a c b"],
            ),
            (
                "X=a; f() { if t; then local X=b; else X=c; fi; }; f; run $X",
                &["b c"],
            ),
            ("f() { run $X; }; X=a f; run $X", &["$X", "a"]),
            // What a sourced file sets is not known.
            ("f() { local X; . ./e; run $X/; }; f", &["$X/"]),
            ("f() { local X; read X; run $X/; }; f", &["$(cat)/"]),
            ("f() { local X; run $X/; }; f", &["/"]),
        ]);
    }

    #[test]
    fn the_ways_out_of_loops_and_child_shells() {
        check(&[
            ("X=a; while X=b; t; do X=c; done; run $X", &["a b c"]),
            (
                "X=a; for i in 1; do for j in 1; do X=b; break 2; done; X=c; done; run $X",
                &["a c b"],
            ),
            (
                "X=a; for i in 1; do for j in 1; do X=b; break; done; X=c; done; run $X",
                &["a c"],
            ),
            (
                "X=a; for i in 1; do for j in 1; do X=b; break 1; done; X=c; done; run $X",
                &["a c"],
            ),
            ("X=a; { X=b; exit; }; run $X", &["b"]),
            ("for d a b; do run $d; done", &["$d"]),
            ("f() { X=a; command return; X=b; }; f; run $X", &["a b"]),
            (
                "f() { t && { X=b; break; }; }; for i in 1; do X=a; f; run $X; done",
                &["a b"],
            ),
            ("X=a; t && { X=b; coproc exit; }; run $X", &["a b"]),
            ("X=a; coproc X=b; run $X", &["a b"]),
            ("X=a; t > >(X=b); run $X", &["a"]),
            ("X=a; coproc N { X=b; u; }; run $X", &["a b"]),
            ("X=a; ! Y=1 && X=b; run $X", &["a b"]),
            ("X=a; f() { X=b; }; eval 'f'; run $X", &["a b"]),
            ("X=a; f() { X=b; }; trap f USR1; run $X", &["a b"]),
            ("function f\n{\n run $1\n}\nf a", &["$1", "a"]),
            ("function f ( run $1 ); f a", &["$1", "a"]),
            ("trap 'f a' EXIT; f() ( run $1 )", &["a", "$1"]),
        ]);
    }

    #[test]
    fn several_redirects_and_commands_give_one_input() {
        check(&[
            ("read d <<< a 3< /dev/null; run $d", &["a"]),
            ("read d 3< /dev/null <<< a; run $d", &["a"]),
            ("read d <<< a 3<<< b; run $d", &["a"]),
            (
                "while read d; do run $d; done < <(echo a; echo b)",
                &["a b"],
            ),
            ("read d < <(echo a | cat); run $d", &["a"]),
            ("read d < <(cat <<< a); run $d", &["a"]),
        ]);
    }

    #[test]
    fn an_index_that_is_not_known_may_be_any() {
        check(&[
            (r#"A=(a b); A[$i]=c; run "${A[1]}""#, &["b c"]),
            (r#"declare -A A=([k]=a); A[l]=b; run "${A[@]}""#, &["a b"]),
            (r#"A=([1]=b [0]=a); run "${A[1]}" "${A[0]}""#, &["b a"]),
            (r#"A=([1]=b c); run "${A[2]}""#, &["c"]),
        ]);
    }

    #[test]
    fn all_operands_in_an_assignment_are_one_text() {
        check(&[
            (r#"set -- run a b; C="$*"; $C"#, &["", "a b"]),
            (r#"f() { local c="$*"; $c; }; f run a b"#, &["", "a b"]),
            (r#"A=(run a b); C="${A[*]}"; $C"#, &["a b", ""]),
        ]);
    }

    #[test]
    fn an_append_before_a_command_names_the_variable() {
        for code in ["X+=b ls", "Y=1; X+=b ls", "Y=1 && X+=b ls", "X+=b ls; Y=1"] {
            let bash = parse(code);
            let commands = bash.commands();
            let ls = commands.iter().find(|c| c.head == "ls").expect(code);
            assert_eq!(ls.env_assignments[0].key, "X", "{code}");
        }
    }

    #[test]
    fn git_inherits_what_a_function_or_a_group_exports() {
        let code_of = |code: &str| {
            let bash = parse(code);
            let commands = bash.commands();
            let git = commands.iter().rfind(|c| c.head == "git").expect(code);
            git.inner_code.clone()
        };
        for code in [
            "f() { export EDITOR=a; }; f; git commit",
            "t && export EDITOR=a; git commit",
            "set -a; (set +a); EDITOR=a; git commit",
            "shopt -so allexport; EDITOR=a; git commit",
            "set -a; shopt -o allexport; EDITOR=a; git commit",
            "f() { git commit; }; EDITOR=a f",
        ] {
            assert_eq!(code_of(code), ["a"], "{code}");
        }
        for code in [
            "(export EDITOR=a); git commit",
            "export EDITOR=a; A=(git commit)",
            "set -a; set +a; EDITOR=a; git commit",
            "set -a; shopt -uo allexport; EDITOR=a; git commit",
            "shopt -o allexport; EDITOR=a; git commit",
            "shopt -s nullglob; EDITOR=a; git commit",
        ] {
            assert!(code_of(code).is_empty(), "{code}");
        }
    }

    #[test]
    fn set_tells_options_from_operands() {
        check(&[
            ("set a b; run $1 $2", &["a b"]),
            ("set -- a b; run $2", &["b"]),
            ("set -e a; run $1", &["a"]),
            ("set -eo pipefail a; run $1", &["a"]),
            ("set -oe pipefail -- a; run $1", &["a"]),
            ("set +x - a; run $1", &["a"]),
            ("set - -x; run $1", &["-x"]),
            (
                "set a; set -e; set -o pipefail; set +x; set -; run $1",
                &["a"],
            ),
            ("set a b; set --; run $1 end", &[" end"]),
            ("set a b; set c; run $1 $2 end", &["c  end"]),
            ("set a b; shift; run $1", &["b"]),
            ("set a b; shift $((1)); run $1", &["a b"]),
            ("set a b; for d; do run $d; done", &["a b"]),
            ("set a b; for d do run $d; done", &["a b"]),
            ("select d in a b; do run $d; done", &["a b"]),
            ("for d; do run $d; done", &["$d"]),
            ("run do a", &["do a"]),
            ("run for d do a", &["for d do a"]),
            ("run a do b", &["a do b"]),
        ]);
    }

    #[test]
    fn a_list_splits_values_into_fields() {
        check(&[
            ("IFS=:; d=a:b; run $d", &["a:b a b"]),
            ("d=a:b; run $d", &["a:b"]),
            ("IFS=:; run a:b", &["a:b"]),
            ("IFS=' '; d='a b'; run $d", &["a b"]),
            ("IFS=:; X=run:a; $X", &["a"]),
            ("L='a b'; for d in $L; do run $d; done", &["a b a b"]),
            ("for d in 'a b'; do run $d; done", &["a b"]),
            ("D=x; for d in $(ls $D); do run $d; done", &["$(ls x)"]),
            ("D=x; for d in `ls $D`; do run $d; done", &["`ls x`"]),
        ]);
    }

    #[test]
    fn a_call_that_does_not_end_is_reported() {
        let asks = |code: &str| parse(code).commands().iter().any(|c| c.head == "$");
        let mut chain = String::from("f0() { run a; }; ");
        for i in 1..40 {
            chain += &format!("f{i}() {{ f{}; }}; ", i - 1);
        }
        assert!(!asks(&chain));
        assert!(!asks(&format!("{chain} f5")));
        assert!(asks(&format!("{chain} f39")));
        let mut wide = String::from("f0() { run a; }; ");
        for i in 1..15 {
            wide += &format!("f{i}() {{ f{0}; f{0}; f{0}; }}; ", i - 1);
        }
        assert!(asks(&format!("{wide} f14")));
        // Neither is the cost of a body that is read many times.
        let long = format!("f() {{ run {}; }}; ", "a ".repeat(1000));
        assert!(!asks(&format!("{long} f")));
        assert!(asks(&(long + &"f; ".repeat(200))));
        // A call to itself is no such case.
        assert!(!asks("f() { f $1; f $1/b; }; f a"));
    }

    #[test]
    fn a_called_pipeline_is_kept_together() {
        let bash = parse("f() { echo / | xargs run; ls; }; f");
        let commands = bash.commands();
        let call = commands.iter().rfind(|c| c.head == "f").expect("a call");
        let heads = |argv: &[Argv]| argv.iter().map(|c| c.head.clone()).collect::<Vec<_>>();
        assert_eq!(heads(&call.inner_argv), ["ls"]);
        assert_eq!(call.subst_argv.len(), 1);
        assert_eq!(heads(&call.subst_argv[0].inner_argv), ["echo", "xargs"]);
    }

    #[test]
    fn a_called_command_is_an_inner_command() {
        let bash = parse("f() { run a; }; f");
        let call = bash.segments.last().expect("call");
        assert_eq!(call.commands[0].inner_argv[0].head, "run");
    }

    #[test]
    fn a_growing_variable_hands_on_few_values() {
        let count = |n: usize| {
            let words: Vec<String> = (1..=n).map(|i| i.to_string()).collect();
            let code = format!("X=; for c in {}; do X+=$c; done; run $X", words.join(" "));
            runs(&code)[0].split(' ').count()
        };
        assert!(count(GROWING_MAX) > GROWING_MAX * GROWING_MAX);
        assert!(count(GROWING_MAX + 1) < GROWING_MAX * 4);
    }

    #[test]
    fn a_long_chain_of_copies_ends_in_an_unknown_value() {
        let chain = "A=1 B=2 C=3 D=4 E=5 F=6; \
                     while t; do run $A; A=$B; B=$C; C=$D; D=$E; E=$F; done";
        assert_eq!(runs(chain), ["1 2 3 4 ${A}"]);
    }

    #[test]
    fn copying_a_variable_costs_its_values() {
        let mut vars = Vars::default();
        vars.set("X".to_string(), vec!["ab".to_string(), "c".to_string()]);
        assert_eq!(vars.by_name["X"].cost(), 3 + 2 * size_of::<String>());
    }

    #[test]
    fn only_a_small_number_is_an_index() {
        assert_eq!(element_index("255"), Some(255));
        assert_eq!(element_index("256"), None);
        assert_eq!(element_index("k"), None);
    }

    #[test]
    fn deep_and_long_lines_stay_linear() {
        // A short line first, so that code which is not linear fails soon.
        for (n, seconds) in [(400, 1), (1_000, 2), (4_000, 5)] {
            let numbered = |text: &str| {
                let each: Vec<String> = (0..n).map(|i| text.replace('@', &i.to_string())).collect();
                each.concat()
            };
            for code in [
                "(".repeat(n) + "X=a",
                "{ X=a; ".repeat(n),
                "if t; then X=a; ".repeat(n),
                "if t; then X=a; ".repeat(n) + &"fi; ".repeat(n),
                "case a in b) X=a; ".repeat(n) + &"esac; ".repeat(n),
                "for d in a; do X=$d; ".repeat(n) + &"done; ".repeat(n),
                numbered("X@=a && "),
                numbered("t && X@=a && "),
                numbered("{ X@=a; ") + &"}; ".repeat(n),
                "A+=(a); ".repeat(n),
                "f() { f; }; ".repeat(n) + "f",
                "set a b c; shift; ".repeat(n),
                format!("set {}; while t; do shift; done", "a ".repeat(n)),
            ] {
                let started = std::time::Instant::now();
                parse(&code);
                let took = started.elapsed();
                assert!(took.as_secs() < seconds, "{n}, {took:?}: {}", &code[..40]);
            }
        }
    }
}
