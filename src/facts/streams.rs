//! What the commands of a line read from and write to each other, as far as
//! the line spells it out: text through pipes, files and aliases.
//!
//! [`follow`] walks the same [`Op`]s as `flow.rs`, so that a group counts as
//! one command: everything in it reads the group's stdin, and what it writes
//! goes where the output of the group goes (`{ echo CODE; } > x.sh`).

use super::flow::{Command, Input, Op, Program, report_overflow};
use super::output::{self, Output as Lines};
use super::{
    Argv, Cell, Definition, FIND_HEADS, HashMap, LINE_FILTERS, Limits, PipeText, Pipeline,
    RESERVED_PREFIXES, Rc, RedirectOp, STDIN_DEVICES, ShellScript, argv_cost, feed_found,
    feed_operands, feed_stdin, is_shell_text, literal_output, literal_script_output,
    merge_inner_shell, parallel, parse_inner_shell, parse_with_limits, process_substitution_body,
    reads_script_from_stdin, script_file, shell_script, takes_operands_from_stdin, unresolved,
    unwrap_all_prefix_wrappers,
};

use crate::facts::path::fold_redundant_separators;
use std::collections::VecDeque;
use std::ops::Range;

/// How many aliases that stand for each other are followed.
const ALIAS_DEPTH_MAX: usize = 16;

/// How many `find` calls of one group an `xargs` is read with. What the rest
/// prints is still a name that is not known.
const FINDS_MAX: usize = 8;

/// What one pipeline's commands receive that the argv alone does not
/// show, keyed by the command's index in [`Pipeline::commands`].
#[derive(Default)]
pub(super) struct PipelineFeeds {
    /// Heredoc / here-string bodies: the stdin of that command.
    stdin: Vec<(usize, String)>,
    /// Bodies of `< <(…)`: a command whose output is that command's stdin.
    stdin_producers: Vec<(usize, String)>,
    /// Bodies of `>(…)` words: commands that read that command's output.
    sinks: Vec<(usize, String)>,
    /// `<(…)` words and their bodies: files a shell may read a script from.
    sources: Vec<(usize, String, String)>,
    outputs: Vec<(usize, Outputs)>,
}

/// [`PipelineFeeds`] for one command.
#[derive(Default)]
pub(super) struct StageFeeds {
    stdin: Vec<String>,
    stdin_producers: Vec<String>,
    sources: Vec<(String, String)>,
    outputs: Outputs,
    /// It comes from a `>(…)` and reads what the commands before it write.
    pub(super) is_sink: bool,
}

/// Where redirects send the output of a command or a group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Outputs {
    files: Vec<String>,
    /// Stdout goes to one of them.
    has_stdout: bool,
    /// Some output goes to another descriptor or a `>(…)`.
    is_passed_on: bool,
}

impl Outputs {
    /// `is_standard` is false for `3> target`.
    pub(super) fn add(&mut self, target: &str, is_standard: bool) {
        if target.is_empty() || target.starts_with(">(") || is_descriptor(target) {
            self.is_passed_on = true;
            return;
        }
        self.has_stdout |= is_standard;
        self.files.push(target.to_string());
    }

    /// Note a `>&2`. `2>&1` leaves stdout alone.
    pub(super) const fn pass_on(&mut self, op: RedirectOp) {
        self.is_passed_on |= takes_output(op);
    }

    /// Whether nothing goes where the output goes without the redirects.
    const fn is_moved(&self) -> bool {
        self.has_stdout && !self.is_passed_on
    }
}

/// Whether the target of a redirect stands for an open descriptor.
pub(super) fn is_descriptor(target: &str) -> bool {
    let target = fold_redundant_separators(target);
    ["/dev/std", "/dev/fd/", "/proc/self/fd/"]
        .iter()
        .any(|device| target.starts_with(device))
}

/// Whether the target of `op` receives the output of the command.
pub(super) const fn takes_output(op: RedirectOp) -> bool {
    matches!(
        op,
        RedirectOp::Stdout | RedirectOp::StdoutAppend | RedirectOp::Merge
    )
}

impl PipelineFeeds {
    /// `bodies` are the substitution bodies the lexer captured for the
    /// word; a quoted `'>(x)'` has none, so it stays a plain word.
    pub(super) fn note_word(&mut self, index: usize, text: &str, bodies: &[String]) {
        if let Some(body) = process_substitution_body(text, ">(", bodies) {
            self.sinks.push((index, body.to_string()));
        }
        if let Some(body) = process_substitution_body(text, "<(", bodies) {
            self.sources
                .push((index, text.to_string(), body.to_string()));
        }
    }

    pub(super) fn note_outputs(&mut self, index: usize, outputs: &Outputs) {
        if *outputs != Outputs::default() {
            self.outputs.push((index, outputs.clone()));
        }
    }

    pub(super) fn note_redirect(
        &mut self,
        index: usize,
        op: RedirectOp,
        target: &str,
        bodies: &[String],
    ) {
        match op {
            RedirectOp::Heredoc => self.stdin.push((index, target.to_string())),
            RedirectOp::Stdin => {
                if let Some(body) = process_substitution_body(target, "<(", bodies) {
                    self.stdin_producers.push((index, body.to_string()));
                }
            },
            _ => {
                self.note_word(index, target, bodies);
            },
        }
    }

    /// The feeds of each command. The commands of a `>(…)` body are added to
    /// `commands` right after the one whose output they read.
    pub(super) fn into_stages(
        self,
        commands: &mut Vec<Argv>,
        limits: Limits<'_>,
    ) -> Vec<StageFeeds> {
        let mut stages: Vec<StageFeeds> = Vec::new();
        stages.resize_with(commands.len(), StageFeeds::default);
        for (index, body) in self.stdin {
            if let Some(stage) = stages.get_mut(index) {
                stage.stdin.push(body);
            }
        }
        for (index, body) in self.stdin_producers {
            if let Some(stage) = stages.get_mut(index) {
                stage.stdin_producers.push(body);
            }
        }
        for (index, word, body) in self.sources {
            if let Some(stage) = stages.get_mut(index) {
                stage.sources.push((word, body));
            }
        }
        for (index, outputs) in self.outputs {
            if let Some(stage) = stages.get_mut(index) {
                stage.outputs = outputs;
            }
        }
        // From the back, so that the earlier places stay valid.
        for (index, body) in self.sinks.iter().rev() {
            let sink = parse_inner_shell(body, limits).commands;
            let at = (index + 1).min(commands.len());
            let feeds = sink.iter().map(|_| StageFeeds {
                is_sink: true,
                ..StageFeeds::default()
            });
            stages.splice(at..at, feeds);
            commands.splice(at..at, sink);
        }
        stages
    }
}

/// Where a stdin comes from.
#[derive(Clone)]
enum Origin {
    /// The output of these commands, by their number in the [`Program`].
    Commands(Range<usize>),
    /// The `<(…)` in the words of this command.
    Substitution(usize),
}

/// The stdin of a command or a group.
#[derive(Default)]
struct Stdin {
    texts: Vec<PipeText>,
    file: Option<String>,
    /// Part of it comes from a `<(…)` with unknown output.
    is_opaque: bool,
    /// What `texts` leaves out of the output of other commands.
    gap: Gap,
    origin: Option<Origin>,
    /// The same input for a command that takes operands from it. Empty when
    /// nothing in the line writes it.
    lines: Lines,
    /// The `find` calls whose conditions keep their output out of `texts`.
    finds: Vec<Rc<Argv>>,
    /// Some command has read `texts` or `lines`.
    used: Cell<bool>,
}

impl Stdin {
    fn of_group(input: &Input, command: usize) -> Self {
        Self {
            texts: input.text.iter().cloned().map(PipeText::plain).collect(),
            file: input.file.clone(),
            is_opaque: input.is_opaque,
            gap: Gap::default(),
            origin: input.is_opaque.then_some(Origin::Substitution(command)),
            lines: input.output.clone(),
            ..Self::default()
        }
    }

    fn len(&self) -> usize {
        let size = |texts: &[PipeText]| texts.iter().map(|t| t.text.len()).sum::<usize>();
        size(&self.texts).max(size(&self.lines.text))
    }

    fn lines(&self) -> Lines {
        if self.lines == Lines::default() {
            Lines::unknown()
        } else {
            self.lines.clone()
        }
    }
}

/// Whether the line leaves open what some commands write.
#[derive(Clone, Copy, Default)]
struct Gap {
    in_any: bool,
    /// Of the last command that may write something.
    in_last: bool,
}

impl Gap {
    /// Whether `reader`, which runs its stdin as code, may run what the line
    /// does not show. `(crontab -l; echo JOB) | crontab -` keeps the jobs
    /// that were there, so for anything but a shell the last command counts.
    fn hides_code_from(self, reader: &Argv) -> bool {
        if shell_script(reader).is_some() {
            self.in_any
        } else {
            self.in_last
        }
    }
}

/// What a list of commands writes.
#[derive(Default)]
struct Output {
    /// An entry for each command with known output.
    known: VecDeque<Vec<PipeText>>,
    gap: Gap,
    /// What a command that takes operands from it reads (see [`Lines`]).
    lines: VecDeque<PipeText>,
    has_names: bool,
    has_unknown: bool,
    finds: Vec<Rc<Argv>>,
}

impl Output {
    fn push(&mut self, parts: Vec<PipeText>, has_gap: bool, lines: Lines, finds: Vec<Rc<Argv>>) {
        self.append(Self {
            gap: Gap {
                in_any: has_gap,
                in_last: has_gap,
            },
            lines: lines.text.into(),
            has_names: lines.names,
            has_unknown: lines.unknown,
            finds,
            known: if parts.is_empty() {
                VecDeque::new()
            } else {
                VecDeque::from([parts])
            },
        });
    }

    fn append(&mut self, other: Self) {
        let is_silent = other.known.is_empty() && !other.gap.in_any;
        let gap = Gap {
            in_any: self.gap.in_any || other.gap.in_any,
            in_last: if is_silent {
                self.gap.in_last
            } else {
                other.gap.in_last
            },
        };
        append_shorter(&mut self.known, other.known);
        append_shorter(&mut self.lines, other.lines);
        self.has_names |= other.has_names;
        self.has_unknown |= other.has_unknown;
        self.finds.extend(other.finds);
        self.finds.truncate(FINDS_MAX);
        self.gap = gap;
    }

    /// The parts a single command wrote, or one text for several commands.
    fn texts(&self) -> Vec<PipeText> {
        if self.known.len() < 2 {
            return self.known.front().cloned().unwrap_or_default();
        }
        let mut whole: Vec<PipeText> = self.known.iter().map(|c| PipeText::joined(c)).collect();
        whole.extend(self.run_together());
        vec![PipeText::joined(&whole)]
    }

    /// The text of several commands when some leave their line open. Any of
    /// them may not have run, so `printf 'rm '; echo /usr` is read both as
    /// one line and as two.
    fn run_together(&self) -> Option<PipeText> {
        let whole: Vec<PipeText> = self.known.iter().map(|c| PipeText::joined(c)).collect();
        let (last, before) = whole.split_last()?;
        if !before.iter().any(|part| part.is_open) {
            return None;
        }
        let mut text = String::new();
        for part in &whole {
            text.push_str(&part.text);
            if !part.is_open {
                text.push('\n');
            }
        }
        Some(PipeText {
            is_open: last.is_open,
            ..PipeText::plain(text)
        })
    }

    fn lines(&self) -> Lines {
        Lines {
            text: self
                .lines
                .iter()
                .cloned()
                .chain(self.run_together())
                .collect(),
            names: self.has_names,
            unknown: self.has_unknown,
        }
    }
}

/// Moves the shorter of the two, so that deep nesting stays cheap.
fn append_shorter<T>(to: &mut VecDeque<T>, mut from: VecDeque<T>) {
    if to.len() < from.len() {
        std::mem::swap(to, &mut from);
        for item in from.into_iter().rev() {
            to.push_front(item);
        }
    } else {
        to.append(&mut from);
    }
}

/// The list of commands the walk is in: the line, or a group.
#[derive(Default)]
struct Scope {
    stdin: Rc<Stdin>,
    /// Of the pipelines that ended.
    written: Output,
    /// The pipeline stage the walk is in: its stdin, its first command, and
    /// what it wrote so far.
    stage_stdin: Rc<Stdin>,
    stage_start: usize,
    stage_written: Output,
    /// Its output goes to a file instead. In zsh a pipe gets it too.
    is_moved: bool,
}

impl Scope {
    fn end_pipeline(&mut self, next: usize) {
        let written = std::mem::take(&mut self.stage_written);
        if !std::mem::take(&mut self.is_moved) {
            self.written.append(written);
        }
        self.stage_stdin = Rc::clone(&self.stdin);
        self.stage_start = next;
    }
}

/// The commands whose stdin comes from other commands of the line.
#[derive(Default)]
pub(super) struct Readers {
    /// Pipeline and stage of every command.
    places: Vec<(usize, usize)>,
    origins: Vec<Option<Origin>>,
    functions: Vec<String>,
}

struct FunctionOutput {
    text: Rc<Definition>,
    /// See [`PipeText`].
    is_open: bool,
    has_gap: bool,
}

struct Follower<'a> {
    limits: Limits<'a>,
    scopes: Vec<Scope>,
    files: HashMap<String, Vec<Rc<Definition>>>,
    aliases: HashMap<String, Vec<Definition>>,
    functions: HashMap<String, Vec<FunctionOutput>>,
    /// The output of the one whose body just ended.
    defined: Option<Rc<Definition>>,
    /// Some output was too much to keep.
    gave_up: bool,
}

/// Feed every command what the line says it reads, and surface the files and
/// aliases that one command makes for a later one: `echo CODE > x.sh; bash
/// x.sh`, `alias k='rm -rf'; k /usr`.
///
/// Only text the command line spells out is followed. A file it does not
/// show is a script like any other, which ptuf does not read. A file keeps
/// all texts written to it: the later write may not have run (`false && …`).
pub(super) fn follow(
    program: &mut Program,
    feeds: Vec<Vec<StageFeeds>>,
    limits: Limits<'_>,
) -> Readers {
    let Some(limits) = limits.deeper() else {
        return Readers::default();
    };
    let mut readers = Readers {
        functions: program.names.clone(),
        ..Readers::default()
    };
    let mut follower = Follower {
        limits,
        scopes: vec![Scope::default()],
        files: HashMap::new(),
        aliases: HashMap::new(),
        functions: HashMap::new(),
        defined: None,
        gave_up: false,
    };
    let mut feeds = feeds.into_iter().flatten();
    for (number, command) in program.commands.iter().enumerate() {
        for op in &command.ops {
            follower.op(op, number, &program.names);
        }
        let Some(pipeline) = program.pipelines.get_mut(command.pipeline) else {
            break;
        };
        let Some(feeds) = feeds.next() else {
            break;
        };
        let has_own = command.input.as_ref().is_some_and(|i| i.is_stdin);
        let stdin = follower.stdin(&feeds, number, has_own);
        // A redirect of the command itself wins over the group's.
        let origin = match stdin.origin {
            Some(Origin::Commands(_)) if has_own => None,
            _ => stdin.origin.clone(),
        };
        readers.places.push((command.pipeline, command.stage));
        readers.origins.push(origin);
        follower.command(command, pipeline, &feeds, &stdin);
    }
    readers
}

impl Follower<'_> {
    fn op(&mut self, op: &Op, next: usize, names: &[String]) {
        let defined = self.defined.take();
        let Some(scope) = self.scopes.last_mut() else {
            return;
        };
        match op {
            Op::Pipe => {
                let before = scope.stage_start..next;
                let written = std::mem::take(&mut scope.stage_written);
                let is_moved = std::mem::take(&mut scope.is_moved);
                let mut lines = written.lines();
                if is_moved {
                    (lines.names, lines.unknown) = (false, false);
                }
                scope.stage_stdin = Rc::new(Stdin {
                    texts: written.texts(),
                    lines,
                    gap: if is_moved {
                        Gap::default()
                    } else {
                        written.gap
                    },
                    origin: Some(Origin::Commands(before)),
                    finds: written.finds,
                    ..Stdin::default()
                });
                scope.stage_start = next;
            },
            Op::And
            | Op::Or
            | Op::End
            | Op::Then
            | Op::Else
            | Op::Do
            | Op::Arm
            | Op::ArmEnd { .. } => scope.end_pipeline(next),
            Op::OpenSubshell | Op::OpenBrace | Op::If | Op::Loop(_) | Op::Case => {
                let stdin = Rc::clone(&scope.stage_stdin);
                self.scopes.push(Scope {
                    stage_stdin: Rc::clone(&stdin),
                    stdin,
                    stage_start: next,
                    ..Scope::default()
                });
            },
            Op::Close => {
                if let Some(mut closed) = self.scopes.pop() {
                    closed.end_pipeline(next);
                    if let Some(outer) = self.scopes.last_mut() {
                        outer.stage_written.append(closed.written);
                    }
                }
            },
            Op::Input(input, _) if !input.is_stdin && input.text.is_none() => {},
            Op::Input(input, command) => {
                let mut stdin = Stdin::of_group(input, *command);
                let written = stdin.file.as_deref().map(file_key);
                if let Some(texts) = written.and_then(|file| self.files.get(&file)) {
                    for text in texts {
                        let Some(text) = text.take(self.limits) else {
                            self.gave_up = true;
                            break;
                        };
                        stdin.texts.push(PipeText::plain(text.to_string()));
                        stdin.lines.add(Lines::plain(text.to_string()));
                    }
                    stdin.file = None;
                }
                if !input.is_stdin {
                    let outer = &scope.stdin;
                    self.gave_up |= !charge(outer.len(), self.limits);
                    stdin.texts.extend(outer.texts.iter().cloned());
                    stdin.lines.add(outer.lines());
                    stdin.finds.clone_from(&outer.finds);
                    stdin.file.clone_from(&outer.file);
                    stdin.is_opaque |= outer.is_opaque;
                    stdin.gap = outer.gap;
                    stdin.origin = outer.origin.clone().or(stdin.origin);
                }
                scope.stdin = Rc::new(stdin);
                scope.stage_stdin = Rc::clone(&scope.stdin);
            },
            Op::Output(outputs) => {
                scope.is_moved |= outputs.is_moved();
                if outputs.files.is_empty() {
                    return;
                }
                let text = defined.unwrap_or_else(|| {
                    let texts = scope.stage_written.texts();
                    Rc::new(Definition::new(PipeText::joined(&texts).text))
                });
                if !scope.is_moved && !charge(text.text.len(), self.limits) {
                    scope.stage_written = Output::default();
                    self.gave_up = true;
                }
                self.write(&text, outputs.files.iter().map(String::as_str));
            },
            Op::BodyEnd(body) => {
                let written = std::mem::take(&mut scope.stage_written);
                let texts = written.texts();
                if let Some(name) = names.get(*body)
                    && !texts.is_empty()
                {
                    let whole = PipeText::joined(&texts);
                    let text = Rc::new(Definition::new(whole.text));
                    self.defined = Some(Rc::clone(&text));
                    let outputs = self.functions.entry(name.clone()).or_default();
                    outputs.push(FunctionOutput {
                        text,
                        is_open: whole.is_open,
                        has_gap: written.gap.in_any,
                    });
                }
            },
            Op::Stage | Op::Background | Op::Body(_) | Op::Array(_) | Op::ArrayEnd => {},
        }
    }

    /// The stdin of `cmd`: its own redirects, or else that of its stage.
    /// `has_own` is whether it has a redirect for it.
    fn stdin(&self, feeds: &StageFeeds, number: usize, has_own: bool) -> Rc<Stdin> {
        let Some(scope) = self.scopes.last() else {
            return Rc::default();
        };
        if feeds.is_sink {
            return Rc::new(Stdin {
                texts: scope.stage_written.texts(),
                lines: scope.stage_written.lines(),
                finds: scope.stage_written.finds.clone(),
                gap: scope.stage_written.gap,
                origin: Some(Origin::Commands(scope.stage_start..number)),
                ..Stdin::default()
            });
        }
        if feeds.stdin.is_empty() && feeds.stdin_producers.is_empty() {
            // zsh reads both a pipe and a file.
            if has_own && Rc::ptr_eq(&scope.stage_stdin, &scope.stdin) {
                return Rc::default();
            }
            return Rc::clone(&scope.stage_stdin);
        }
        let mut stdin = Stdin {
            texts: feeds.stdin.iter().cloned().map(PipeText::plain).collect(),
            ..Stdin::default()
        };
        stdin.lines.text.clone_from(&stdin.texts);
        for body in &feeds.stdin_producers {
            let segments = parse_with_limits(body, self.limits).segments;
            let (output, complete) = literal_script_output(&segments);
            stdin.is_opaque |= !complete;
            stdin.lines.add(output::script_output(&segments, 0));
            stdin.texts.push(output);
            stdin.origin = Some(Origin::Substitution(number));
        }
        Rc::new(stdin)
    }

    fn command(
        &mut self,
        command: &Command,
        pipeline: &mut Pipeline,
        feeds: &StageFeeds,
        stdin: &Stdin,
    ) {
        let file = pipeline
            .redirects
            .iter()
            .find(|r| r.op == RedirectOp::Stdin)
            .map(|r| r.target.as_str());
        let Some(cmd) = pipeline.commands.get_mut(command.stage) else {
            return;
        };
        for (word, body) in &feeds.sources {
            if script_file(cmd).as_deref() == Some(word) {
                let (code, complete) =
                    literal_script_output(&parse_with_limits(body, self.limits).segments);
                merge_inner_shell(cmd, &code.text, self.limits);
                if !complete {
                    cmd.subst_argv.push(unresolved());
                }
            }
        }
        let unwrapped = unwrap_all_prefix_wrappers(cmd).into_owned();
        self.run_definitions(cmd, file.or(stdin.file.as_deref()), &mut Vec::new());
        if unwrapped.head == "alias" {
            let definitions = unwrapped.args.iter().filter_map(|a| a.split_once('='));
            for (name, value) in definitions {
                let values = self.aliases.entry(name.to_string()).or_default();
                values.push(Definition::new(value.to_string()));
            }
        }
        let reads_script = reads_script_from_stdin(&unwrapped);
        if std::mem::take(&mut self.gave_up) || (stdin.is_opaque && reads_script) {
            cmd.subst_argv.push(unresolved());
        }
        let mut texts = stdin.texts.as_slice();
        let mut lines = stdin.lines();
        let is_again = (reads_script || handles_stdin(&unwrapped)) && stdin.used.replace(true);
        let size = stdin.len();
        if size > 0 && is_again && !charge(size, self.limits) {
            cmd.subst_argv.push(unresolved());
            texts = &[];
            lines = Lines::unknown();
        }
        if !texts.is_empty() && reads_script && stdin.gap.hides_code_from(&unwrapped) {
            cmd.subst_argv.push(unresolved());
        }
        let mut output = literal_output(&unwrapped, texts);
        // The name of a function before its body, or the pattern of a `case`.
        let is_name = command.inert && !feeds.is_sink;
        let has_gap = if is_name {
            false
        } else if self.functions.contains_key(&cmd.head) {
            self.add_function_output(cmd, &mut output)
        } else if output.is_empty() {
            !self.writes_nothing(&unwrapped, &feeds.outputs)
        } else {
            handles_stdin(&unwrapped) && (stdin.gap.in_any || stdin.is_opaque)
        };
        let tee_files = unwrapped
            .positional()
            .filter(|_| unwrapped.head_basename() == "tee");
        let finds = if output.is_empty() && FIND_HEADS.contains(&&*unwrapped.head_basename()) {
            vec![Rc::new(unwrapped.clone())]
        } else {
            self.listed_by(cmd, &unwrapped, stdin, is_again)
        };
        let printed = if is_name {
            Lines::default()
        } else if self.functions.contains_key(&cmd.head) {
            Lines {
                text: output.clone(),
                names: false,
                unknown: has_gap,
            }
        } else if takes_operands_from_stdin(&unwrapped) {
            feed_operands(cmd, &unwrapped, lines, self.limits);
            Lines::unknown()
        } else if !feeds.outputs.is_moved() && self.writes_nothing(&unwrapped, &feeds.outputs) {
            Lines::default()
        } else {
            output::stage_output(&unwrapped, lines, 0)
        };
        let mut files = feeds
            .outputs
            .files
            .iter()
            .map(String::as_str)
            .chain(tee_files)
            .peekable();
        if files.peek().is_some() {
            let text = Rc::new(Definition::new(PipeText::joined(&output).text));
            self.write(&text, files);
        }
        feed_stdin(cmd, &unwrapped, texts, self.limits);
        if let Some(scope) = self.scopes.last_mut() {
            scope.stage_written.push(output, has_gap, printed, finds);
            scope.is_moved = feeds.outputs.is_moved();
        }
    }

    /// The earlier `find` calls whose output `cmd` passes on. An `xargs` runs its
    /// command on what they found.
    fn listed_by(
        &self,
        cmd: &mut Argv,
        unwrapped: &Argv,
        stdin: &Stdin,
        is_again: bool,
    ) -> Vec<Rc<Argv>> {
        let head = unwrapped.head_basename();
        if LINE_FILTERS.contains(&&*head) {
            return stdin.finds.clone();
        }
        if head == "xargs" {
            for (number, find) in stdin.finds.iter().enumerate() {
                if (is_again || number > 0) && !charge(argv_cost(find), self.limits) {
                    cmd.subst_argv.push(unresolved());
                    break;
                }
                feed_found(cmd, unwrapped, find, self.limits);
            }
        }
        Vec::new()
    }

    /// Add what the function that `cmd` calls writes. Returns whether that is
    /// not all of it.
    fn add_function_output(&self, cmd: &mut Argv, output: &mut Vec<PipeText>) -> bool {
        let mut has_gap = false;
        for written in self.functions.get(&cmd.head).into_iter().flatten() {
            let Some(text) = written.text.take(self.limits) else {
                cmd.subst_argv.push(unresolved());
                break;
            };
            output.push(PipeText {
                is_open: written.is_open,
                ..PipeText::plain(text.to_string())
            });
            has_gap |= written.has_gap;
        }
        has_gap
    }

    /// Whether nothing of `argv` gets to the stdout of its group.
    fn writes_nothing(&self, argv: &Argv, outputs: &Outputs) -> bool {
        let name = argv.head.as_str();
        // The start or the end of a group.
        let is_syntax = name.is_empty() || RESERVED_PREFIXES.contains(&name);
        if is_syntax || outputs.is_moved() {
            return true;
        }
        if self.aliases.contains_key(name) || self.functions.contains_key(name) {
            return false;
        }
        match name {
            // They print what is set.
            "export" | "set" | "trap" => !argv.args.is_empty(),
            _ => SILENT.contains(&name),
        }
    }

    fn write<'f>(&mut self, text: &Rc<Definition>, files: impl IntoIterator<Item = &'f str>) {
        if text.text.is_empty() {
            return;
        }
        for file in files {
            let texts = self.files.entry(file_key(file)).or_default();
            texts.push(Rc::clone(text));
        }
    }

    /// Surface what `cmd` runs when it is an alias, or runs a file written
    /// before, and the same for its substitutions. `calls` are the aliases
    /// it comes from.
    fn run_definitions(&self, cmd: &mut Argv, stdin_file: Option<&str>, calls: &mut Vec<String>) {
        if self.files.is_empty() && self.aliases.is_empty() {
            return;
        }
        for body in &mut cmd.subst_argv {
            if body.head.is_empty() {
                for stage in &mut body.inner_argv {
                    self.run_definitions(stage, None, calls);
                }
            }
            self.run_definitions(body, None, calls);
        }
        self.run_file(cmd, stdin_file);
        self.run_alias(cmd, stdin_file, calls);
    }

    fn run_file(&self, cmd: &mut Argv, stdin_file: Option<&str>) {
        if self.files.is_empty() {
            return;
        }
        let unwrapped = unwrap_all_prefix_wrappers(cmd);
        let (file, by_path) = match shell_script(&unwrapped) {
            Some(ShellScript::File(file)) => (Some(file), false),
            Some(ShellScript::Stdin) => (stdin_file, false),
            None if unwrapped.head.contains('/') => (Some(unwrapped.head.as_str()), true),
            None => (None, false),
        };
        let texts = file
            .and_then(|f| self.files.get(&file_key(f)))
            .filter(|texts| !by_path || texts.iter().any(|t| is_shell_text(&t.text)));
        for text in texts.into_iter().flatten() {
            let Some(code) = text.take(self.limits) else {
                cmd.subst_argv.push(unresolved());
                return;
            };
            merge_inner_shell(cmd, code, self.limits);
        }
    }

    /// Like a shell, never expands an alias inside itself (`alias ls='ls
    /// -l'`).
    fn run_alias(&self, cmd: &mut Argv, stdin_file: Option<&str>, calls: &mut Vec<String>) {
        let Some(values) = self.aliases.get(&cmd.head) else {
            return;
        };
        if calls.contains(&cmd.head) {
            return;
        }
        if calls.len() == ALIAS_DEPTH_MAX {
            cmd.subst_argv.push(unresolved());
            return;
        }
        calls.push(cmd.head.clone());
        for value in values {
            let Some(codes) = self.alias_codes(value, &cmd.args) else {
                cmd.subst_argv.push(unresolved());
                break;
            };
            let old = cmd.inner_argv.len();
            for code in codes {
                merge_inner_shell(cmd, &code, self.limits);
            }
            for inner in &mut cmd.inner_argv[old..] {
                self.run_definitions(inner, stdin_file, calls);
            }
        }
        calls.pop();
    }

    /// The code an alias call runs. After a value that ends in a blank the
    /// next word is an alias too (`alias sudo='sudo '`), but not when the
    /// call itself comes from another alias, so that code is a second one.
    /// `None` when the allowance does not cover it.
    fn alias_codes(&self, value: &Definition, args: &[String]) -> Option<Vec<String>> {
        let code = value.take(self.limits)?.to_string();
        let mut codes = vec![with_args(&code, args)];
        let mut open = vec![(code, args)];
        while let Some((code, rest)) = open.pop() {
            if code.ends_with([' ', '\t'])
                && let [next, after @ ..] = rest
                && self.aliases.contains_key(next)
            {
                let words = self.expand_word(next)?;
                // One value is the usual case, and adds to `code` in place.
                let (first, others) = words.split_first()?;
                for word in others {
                    charge(code.len(), self.limits).then_some(())?;
                    open.push((format!("{code}{word}"), after));
                }
                open.push((code + first, after));
            } else if rest.len() < args.len() {
                codes.push(with_args(&code, rest));
            }
        }
        Some(codes)
    }

    /// What the alias `name` stands for, with the first word of its value
    /// expanded too: one text for each way its definitions may have run.
    fn expand_word(&self, name: &str) -> Option<Vec<String>> {
        let mut words = Vec::new();
        let mut open = vec![(vec![name], String::new())];
        while let Some((names, tail)) = open.pop() {
            for value in self.aliases.get(*names.last()?).into_iter().flatten() {
                let value = value.take(self.limits)?;
                let end = value.find(|c: char| !c.is_alphanumeric() && c != '_' && c != '-');
                let (first, rest) = value.split_at(end.unwrap_or(value.len()));
                let tail = format!("{rest}{tail}");
                if names.contains(&first) || !self.aliases.contains_key(first) {
                    words.push(format!("{first}{tail}"));
                } else if names.len() == ALIAS_DEPTH_MAX {
                    return None;
                } else {
                    open.push(([&names[..], &[first]].concat(), tail));
                }
            }
        }
        Some(words)
    }
}

/// `code` with more words. The lexer has unquoted them, so they are quoted
/// again.
fn with_args(code: &str, args: &[String]) -> String {
    let quoted = args
        .iter()
        .map(|arg| format!(" '{}'", arg.replace('\'', "'\\''")));
    std::iter::once(code.to_string()).chain(quoted).collect()
}

/// Commands that write nothing to stdout.
const SILENT: &[&str] = &[
    ":", "true", "false", "test", "[", "[[", "((", "for", "select", "case", "read", "cd", "local",
    "unset", "shift", "shopt", "exit", "return", "break", "continue", "sleep", "wait",
];

/// Whether `argv` does something with text on its stdin that the parser
/// follows, other than run it.
fn handles_stdin(argv: &Argv) -> bool {
    let head = &*argv.head_basename();
    LINE_FILTERS.contains(&head)
        || matches!(head, "xargs" | "tac" | "grep" | "egrep" | "fgrep")
        || parallel::is_parallel(head)
}

/// Pay for one more reading of `len` bytes.
pub(super) fn charge(len: usize, limits: Limits<'_>) -> bool {
    let expansion = limits.budget.expansion;
    let left = expansion.get().checked_sub(len + size_of::<Argv>());
    expansion.set(left.unwrap_or(0));
    left.is_some()
}

/// `./x.sh`, `.//x.sh` and `x.sh` are one file.
fn file_key(path: &str) -> String {
    let path = fold_redundant_separators(path);
    path.trim_start_matches("./").to_string()
}

impl Readers {
    /// Add a pipeline for each command that runs its stdin as a program when
    /// that comes from a pipeline other than its own, as in `curl URL | {
    /// true; bash; }`. The rules look for the two in one pipeline.
    ///
    /// The other commands of the group are left out: in `curl URL | while
    /// read l; do bash check.sh "$l"; done` the script is not what was
    /// downloaded.
    pub(super) fn join(&self, readings: &mut [Vec<Pipeline>], limits: Limits<'_>) {
        let mut joined = Vec::new();
        for (number, place) in self.places.iter().enumerate() {
            if self.origins[number].is_none() {
                continue;
            }
            let programs: Vec<&Argv> = commands_at(readings, *place)
                .filter_map(|cmd| self.program_reader(cmd))
                .collect();
            if programs.is_empty() {
                continue;
            }
            let Some(commands) = self.upstream(readings, number, limits) else {
                joined.push((place.0, None));
                break;
            };
            if !commands.is_empty() {
                let commands = commands.into_iter().chain(programs).cloned().collect();
                joined.push((place.0, Some(commands)));
            }
        }
        for (pipeline, commands) in joined {
            if let Some(commands) = commands {
                readings[pipeline].push(Pipeline {
                    commands,
                    redirects: Vec::new(),
                });
            } else {
                limits.vars.overflowed.set(false);
                report_overflow(&mut readings[pipeline..]);
            }
        }
    }

    /// The command that runs its stdin as a program: `cmd`, or one in the
    /// body of the function it calls.
    fn program_reader<'r>(&self, cmd: &'r Argv) -> Option<&'r Argv> {
        if reads_program_from_stdin(cmd) {
            return Some(cmd);
        }
        if !self.functions.contains(&cmd.head) {
            return None;
        }
        cmd.inner_argv
            .iter()
            .find_map(|inner| self.program_reader(inner))
    }

    /// The command of the group or stage `range` to go on from: one that
    /// reads what the group reads, or else one that reads a `<(…)`.
    fn origin_of_group(&self, range: &Range<usize>) -> usize {
        let find = |is_wanted: &dyn Fn(&Origin) -> bool| {
            range
                .clone()
                .find(|at| self.origins[*at].as_ref().is_some_and(is_wanted))
        };
        find(&|o| matches!(o, Origin::Commands(before) if before.end <= range.start))
            .or_else(|| find(&|o| matches!(o, Origin::Substitution(_))))
            .unwrap_or(range.start)
    }

    /// The commands whose output reaches command `number`, in order; none
    /// when its own pipeline already shows them all. `None` when they do not
    /// fit the budget.
    fn upstream<'r>(
        &self,
        readings: &'r [Vec<Pipeline>],
        number: usize,
        limits: Limits<'_>,
    ) -> Option<Vec<&'r Argv>> {
        let budget = limits.vars;
        let own = self.places[number];
        let mut is_hidden =
            commands_at(readings, own).any(|cmd| self.functions.contains(&cmd.head));
        let mut sources: Vec<&Argv> = Vec::new();
        let mut at = number;
        while let Some(origin) = &self.origins[at] {
            let mut add = |cmd: &'r Argv| {
                sources.push(cmd);
                budget.take(argv_cost(cmd), budget.reserve())
            };
            match origin {
                Origin::Substitution(command) => {
                    is_hidden |= *command != number;
                    let Some(place) = self.places.get(*command) else {
                        break;
                    };
                    let mut commands = commands_at(readings, *place);
                    if !commands.all(|cmd| cmd.subst_argv.iter().all(&mut add)) {
                        return None;
                    }
                    break;
                },
                Origin::Commands(range) => {
                    let mut ignores_stdin = range.len() == 1;
                    for place in self.places[range.clone()].iter().rev() {
                        is_hidden |= place.0 != own.0;
                        for cmd in commands_at(readings, *place) {
                            ignores_stdin &= writes_only_its_own(cmd);
                            if !add(cmd) {
                                return None;
                            }
                        }
                    }
                    if ignores_stdin || range.is_empty() {
                        break;
                    }
                    at = self.origin_of_group(range);
                },
            }
        }
        if !is_hidden {
            sources.clear();
        }
        sources.reverse();
        Some(sources)
    }
}

fn commands_at(
    readings: &[Vec<Pipeline>],
    (pipeline, stage): (usize, usize),
) -> impl Iterator<Item = &Argv> {
    readings[pipeline]
        .iter()
        .filter_map(move |reading| reading.commands.get(stage))
}

/// Whether what `argv` writes has nothing to do with its stdin.
fn writes_only_its_own(argv: &Argv) -> bool {
    let argv = unwrap_all_prefix_wrappers(argv);
    let head = &*argv.head_basename();
    matches!(head, "echo" | "printf")
        || FIND_HEADS.contains(&head)
        || (head == "cat"
            && argv.positional().next().is_some()
            && !argv.args.iter().any(|a| a == "-"))
}

/// An interpreter other than a shell that runs a program from stdin.
struct Interpreter {
    name: &'static str,
    /// Letters of its options that take the rest of the word, or else the
    /// next one, as a value.
    with_value: &'static str,
    /// Letters that take only the rest of the word.
    with_rest: &'static str,
    /// Letters of the options that give the program.
    with_code: &'static str,
}

const fn interpreter(
    name: &'static str,
    with_value: &'static str,
    with_rest: &'static str,
    with_code: &'static str,
) -> Interpreter {
    Interpreter {
        name,
        with_value,
        with_rest,
        with_code,
    }
}

const INTERPRETERS: &[Interpreter] = &[
    interpreter("python", "WXQ", "", "cm"),
    interpreter("pypy", "WXQ", "", "cm"),
    interpreter("ruby", "IrCEK", "iFTWx0", "e"),
    interpreter("perl", "I", "iFlMmDdxC0V", "eE"),
    interpreter("node", "rC", "", "ep"),
    interpreter("php", "dcz", "", "rBRFfS"),
    interpreter("lua", "l", "", "e"),
    interpreter("luajit", "l", "jO", "eb"),
    interpreter("csh", "", "", "c"),
    interpreter("tcsh", "", "", "c"),
    interpreter("tclsh", "", "", ""),
    interpreter("osascript", "ls", "", "e"),
];

/// Interpreters whose options are not followed. They run stdin when a word
/// says so.
const DASH_INTERPRETERS: &[&str] = &["deno", "bun", "Rscript", "rscript", "pwsh", "powershell"];

/// Long options that take the next word as a value.
const LONG_WITH_VALUE: &[&str] = &[
    "import",
    "require",
    "loader",
    "experimental-loader",
    "conditions",
    "input-type",
    "env-file",
    "disable-warning",
    "title",
    "encoding",
    "external-encoding",
    "internal-encoding",
    "check-hash-based-pycs",
    "define",
    "php-ini",
    "zend-extension",
];

/// Whether `argv` is an interpreter that gets its program from stdin.
fn reads_program_from_stdin(argv: &Argv) -> bool {
    let argv = unwrap_all_prefix_wrappers(argv);
    if reads_script_from_stdin(&argv) {
        return true;
    }
    let head = &*argv.head_basename();
    let is_stdin = |arg: &str| arg == "-" || STDIN_DEVICES.contains(&arg);
    if DASH_INTERPRETERS.contains(&head) {
        return argv.args.iter().any(|arg| is_stdin(arg))
            || (matches!(head, "pwsh" | "powershell") && argv.args.is_empty());
    }
    let name = head.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let Some(known) = INTERPRETERS.iter().find(|known| known.name == name) else {
        return false;
    };
    let mut words = argv
        .args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.is_empty());
    while let Some(arg) = words.next() {
        if is_stdin(arg) {
            return true;
        }
        let Some(option) = arg.strip_prefix('-') else {
            // A script.
            return false;
        };
        if let Some(long) = option.strip_prefix('-') {
            if ["eval", "print", "version", "help", "test", "check"].contains(&long)
                || long.starts_with("eval=")
            {
                return false;
            }
            if LONG_WITH_VALUE.contains(&long) {
                words.next();
            }
            continue;
        }
        for (at, letter) in option.char_indices() {
            if known.with_code.contains(letter) {
                return false;
            }
            if known.with_rest.contains(letter) {
                break;
            }
            if known.with_value.contains(letter) {
                if at + letter.len_utf8() == option.len() {
                    words.next();
                }
                break;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use crate::facts::shell::{UNRESOLVED_HEAD, parse, unwrap_all_prefix_wrappers};

    /// The heads of the commands surfaced with `/usr` as an operand, and `$`
    /// when something runs that the line does not show.
    fn found(code: &str) -> Vec<String> {
        let bash = parse(code);
        let mut heads: Vec<String> = bash
            .commands()
            .into_iter()
            .map(unwrap_all_prefix_wrappers)
            .filter(|c| {
                c.head == UNRESOLVED_HEAD || c.head == "rm" && c.args.contains(&"/usr".into())
            })
            .map(|c| c.head.clone())
            .collect();
        heads.dedup();
        heads
    }

    fn check(cases: &[&str], expected: &[&str]) {
        for code in cases {
            assert_eq!(found(code), expected, "{code}");
        }
    }

    /// Whether some pipeline has `sh` after `curl`.
    fn pipes_download(code: &str) -> bool {
        parse(code).segments.iter().any(|pipe| {
            let heads: Vec<String> = pipe
                .commands
                .iter()
                .map(|c| unwrap_all_prefix_wrappers(c).head_basename().to_string())
                .collect();
            let curl = heads.iter().position(|head| head == "curl");
            curl.is_some_and(|at| heads[at..].contains(&"bash".to_string()))
        })
    }

    #[test]
    fn the_output_of_a_group_goes_to_its_file() {
        check(
            &[
                "{ echo 'rm -rf /usr'; } > x; bash x",
                "( echo 'rm -rf /usr' ) > x; bash x",
                "( echo 'rm -rf /usr' ) &> x\nbash x",
                "{ echo a; echo 'rm -rf /usr'; echo b; } >> ./x; . x",
                "if true; then echo 'rm -rf /usr'; fi > x; bash x",
                "for i in 1; do echo 'rm -rf /usr'; done > x; bash x",
                "case a in a) echo 'rm -rf /usr';; esac > x; bash x",
                "{ { echo 'rm -rf /usr'; }; } > x; bash x",
                "{ echo 'rm -rf /usr' | cat; } > x && ./x",
                "{ echo 'rm -rf /usr'; } > x > y; bash y",
                "{ echo 'rm -rf /usr'; } 2> e > x; bash x",
                "{ echo 'rm -rf /usr'; } > x > >(cat); bash x",
                "{ printf 'rm -rf '; echo /usr; } > x; bash x",
                "{ echo -n 'rm -rf '; echo /usr; } > x; bash x",
                "{ printf 'rm -rf /usr'; false && echo x; } > x; bash x",
                "{ cat; } <<< 'rm -rf /usr' > x; bash x",
                "{ cat <<E\nrm -rf /usr\nE\n} > x; bash x",
                "f() { echo 'rm -rf /usr'; }; f > x; bash x",
                "f() { echo 'rm -rf /usr'; } > x; f; bash x",
                "{ echo 'rm -rf /usr'; } > d/x; bash .//d/./x",
                "{ echo 'rm -rf /usr'; } > /dev/shm/x; bash /dev/shm/x",
                "{ echo 'rm -rf /usr' >&3; } 3> x; bash x",
                "f() { printf 'rm -rf '; }; { f; echo /usr; } > x; bash x",
                "echo 'rm -rf /usr' > 1; bash 1",
                "echo 'rm -rf /usr' >&x; bash x",
                "f() { printf r; printf 'm -rf '; }; { f; echo /usr; } > x; bash x",
                "echo 'rm -rf /usr' > x; alias b=bash; b < x",
                "echo 'rm -rf /usr' > x; echo $(bash x)",
                "echo 'rm -rf /usr' > x; echo $(true | bash x)",
            ],
            &["rm"],
        );
        check(
            &[
                "{ echo 'rm -rf /usr'; } > x; bash y",
                "{ echo 'rm -rf /usr'; } 2> x; bash x",
                "{ echo ls; } > x; bash x; echo 'rm -rf /usr'",
                "{ echo ls; }; echo 'rm -rf /usr' > y; bash x",
                "{ echo 'rm -rf /usr' > y; echo ls; } | cat; bash x",
                "{ { echo 'rm -rf /usr'; } > y; echo ls; } > x; bash x",
                "{ cat notes; } > x; bash x",
                "{ echo 'rm -rf /usr' > y; echo ls; } > x; bash x",
                "{ echo 'rm -rf /usr' > y && true; echo ls; } | bash",
            ],
            &[],
        );
    }

    #[test]
    fn a_process_substitution_or_a_device_passes_output_on() {
        for (target, is_moved) in [
            (">(cat)", false),
            ("/dev/fd/1", false),
            ("", false),
            ("x", true),
        ] {
            let mut outputs = super::Outputs::default();
            outputs.add("y", true);
            outputs.add(target, true);
            assert_eq!(outputs.is_moved(), is_moved, "{target}");
        }
    }

    #[test]
    fn every_command_of_a_group_reads_its_stdin() {
        check(
            &[
                "echo 'rm -rf /usr' | { true; bash; }",
                "echo 'rm -rf /usr' | while true; do bash; done",
                "echo 'rm -rf /usr' | (cat; true) | bash",
                "echo /usr | { true; xargs rm -rf; }",
                "{ true; bash; } <<< 'rm -rf /usr'",
                "{ true; bash; } < <(echo 'rm -rf /usr')",
                "{ bash <<< ls; bash; } <<< 'rm -rf /usr'",
                "echo 'rm -rf /usr' > x; { true; bash; } < x",
                "echo 'rm -rf /usr' > x; { cat | bash; } < x",
                "(echo 'rm -rf /usr'; true) | bash",
                "(echo 'rm -rf /usr') > >(bash)",
                "echo 'rm -rf /usr' | tee >(bash)",
                "{ echo 'rm -rf /usr'; } 3> log | bash",
                "{ echo 'rm -rf /usr'; } >&1 | bash",
                "{ echo 'rm -rf /usr'; } <> log | bash",
                "{ echo 'rm -rf /usr' > /dev/stdout; } | bash",
                // zsh sends it to both.
                "{ echo 'rm -rf /usr'; } > y | bash",
                "echo 'rm -rf /usr' | bash < y",
                "echo 'rm -rf /usr' | { true; bash; } 3< y",
                "echo 'rm -rf /usr' | { true; bash; } 3< <(echo ls)",
                "echo 'rm -rf /usr' | { true; bash 3< y; }",
                "echo 'rm -rf /usr' | { true; bash <&0; }",
                "case a in a) bash <<< 'rm -rf /usr';; esac",
            ],
            &["rm"],
        );
        check(
            &[
                "echo 'rm -rf /usr' | { true; }; bash",
                "echo 'rm -rf /usr' | { bash x; }",
                "{ true; } <<< 'rm -rf /usr'; bash",
                "echo 'rm -rf /usr' | { true; bash < y; }",
                "echo 'rm -rf /usr' | { true; bash < y 3< z; }",
                "echo 'rm -rf /usr' | { true; bash 3< z < y; }",
                "echo 'rm -rf /usr' | { true; bash; } <<< ls",
                "echo 'rm -rf /usr' > x; { true; bash; } 3< x",
                "(bash); case a in a) cat <<< 'rm -rf /usr';; esac",
                "(bash) < '<(x)'",
                "( true; bash ) < \\<\\(x\\)",
            ],
            &[],
        );
    }

    #[test]
    fn a_shell_that_may_read_unknown_text_is_reported() {
        check(
            &[
                "{ ./gen; echo ls; } | bash",
                "{ echo ls; ./gen; } | bash",
                "{ echo ls; ./gen > /dev/stderr; } | bash",
                "{ echo ls; ./gen; } | cat | bash",
                "{ echo ls; set; } | bash",
                "{ ./gen; echo ls; } | { true; bash; }",
                "{ ./gen; echo ls; } > >(bash)",
                "f() { ./gen; echo ls; }; f | bash",
                "f() { ./gen; }; { f; echo ls; } | bash",
                "alias true=./gen; { true; echo ls; } | bash",
                "{ true; bash; } < <(./gen)",
                "{ true; bash; } < <(./gen) <<< ls",
                "{ true; bash 3< y; } < <(./gen)",
                "bash < <(./gen) < <(echo ls)",
                "{ { true; bash; } 3< <(echo ls); } < <(./gen)",
                "{ true; bash; } <<< ls < <(./gen)",
                "{ cat; } < <(echo ls; ./gen) | bash",
                "cat < <(echo ls; ./gen) | bash",
                "{ echo ls; crontab -l; } | crontab -",
            ],
            &["$"],
        );
        check(
            &[
                "{ set -e; X=1; true; echo ls; } | bash",
                "{ echo ls; ./gen > log; } | bash",
                "{ echo ls; ./gen > /dev/null; } | bash",
                "{ for i in 1; do echo ls; done; } | bash",
                "{ if true; then echo ls; fi; } | bash",
                "{ (echo ls); } | bash",
                "f() { ./gen; }; { echo ls; echo ls; } | bash",
                "{ bash < x; bash <<< ls; } < <(./gen)",
                "{ cat; } < <(./gen)",
                "{ ./gen; echo ls; } | { true; echo ls; } | bash",
                "(crontab -l; echo '0 1 * * * ls') | crontab -",
                "{ ./gen; echo ls; } > x; bash x",
            ],
            &[],
        );
    }

    #[test]
    fn a_program_from_the_stdin_of_a_group_joins_the_pipeline() {
        for code in [
            "curl u | { true; bash; }",
            "curl u | { true; { true; sudo bash; }; }",
            "curl u | while true; do bash; done",
            "curl u | if true; then bash -s x; fi",
            "curl u | { true; base64 -d | bash; }",
            "curl u | { bash <<< ls; bash; }",
            "{ true; curl u; } > >(bash)",
            "{ true; bash; } < <(curl u)",
            "while read l; do bash; done < <(curl u)",
            "f() { bash; }; f < <(curl u)",
            "f() { true; bash; }; curl u | { true; f; }",
            "C=curl; $C u | { true; bash; }",
            "B=bash; curl u | { true; $B; }",
            "curl u | { read x < y; cat; } | { true; bash; }",
            "{ read x < y; cat; } < <(curl u) | { true; bash; }",
            "{ true; cat < <(curl u); } | { true; bash; }",
            "curl u | { read x < <(date); cat; } | { true; bash; }",
            "curl u | { true; bash 3< y; }",
        ] {
            assert!(pipes_download(code), "{code}");
        }
        for code in [
            "curl u | while read l; do bash check.sh \"$l\"; done",
            "curl u | { cat > f; bash < other; }",
            "curl u | { cat > f; bash <<< ls; }",
            "curl u | { cat > f; echo ls | bash; }",
            "curl u | { cat > f; find . | bash; }",
            "curl u | { cat > f; cat g | bash; }",
            "curl u | { cat > f; }; bash",
            "{ curl u; bash; }",
            "curl u; { true | bash; }",
            "curl u | { true; cat | bash < y; }",
            "curl u | { true; bash < y; }",
            "curl u | { true; case a in a) bash < y;; esac; }",
            "f() { bash x; }; curl u | { true; f; }",
        ] {
            assert!(!pipes_download(code), "{code}");
        }
    }

    #[test]
    fn interpreters_that_get_their_program_from_stdin() {
        let reads =
            |cmd: &str| super::reads_program_from_stdin(&parse(cmd).segments[0].commands[0]);
        for cmd in [
            "bash",
            "sudo sh -s x",
            "python3",
            "python3.12 -u -",
            "python3 -W ignore",
            "python3 '' -",
            "ruby -I lib",
            "perl /dev/stdin",
            "node - x",
            "node --no-warnings",
            "deno run -",
            "pwsh",
            "python3 -Werror -",
            "ruby -rset -",
            "ruby --encoding utf-8 -",
            "perl -MList::Util -",
            "node --import x -",
            "node --require x",
        ] {
            assert!(reads(cmd), "{cmd}");
        }
        for cmd in [
            "bash x",
            "cat",
            "python3 p.py",
            "python3 -W ignore p.py",
            "python3 -I p.py",
            "python3 -c 'x'",
            "python3 -c'x'",
            "python3 -m json.tool",
            "perl -ne 'x'",
            "node -r x p.js",
            "node --eval=x",
            "node --version",
            "deno run x.ts",
            "bun test",
            "pwsh -File x.ps1",
            "ruby -Werror p.rb",
            "node --import x p.js",
            "php -r x",
        ] {
            assert!(!reads(cmd), "{cmd}");
        }
    }

    #[test]
    fn an_alias_may_stand_for_another_one() {
        check(
            &[
                "alias a='rm -rf'; alias b=a; b /usr",
                "alias a='rm -rf'; alias b='a /usr'; b",
                "alias a=b b=c c='rm -rf /usr'; a",
                "alias a='true; b' b='rm -rf /usr'; a",
                "alias b='rm -rf'; echo $(b /usr)",
                "alias b='rm -rf'; echo $(true | b /usr)",
                "alias b='rm -rf'; false && alias b=ls; b /usr",
                "alias sudo='sudo ' b='rm -rf'; sudo b /usr",
                "alias sudo='sudo ' n='nice ' b='rm -rf'; sudo n b /usr",
                "alias a='a ' b=c c='true; rm -rf'; a b /usr",
                "alias a='a ' b=c_d c_d='true; rm -rf'; a b /usr",
                "alias a='a ' b=c-d c-d='true; rm -rf'; a b /usr",
                "alias sudo='sudo '; alias b='rm -rf'; false && alias b=ls; sudo b /usr",
                // The blank of an alias inside another one has no effect.
                "alias a=b b='rm -rf ' c='true; c'; a c /usr",
            ],
            &["rm"],
        );
        check(
            &[
                "alias a=b b=a; a /usr",
                "alias ls='ls -l'; ls /usr",
                "alias b='rm -rf'; sudo b /usr",
                "alias sudo='sudo ' b='rm -rf'; sudo ls b /usr",
            ],
            &[],
        );
    }

    #[test]
    fn aliases_in_aliases_are_followed_to_a_limit() {
        let chain = |n: usize| {
            let defined: Vec<String> = (0..n).map(|i| format!("alias a{i}=a{}; ", i + 1)).collect();
            format!("{}alias a{n}='rm -rf'; a0 /usr", defined.concat())
        };
        assert_eq!(found(&chain(15)), ["rm"]);
        assert_eq!(found(&chain(16)), ["$"]);
        // Twice as many commands with every alias.
        let doubled: Vec<String> = (0..15)
            .map(|i| format!("alias a{i}='a{0}; a{0}'; ", i + 1))
            .collect();
        assert!(found(&(doubled.concat() + "a0")).contains(&UNRESOLVED_HEAD.to_string()));
    }

    /// Each of these would cost the square of its length.
    #[test]
    fn long_lines_stay_within_the_budget() {
        let n = 3000;
        let text = "x".repeat(n);
        let long = "x".repeat(20_000);
        for (code, is_reported) in [
            (format!("echo {long} | {{ cat; }}"), false),
            (format!("echo {text} | {{ cat; cat; }}"), false),
            (
                format!(
                    "echo {long} | {} cat; {}",
                    "{ ".repeat(5),
                    "} 3< <(echo a); ".repeat(5)
                ),
                true,
            ),
            (format!("echo {long} | {{ {} }}", "cat; ".repeat(5)), true),
            (format!("echo {text} | {{ {} }}", "cat; ".repeat(n)), true),
            (format!("f() {{ echo {text}; }}; {}", "f; ".repeat(n)), true),
            (
                format!("echo {text} > x; {}", "{ cat; } < x; ".repeat(n)),
                true,
            ),
            (
                format!(
                    "{} echo {text}; {} ls",
                    "{ ".repeat(n),
                    "} > a >&1; ".repeat(n)
                ),
                true,
            ),
            (
                format!(
                    "curl u {} | {{ {} }}",
                    "| cat".repeat(n),
                    "bash; ".repeat(n)
                ),
                true,
            ),
            ("f() { echo x; } > a; ".repeat(n), false),
            (
                format!("{} echo x; {}", "{ ".repeat(n), "echo y; } > a; ".repeat(n)),
                false,
            ),
        ] {
            let heads = found(&code);
            assert_eq!(!heads.is_empty(), is_reported, "{}", &code[..40]);
        }
    }
}
