//! Which protected files a `find` deletes or hands to a command.
//!
//! The expression is evaluated for each protected file, and for the
//! directories between the start path and the file, the way `find` would
//! while walking there. A test ptuf cannot decide (`-mtime +30`) may hold
//! either way, and an action that may run counts.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::{
    CASE_INSENSITIVE_FS, Candidate, ProtectedKind, ProtectedPaths, Targets, UNREAD, WRITER_HEADS,
    candidate_spellings, expand_cwd_references, fold_case, nested_kind, path_glob_matches,
    strip_suffix, visit_candidates, wildcard_matches,
};
use regex::bytes::{Regex, RegexBuilder};

use crate::config::scope::SystemEnv;
use crate::facts::path::{normalize_components, resolve_with_env};
use crate::facts::shell::{
    Argv, Budget, FIND_EXEC_PRIMARIES, LINE_FILTERS, parse_fed_command, parse_words,
    read_find_option, short_flag_cluster_contains, split_find_args, split_find_operands,
    unwrap_all_prefix_wrappers,
};
use crate::facts::workdir::{Place, walk_command};

/// Stands for the entry `find` passes to a command. No real path holds
/// this control character.
pub(super) const ENTRY: &str = "/\u{1}";

/// An expression longer than this, all start paths taken together, is not evaluated: every action in it
/// may run. It is evaluated once per start path, protected file, and
/// directory above the file.
const MAX_TOKENS: usize = 1024;

/// Compiled size allowed for one `-regex`.
const MAX_REGEX_BYTES: usize = 1 << 16;

/// The `-regextype`s in which `(` and `|` are special without a `\`.
const EXTENDED_REGEX_TYPES: &[&str] = &[
    "awk",
    "egrep",
    "gnu-awk",
    "posix-awk",
    "posix-egrep",
    "posix-extended",
];

/// Files that are the standard output.
const STDOUT_DEVICES: &[&str] = &["/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"];

/// One `find` invocation.
pub(super) struct FindCall {
    starts: Vec<Start>,
    expression: Vec<Token>,
    min_depth: usize,
    max_depth: usize,
    /// A directory is visited after its contents, so `-prune` comes too late.
    depth_first: bool,
    /// Files may be reached through a symlink, by another path.
    follows_links: bool,
    prints: bool,
    /// `-printf '%h'`
    prints_parents: bool,
    /// Writes of the command that reads the printed entries.
    piped: Vec<Write>,
    /// Files the call itself creates (`-fprint FILE`).
    pub(super) outputs: Vec<String>,
}

/// A start path.
enum Start {
    /// The path as `find` prints it, and its spellings.
    Path(String, [PathBuf; 3]),
    /// A shell glob.
    Glob(PathBuf),
    /// Decided at run time, except for its last components. The number is
    /// how many literal components it takes to recognize a file.
    Unknown(PathBuf, usize),
}

enum Token {
    Not,
    Or,
    Comma,
    Open,
    Close,
    Test(Test),
    Delete,
    Print,
    /// `-exec`, with what the command writes.
    Run(Vec<Write>),
}

enum Test {
    Always(Truth),
    Prune,
    Empty,
    /// The letters of `-type`.
    Type(String),
    /// The sign, the number, and the unit of `-size` in bytes.
    Size(Option<char>, u64, u64),
    /// The pattern, whether it is for the whole path, and whether it
    /// ignores case.
    Glob(String, bool, bool),
    /// The syntaxes the pattern may be in.
    Regex(Option<[Regex; 2]>),
}

/// Something a command writes, as a path relative to [`ENTRY`]. One in the
/// directory of the entry starts with `..`.
struct Write {
    candidate: Candidate,
    /// See [`Candidate::IfNamed`].
    if_named: bool,
}

impl Write {
    /// How many path components the command adds to its entry.
    fn literal_components(&self) -> usize {
        match &self.candidate {
            Candidate::Exact(path) | Candidate::Copied(path) => path
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count(),
            _ => 0,
        }
    }

    /// Whether the path is next to the entry or above it, so that any entry
    /// of that directory leads to the same write.
    fn is_beside(&self) -> bool {
        match &self.candidate {
            Candidate::Exact(path)
            | Candidate::Ancestor(path)
            | Candidate::Copied(path)
            | Candidate::Glob(path, _) => path.starts_with(".."),
            _ => false,
        }
    }
}

/// Whether a test holds for an entry, as far as ptuf can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Truth {
    No,
    Maybe,
    Yes,
}

impl Truth {
    const fn not(self) -> Self {
        match self {
            Self::No => Self::Yes,
            Self::Maybe => Self::Maybe,
            Self::Yes => Self::No,
        }
    }
}

impl From<bool> for Truth {
    fn from(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

impl FindCall {
    /// Read `argv`, run in the directory `place` names (and whether that is
    /// lost), with `after` the later stages of its pipeline.
    pub(super) fn read(
        argv: &Argv,
        after: &[Argv],
        place: (Option<&Path>, bool),
        budget: Budget<'_>,
    ) -> Self {
        let (mut starts, words) = split_find_args(&argv.args);
        if starts.is_empty() {
            starts.push(".");
        }
        starts.sort_unstable();
        starts.dedup();
        let leading = &argv.args[..argv.args.len() - words.len()];
        let has_option = |letters: &[char]| {
            let mut options = leading.iter().filter(|a| a.starts_with('-'));
            options.any(|a| a.contains(letters))
        };
        let mut call = Self {
            starts: starts
                .into_iter()
                .map(|raw| Start::read(raw, place))
                .collect(),
            expression: Vec::new(),
            min_depth: 0,
            max_depth: usize::MAX,
            // BSD `find -d DIR`.
            depth_first: has_option(&['d']),
            follows_links: has_option(&['L', 'h'])
                || words.iter().any(|a| matches!(a.as_str(), "-follow" | "-L")),
            prints: false,
            prints_parents: false,
            piped: Vec::new(),
            outputs: Vec::new(),
        };
        call.read_expression(words, budget);
        if call.prints {
            call.piped = piped_writes(after, ENTRY, budget);
        }
        if call.prints_parents {
            let parent = format!("{ENTRY}/..");
            call.piped.extend(piped_writes(after, &parent, budget));
        }
        call
    }

    fn read_expression(&mut self, words: &[String], budget: Budget<'_>) {
        let mut extended = false;
        let mut acts = false;
        let mut rest = words;
        while let Some((word, tail)) = rest.split_first() {
            if let Some(option) = read_find_option(word, tail) {
                rest = option.after;
                if option.is_test {
                    self.expression.push(Token::Test(Test::Always(Truth::Yes)));
                }
                continue;
            }
            // Operators take no operand.
            let (operands, after) = match word.as_str() {
                "-a" | "-and" | "-o" | "-or" | "-not" => (&tail[..0], tail),
                word => split_find_operands(word, tail),
            };
            rest = after;
            let operand = operands.first().map_or("", String::as_str);
            let depth = || operand.parse().ok();
            let token = match word.as_str() {
                "" | "-a" | "-and" => continue,
                // `bfs -exclude` takes a test, and skips what it holds for.
                "!" | "-not" | "-exclude" => Token::Not,
                "-o" | "-or" => Token::Or,
                "," => Token::Comma,
                "(" => Token::Open,
                ")" => Token::Close,
                "-delete" | "-rm" => {
                    self.depth_first = true;
                    Token::Delete
                },
                "-print" | "-print0" | "-printx" | "-printf" | "-ls" => {
                    self.prints = true;
                    self.prints_parents |= operand.contains("%h");
                    Token::Print
                },
                "-fprint" | "-fprint0" | "-fprintf" | "-fls" => {
                    acts = true;
                    if STDOUT_DEVICES.contains(&operand) {
                        self.prints = true;
                        self.prints_parents |= operands.iter().any(|o| o.contains("%h"));
                        self.expression.push(Token::Print);
                        continue;
                    }
                    self.outputs.push(operand.to_owned());
                    Token::Test(Test::Always(Truth::Yes))
                },
                w if FIND_EXEC_PRIMARIES.contains(&w) => {
                    let in_its_dir = w.ends_with("dir");
                    Token::Run(exec_writes(operands, in_its_dir, budget))
                },
                w => {
                    match w {
                        "-depth" | "-d" => self.depth_first = true,
                        "-maxdepth" => self.max_depth = depth().unwrap_or(usize::MAX),
                        "-mindepth" => self.min_depth = depth().unwrap_or(0),
                        "-regextype" => {
                            extended = EXTENDED_REGEX_TYPES.contains(&operand);
                        },
                        _ => {},
                    }
                    Token::Test(Test::read(w, operand, extended))
                },
            };
            acts |= matches!(token, Token::Delete | Token::Print | Token::Run(..));
            self.expression.push(token);
        }
        if !acts {
            // The implicit `-print` applies to the expression as a whole.
            self.prints = true;
            self.expression.insert(0, Token::Open);
            self.expression.extend([Token::Close, Token::Print]);
        }
    }

    /// Whether the call writes the protected file `target`, reached from
    /// `root`, the directory `depth` levels above it.
    fn writes(&self, target: &Path, root: &Root<'_>, protected: &ProtectedPaths) -> bool {
        let is_too_long = self.expression.len() * self.starts.len() > MAX_TOKENS;
        let all_actions = self.all_actions();
        for level in 0..=root.depth {
            if level > self.max_depth {
                return false;
            }
            if level < self.min_depth {
                continue;
            }
            let entry = Entry::new(target, root, level, self.follows_links);
            let visit = if is_too_long {
                self.all_actions()
            } else {
                self.visit(&entry)
            };
            let hit = |write: &&Write| {
                let needed = root
                    .needed
                    .max(usize::from(write.if_named && root.depth > 0));
                let named =
                    write
                        .literal_components()
                        .max(if entry.is_target { visit.named } else { 0 });
                named >= needed && is_written(&write.candidate, entry.path, target, protected)
            };
            let mut beside = all_actions.writes().filter(|write| write.is_beside());
            if (visit.deletes && entry.is_target && visit.named >= root.needed)
                || visit.writes().any(|write| hit(&write))
                || beside.any(|write| hit(&write))
            {
                // `find` passes on only what exists. If not even the start
                // path does, the tree is not the one the command will see.
                let sees_tree = root.needed == 0 && !is_absent(above(target, root.depth));
                return !(sees_tree && is_absent(entry.path));
            }
            if visit.prunes && !self.depth_first {
                return false;
            }
        }
        false
    }

    fn all_actions(&self) -> Visit<'_> {
        let mut visit = Visit::default();
        for token in &self.expression {
            visit.act(token, &self.piped);
        }
        visit
    }

    /// Evaluate the expression for one entry, from left to right.
    fn visit(&self, entry: &Entry<'_>) -> Visit<'_> {
        let mut visit = Visit::default();
        let mut outer = Vec::new();
        let mut scope = Scope::new(Truth::Yes);
        for token in &self.expression {
            let value = match token {
                Token::Not => {
                    scope.negated = !scope.negated;
                    continue;
                },
                Token::Or => {
                    scope.branches = scope.branches.max(scope.branch);
                    scope.branch = Truth::Yes;
                    continue;
                },
                Token::Comma => {
                    scope = Scope {
                        list: Some(scope.value()),
                        ..Scope::new(scope.entry)
                    };
                    continue;
                },
                Token::Open => {
                    let inner = Scope::new(scope.reached());
                    outer.push(std::mem::replace(&mut scope, inner));
                    continue;
                },
                Token::Close => {
                    let value = scope.value();
                    match outer.pop() {
                        Some(enclosing) => scope = enclosing,
                        None => continue,
                    }
                    value
                },
                Token::Test(test) => {
                    let value = entry.test(test);
                    if value == Truth::Yes && !scope.negated {
                        visit.named = visit.named.max(test.literal_components());
                    }
                    visit.prunes |= matches!(test, Test::Prune) && scope.reached() == Truth::Yes;
                    value
                },
                Token::Delete | Token::Print | Token::Run(..) => {
                    if scope.reached() != Truth::No {
                        visit.act(token, &self.piped);
                    }
                    // `-exec` is as true as its command says.
                    if matches!(token, Token::Run(_)) {
                        Truth::Maybe
                    } else {
                        Truth::Yes
                    }
                },
            };
            scope.operand(value);
        }
        visit
    }
}

/// What the expression does to one entry.
#[derive(Default)]
struct Visit<'a> {
    deletes: bool,
    prunes: bool,
    runs: Vec<&'a [Write]>,
    /// Literal path components of the most specific pattern that holds.
    named: usize,
}

impl<'a> Visit<'a> {
    fn writes(&self) -> impl Iterator<Item = &'a Write> {
        self.runs.iter().copied().flatten()
    }

    fn act(&mut self, action: &'a Token, piped: &'a [Write]) {
        match action {
            Token::Delete => self.deletes = true,
            Token::Print => self.runs.push(piped),
            Token::Run(writes) => self.runs.push(writes),
            _ => {},
        }
    }
}

/// Where the expression, or a `( … )` group in it, stands.
struct Scope {
    /// Whether the group is evaluated at all.
    entry: Truth,
    /// The value of what stands before the last `,`.
    list: Option<Truth>,
    /// The value of the `-o` branches already read.
    branches: Truth,
    /// The value of the current branch so far.
    branch: Truth,
    /// An odd number of `!` precedes the next operand.
    negated: bool,
}

impl Scope {
    const fn new(entry: Truth) -> Self {
        Self {
            entry,
            list: None,
            branches: Truth::No,
            branch: Truth::Yes,
            negated: false,
        }
    }

    /// Whether the next operand is evaluated.
    fn reached(&self) -> Truth {
        self.entry.min(self.branches.not()).min(self.branch)
    }

    /// The value of a list should be that of its last member, but GNU `find`
    /// reorders `-size 1 , -false` and takes the other one.
    fn value(&self) -> Truth {
        let last = self.branches.max(self.branch);
        match self.list {
            Some(earlier) if earlier != last => Truth::Maybe,
            _ => last,
        }
    }

    fn operand(&mut self, value: Truth) {
        let value = if self.negated { value.not() } else { value };
        self.branch = self.branch.min(value);
        self.negated = false;
    }
}

impl Start {
    fn read(raw: &str, (cwd, lost): (Option<&Path>, bool)) -> Self {
        let expanded = expand_cwd_references(raw, cwd);
        let raw = expanded.as_str();
        let path = resolve_with_env(raw, cwd, &SystemEnv);
        let text = path.to_string_lossy();
        let is_dynamic = |c: &Component<'_>| {
            c.as_os_str()
                .to_string_lossy()
                .contains(['$', '`', '(', UNREAD])
        };
        if text.contains(['$', '`', UNREAD]) {
            let mut tail: Vec<Component<'_>> = path
                .components()
                .rev()
                .take_while(|c| !is_dynamic(c))
                .collect();
            tail.reverse();
            return Self::Unknown(normalize_components(&tail.iter().collect::<PathBuf>()), 2);
        }
        if lost && !Path::new(raw).is_absolute() && !raw.starts_with('~') {
            return Self::Unknown(normalize_components(Path::new(raw)), 1);
        }
        if text.contains(['*', '?', '[']) {
            return Self::Glob(normalize_components(&path));
        }
        let shown = resolve_with_env(raw, None, &SystemEnv);
        Self::Path(slashed(&shown), candidate_spellings(&path))
    }

    /// Where the walk towards `target` may begin.
    fn roots(&self, target: &Path) -> Vec<Root<'_>> {
        let folded = fold_case(target, CASE_INSENSITIVE_FS);
        let total = target.components().count();
        let root = |depth, shown, needed| Root {
            depth,
            shown,
            needed,
        };
        match self {
            Self::Path(raw, spellings) => spellings
                .iter()
                .filter(|dir| folded.starts_with(dir))
                .map(|dir| root(total - dir.components().count(), Some(raw.as_str()), 0))
                .collect(),
            Self::Glob(pattern) => {
                let pattern = fold_case(pattern, CASE_INSENSITIVE_FS);
                folded
                    .ancestors()
                    .enumerate()
                    .filter(|(_, dir)| path_glob_matches(&pattern, dir, false))
                    .map(|(depth, _)| root(depth, None, 0))
                    .collect()
            },
            Self::Unknown(tail, needed) => {
                let tail = fold_case(tail, CASE_INSENSITIVE_FS);
                let needed = needed.saturating_sub(tail.components().count());
                folded
                    .ancestors()
                    .enumerate()
                    .filter(|(_, dir)| dir.ends_with(&tail))
                    .map(|(depth, _)| root(depth, None, needed))
                    .collect()
            },
        }
    }
}

/// A start path that a protected file may lie under.
struct Root<'a> {
    /// How many levels the file is below it.
    depth: usize,
    /// The start path as `find` prints it, if known.
    shown: Option<&'a str>,
    /// How many components of the file the expression has to name.
    needed: usize,
}

/// A protected file, or a directory on the way to it.
struct Entry<'a> {
    path: &'a Path,
    name: Cow<'a, str>,
    /// The path as `find` prints it, if known.
    shown: Option<String>,
    is_target: bool,
    /// The path may also be another one, which ends in the same name.
    has_aliases: bool,
    meta: OnceCell<Option<fs::Metadata>>,
}

impl<'a> Entry<'a> {
    fn new(target: &'a Path, root: &Root<'_>, level: usize, has_aliases: bool) -> Self {
        let path = above(target, root.depth - level);
        let below = path.strip_prefix(above(target, root.depth)).unwrap_or(path);
        let below = slashed(below);
        let shown = root.shown.map(|start| match (level, start) {
            (0, _) => start.to_owned(),
            (_, start) if start.ends_with('/') => format!("{start}{below}"),
            (_, start) => format!("{start}/{below}"),
        });
        let name = match &shown {
            Some(start) if level == 0 => {
                let start = start.trim_end_matches('/');
                Cow::Owned(start.rsplit('/').next().unwrap_or(start).to_owned())
            },
            _ => path.file_name().unwrap_or_default().to_string_lossy(),
        };
        Self {
            path,
            name,
            shown,
            is_target: level == root.depth,
            has_aliases,
            meta: OnceCell::new(),
        }
    }

    fn test(&self, test: &Test) -> Truth {
        let fold = |text: &str, ignores_case: bool| {
            if ignores_case {
                text.to_lowercase()
            } else {
                text.to_owned()
            }
        };
        match test {
            Test::Always(truth) => *truth,
            Test::Prune => Truth::Yes,
            // The directories hold the file, at least.
            Test::Empty if !self.is_target => Truth::No,
            Test::Empty => self
                .length()
                .map_or(Truth::Maybe, |bytes| (bytes == 0).into()),
            Test::Size(sign, number, unit) => self.length().map_or(Truth::Maybe, |bytes| {
                let size = bytes.div_ceil(*unit);
                match sign {
                    Some('+') => size > *number,
                    Some(_) => size < *number,
                    None => size == *number,
                }
                .into()
            }),
            Test::Type(letters) => {
                if self.metadata().is_some_and(fs::Metadata::is_symlink) {
                    Truth::Maybe
                } else {
                    letters
                        .contains(if self.is_target { 'f' } else { 'd' })
                        .into()
                }
            },
            Test::Glob(pattern, false, ignores_case) => {
                let name = fold(&self.name, *ignores_case);
                wildcard_matches(pattern, &name).into()
            },
            Test::Glob(pattern, true, ignores_case) => {
                let holds = self.test_path(|path| {
                    let path = fold(path, *ignores_case);
                    wildcard_matches(pattern, &path).into()
                });
                let last = pattern.rsplit('/').next().unwrap_or(pattern);
                let name = fold(&self.name, *ignores_case);
                let may_be_alias = self.has_aliases && wildcard_matches(&format!("*{last}"), &name);
                holds.max(if may_be_alias {
                    Truth::Maybe
                } else {
                    Truth::No
                })
            },
            Test::Regex(None) => Truth::Maybe,
            Test::Regex(Some(_)) if self.has_aliases => Truth::Maybe,
            Test::Regex(Some(readings)) => self.test_path(|path| {
                let [first, second] = readings.each_ref().map(|r| r.is_match(path.as_bytes()));
                if first == second {
                    first.into()
                } else {
                    Truth::Maybe
                }
            }),
        }
    }

    /// Without the start path, only a match that holds for the absolute
    /// path as well is certain.
    fn test_path(&self, matches: impl Fn(&str) -> Truth) -> Truth {
        self.shown.as_ref().map_or_else(
            || matches(&slashed(self.path)).max(Truth::Maybe),
            |shown| matches(shown),
        )
    }

    fn metadata(&self) -> Option<&fs::Metadata> {
        self.meta
            .get_or_init(|| fs::symlink_metadata(self.path).ok())
            .as_ref()
    }

    /// The size of a regular file.
    fn length(&self) -> Option<u64> {
        let meta = self.metadata()?;
        meta.is_file().then_some(meta.len())
    }
}

impl Test {
    fn read(primary: &str, operand: &str, extended: bool) -> Self {
        let ignores_case = primary.starts_with("-i");
        match primary {
            "-prune" => Self::Prune,
            "-empty" => Self::Empty,
            "-false" => Self::Always(Truth::No),
            "-true"
            | "-depth"
            | "-d"
            | "-maxdepth"
            | "-mindepth"
            | "-regextype"
            | "-mount"
            | "-xdev"
            | "-follow"
            | "-noleaf"
            | "-daystart"
            | "-warn"
            | "-nowarn"
            | "-quit"
            | "-ignore_readdir_race"
            | "-noignore_readdir_race" => Self::Always(Truth::Yes),
            _ if operand.contains(['$', '`', UNREAD]) => Self::Always(Truth::Maybe),
            "-type" | "-xtype" => Self::Type(operand.to_owned()),
            "-size" => Self::read_size(operand).unwrap_or(Self::Always(Truth::Maybe)),
            "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" => {
                let is_path = !primary.ends_with("-name") && primary != "-iname";
                find_pattern(operand, ignores_case).map_or(Self::Always(Truth::Maybe), |pattern| {
                    Self::Glob(pattern, is_path, ignores_case)
                })
            },
            "-regex" | "-iregex" => Self::Regex(compile_regex(operand, ignores_case, extended)),
            _ => Self::Always(Truth::Maybe),
        }
    }

    fn read_size(operand: &str) -> Option<Self> {
        let sign = operand.chars().next().filter(|c| matches!(c, '+' | '-'));
        let number = operand.trim_start_matches(['+', '-']);
        let digits = number.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        let unit = match &number[digits.len()..] {
            "c" => 1,
            "w" => 2,
            "" | "b" => 512,
            "k" => 1 << 10,
            "M" => 1 << 20,
            "G" => 1 << 30,
            _ => return None,
        };
        Some(Self::Size(sign, digits.parse().ok()?, unit))
    }

    /// How many trailing path components the test spells out.
    fn literal_components(&self) -> usize {
        match self {
            Self::Glob(pattern, ..) => pattern
                .rsplit('/')
                .take_while(|part| !part.is_empty() && !part.contains(['*', '?', '[']))
                .count(),
            _ => 0,
        }
    }
}

/// A `find` pattern in the syntax of [`wildcard_matches`], which has no `\`.
/// `None` if it uses what that function cannot read (`[[:alpha:]]`).
fn find_pattern(pattern: &str, ignores_case: bool) -> Option<String> {
    if ["[:", "[.", "[="]
        .iter()
        .any(|class| pattern.contains(class))
    {
        return None;
    }
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                quoted @ ('*' | '?' | '[') => out.extend(['[', quoted, ']']),
                quoted => out.push(quoted),
            },
            _ => out.push(c),
        }
    }
    Some(if ignores_case {
        out.to_lowercase()
    } else {
        out
    })
}

/// A `find -regex`, which has to match the whole path, in the two syntaxes
/// it may be in: with `(`, `)`, `|`, `{`, `}` special, or special only after
/// a `\`. Both are the same one if the command says so.
pub(crate) fn compile_regex(regex: &str, ignores_case: bool, extended: bool) -> Option<[Regex; 2]> {
    let compile = |regex: &str| {
        RegexBuilder::new(&format!("^(?:{regex})$"))
            .unicode(false)
            .case_insensitive(ignores_case)
            .size_limit(MAX_REGEX_BYTES)
            .build()
            .ok()
    };
    let plain = compile(regex)?;
    if extended {
        return Some([plain.clone(), plain]);
    }
    let mut swapped = String::with_capacity(regex.len());
    let mut chars = regex.chars();
    while let Some(c) = chars.next() {
        let (escaped, c) = if c == '\\' {
            (true, chars.next()?)
        } else {
            (false, c)
        };
        if escaped != matches!(c, '(' | ')' | '|' | '{' | '}') {
            swapped.push('\\');
        }
        swapped.push(c);
    }
    Some([plain, compile(&swapped)?])
}

/// What `-exec COMMAND` writes, or `-execdir COMMAND` if `in_its_dir`.
fn exec_writes(command: &[String], in_its_dir: bool, budget: Budget<'_>) -> Vec<Write> {
    let words = command
        .iter()
        .map(|word| word.replace("{}", ENTRY))
        .collect();
    let dir = in_its_dir.then(|| Path::new(ENTRY).join(".."));
    budget.deeper().map_or_else(Vec::new, |budget| {
        entry_writes(parse_words(words, budget), dir, budget)
    })
}

/// What the `xargs` or `parallel` that reads `line` for every printed entry
/// writes.
fn piped_writes(stages: &[Argv], line: &str, budget: Budget<'_>) -> Vec<Write> {
    match (line_reader(stages), budget.deeper()) {
        (Some(reader), Some(budget)) => {
            entry_writes(parse_fed_command(&reader, line, budget), None, budget)
        },
        _ => Vec::new(),
    }
}

/// The first of `stages` that does more than pass lines on.
fn line_reader(stages: &[Argv]) -> Option<Cow<'_, Argv>> {
    stages
        .iter()
        .map(unwrap_all_prefix_wrappers)
        .find(|stage| !LINE_FILTERS.contains(&&*stage.head_basename()))
}

/// What the reader of `ls FILE… | xargs COMMAND` runs. Only names inside it
/// are printed for a directory.
pub(super) fn listed_command(
    ls: &Argv,
    after: &[Argv],
    cwd: Option<&Path>,
    budget: Budget<'_>,
) -> Option<Argv> {
    let itself = ls
        .args
        .iter()
        .any(|a| short_flag_cluster_contains(a, 'd') || a == "--directory");
    let files: Vec<&str> = ls
        .positional()
        .filter(|file| itself || !resolve_with_env(file, cwd, &SystemEnv).is_dir())
        .collect();
    let reader = line_reader(after).filter(|_| !files.is_empty())?;
    Some(parse_fed_command(&reader, &files.join("\n"), budget))
}

/// The start paths of a `find` that itself runs on an entry, if it deletes
/// or changes anything. Its tests are not read.
pub(super) fn emptied_dirs(argv: &Argv) -> Vec<&str> {
    let (starts, expression) = split_find_args(&argv.args);
    let deletes = expression.iter().any(|a| a == "-delete" || a == "-rm");
    let runs_writer = || {
        argv.inner_argv
            .iter()
            .any(|c| WRITER_HEADS.contains(&&*unwrap_all_prefix_wrappers(c).head_basename()))
    };
    if deletes || runs_writer() {
        starts
    } else {
        Vec::new()
    }
}

/// The writes of `command`, run in `dir`, at, below, or next to [`ENTRY`].
fn entry_writes(command: Argv, dir: Option<PathBuf>, budget: Budget<'_>) -> Vec<Write> {
    // Relative paths belong to the walk of the `find` itself.
    let lost = dir.is_none();
    let mut place = Place::new(dir, lost);
    place.moved = true;
    // A command that may write is asked about for the start path alone.
    let mut targets = Targets::default();
    walk_command(command, &[place], budget, &mut |visit| {
        visit_candidates(visit, None, true, &mut targets);
    });
    targets
        .writes
        .into_iter()
        .filter_map(|candidate| {
            let (candidate, if_named) = match candidate {
                Candidate::IfNamed(inner) => (*inner, true),
                candidate => (candidate, false),
            };
            Some(Write {
                candidate: below_entry(candidate)?,
                if_named,
            })
        })
        .collect()
}

/// `sed` prints its result unless told to edit in place. Elsewhere every
/// `sed` counts, but `find -exec sed -n …` reads many files at once.
pub(super) fn only_reads(argv: &Argv) -> bool {
    argv.head_basename() == "sed"
        && !argv.args.iter().any(|a| {
            a.starts_with("--i") || a.starts_with("-I") || short_flag_cluster_contains(a, 'i')
        })
}

/// Commands that leave the contents of a file alone: those that change its
/// metadata, and copies out of the tree. Run on a whole tree they are
/// everyday work, as `chmod -R DIR` is.
pub(super) fn spares_contents(argv: &Argv) -> bool {
    match &*argv.head_basename() {
        "chmod" | "chown" | "chgrp" | "touch" => true,
        "cp" | "ln" => {
            let option = argv
                .args
                .iter()
                .position(|a| a.starts_with("-t") || a.starts_with("--t"));
            let dest = option.map_or_else(
                || argv.positional().last(),
                |at| match argv.args[at].as_str() {
                    a if a.contains('=') || (a.len() > 2 && !a.starts_with("--")) => Some(a),
                    _ => argv.args.get(at + 1).map(String::as_str),
                },
            );
            !dest.is_some_and(|dest| dest.contains(ENTRY))
        },
        _ => false,
    }
}

/// `candidate` relative to [`ENTRY`], unless it lies elsewhere.
fn below_entry(candidate: Candidate) -> Option<Candidate> {
    let below = |path: PathBuf| path.strip_prefix(ENTRY).ok().map(Path::to_path_buf);
    Some(match candidate {
        Candidate::Exact(path) => Candidate::Exact(below(path)?),
        Candidate::Ancestor(path) => Candidate::Ancestor(below(path)?),
        Candidate::Copied(path) => Candidate::Copied(below(path)?),
        Candidate::Contents(path) => Candidate::Contents(below(path)?),
        Candidate::Unpacked(path) => Candidate::Unpacked(below(path)?),
        Candidate::Glob(path, tree) => Candidate::Glob(below(path)?, tree),
        Candidate::Basename(_)
        | Candidate::Suffix(_)
        | Candidate::Pathspec(..)
        | Candidate::IfNamed(_)
        | Candidate::Mentioned(_)
        | Candidate::Find(_) => return None,
    })
}

/// Whether `write`, relative to `entry`, reaches `target`, which is `entry`
/// or lies below it.
fn is_written(write: &Candidate, entry: &Path, target: &Path, protected: &ProtectedPaths) -> bool {
    let from_entry = |path: &Path| normalize_components(&entry.join(path));
    match write {
        Candidate::Exact(path) => from_entry(path) == target,
        Candidate::Ancestor(path) | Candidate::Copied(path) => target.starts_with(from_entry(path)),
        Candidate::Contents(path) => {
            let dir = from_entry(path);
            target.parent() == Some(&dir) && protected.match_contents(&dir).is_some()
        },
        Candidate::Unpacked(path) => {
            let dir = from_entry(path);
            target.starts_with(&dir)
                && protected
                    .match_contents(&dir)
                    .or_else(|| protected.match_unpacked(&dir))
                    .is_some()
        },
        Candidate::Glob(pattern, tree) => {
            let (dir, pattern) = match (pattern.strip_prefix(".."), entry.parent()) {
                (Ok(pattern), Some(parent)) => (parent, pattern),
                _ => (entry, pattern.as_path()),
            };
            target
                .strip_prefix(dir)
                .is_ok_and(|target| path_glob_matches(pattern, target, *tree))
        },
        _ => false,
    }
}

impl ProtectedPaths {
    pub(super) fn match_find(&self, call: &FindCall) -> Option<ProtectedKind> {
        self.tagged_targets()
            .find(|(_, target)| {
                call.starts
                    .iter()
                    .flat_map(|start| start.roots(target))
                    .any(|root| call.writes(target, &root, self))
            })
            .map(|(kind, _)| kind)
    }

    /// A [`NESTED_TARGETS`] file right below a start path that lies in a
    /// project, or that the start path itself is part of. Those further down
    /// are not listed anywhere.
    pub(super) fn match_nested_find(&self, call: &FindCall) -> Option<ProtectedKind> {
        nested_kind(|kind, nested| {
            call.starts.iter().any(|start| {
                let Start::Path(_, spellings) = start else {
                    return false;
                };
                spellings.iter().any(|dir| {
                    nested.ancestors().any(|inner| {
                        let base = if inner == Path::new("") {
                            Some(dir.as_path())
                        } else {
                            strip_suffix(dir, inner)
                        };
                        base.filter(|base| self.agent_may_start_in(base, kind))
                            .is_some_and(|base| {
                                let target = base.join(nested);
                                // A start path that does not name it says
                                // nothing of a file that is not there.
                                if inner == Path::new("") && is_absent(&target) {
                                    return false;
                                }
                                let roots = start.roots(&target);
                                roots.iter().any(|root| call.writes(&target, root, self))
                            })
                    })
                })
            })
        })
    }
}

fn above(path: &Path, levels: usize) -> &Path {
    path.ancestors().nth(levels).unwrap_or(path)
}

/// The path the way `find` prints it, on Windows too.
fn slashed(path: &Path) -> String {
    path.to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn is_absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| {
        use std::io::ErrorKind::{NotADirectory, NotFound};
        matches!(e.kind(), NotFound | NotADirectory)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::scope::MapEnv;
    use crate::facts::path::canonicalize;
    use crate::hook_input::HookInput;

    /// A repository holding `files`.
    struct Repo {
        _dir: tempfile::TempDir,
        root: PathBuf,
        protected: ProtectedPaths,
    }

    fn repo_with(files: &[&str]) -> Repo {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let root = canonicalize(dir.path()).expect("canonical");
        for file in files {
            let file = root.join(file);
            fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
            fs::write(file, "{}").expect("write");
        }
        let env = MapEnv::new(&[("HOME", "/h")]);
        let protected = ProtectedPaths::collect_with_env(Some(&root), &Config::default(), &env);
        Repo {
            _dir: dir,
            root,
            protected,
        }
    }

    fn repo() -> Repo {
        repo_with(&[".claude/settings.json", ".ptuf.yaml", "src/a.json"])
    }

    impl Repo {
        fn denies(&self, command: &str) -> bool {
            // An unquoted `\` is an escape in Bash.
            let root = slashed(&self.root);
            let input = HookInput {
                tool_name: "Bash".into(),
                tool_input: serde_json::json!({ "command": command.replace("ROOT", &root) }),
            };
            !self.protected.classify_input(&input).is_empty()
        }

        #[track_caller]
        fn check(&self, denied: &[&str], allowed: &[&str]) {
            let wrong: Vec<_> = denied
                .iter()
                .filter(|c| !self.denies(c))
                .map(|c| format!("allowed: {c}"))
                .chain(
                    allowed
                        .iter()
                        .filter(|c| self.denies(c))
                        .map(|c| format!("denied: {c}")),
                )
                .collect();
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    #[test]
    fn follows_the_shell_around_a_find() {
        repo().check(
            &[
                "cd ROOT && (find . -name settings.json) | xargs rm",
                "(cd ROOT && find . -name settings.json) | xargs rm",
                "cd ROOT && { find . -name settings.json; } 2> /dev/null | xargs rm",
                "(find ROOT -name settings.json) | (sort) | xargs rm",
                "find ROOT -name settings.json | (xargs rm)",
                "cd ROOT || cd /; find . -name settings.json -delete",
                "env -C ROOT find . -name settings.json -delete",
                "cd ROOT/.claude && ls settings.json | xargs rm",
                "(cd ROOT/.claude; ls settings.json) | xargs rm",
            ],
            &[
                "(cd ROOT && find . -name settings.json) | xargs cat",
                "(find ROOT -name settings.json); ls /x | xargs rm",
                "cd ROOT/src; (cd ..); find . -name settings.json -delete",
                "cd ROOT/src && find . -name settings.json -delete",
            ],
        );
    }

    #[test]
    fn deletions_reported_in_the_issue() {
        repo().check(
            &[
                "find .claude -delete",
                "find .claude/settings.json -delete",
                "find . -name settings.json -delete",
                "find . -name settings.json -exec rm {} +",
                "find .claude -exec rm -rf {} +",
                "find . -name .ptuf.yaml -exec sed -i s/a/b/ {} \\;",
                "find . -name .ptuf.yaml -exec cp /tmp/x {} \\;",
                "find . -fprint .ptuf.yaml",
                "ls .claude/settings.json | xargs rm",
            ],
            &[
                "find .claude",
                "find . -name settings.json",
                "ls .claude | xargs echo",
            ],
        );
    }

    #[test]
    fn tests_decide_which_files_an_action_reaches() {
        repo().check(
            &[
                "find . -delete",
                "find . -type f -delete",
                "find . -name '*.json' -delete",
                "find . -iname 'SETTINGS.*' -delete",
                "find . -name '\\.ptuf.yaml' -delete",
                "find . -name '[[:alpha:]]ettings.json' -delete",
                "find . -name \"$X\" -delete",
                "find . -path './.claude/*' -delete",
                "find ROOT -path '*/.claude/*' -delete",
                "find . -ipath './.CLAUDE/*' -delete",
                "find . -regex '.*\\.\\(json\\|toml\\)' -delete",
                "find . -regextype posix-extended -regex '.*\\.(json|toml)' -delete",
                "find . -mtime +30 -delete",
                "find . ! -mtime +30 -delete",
                "find . -size 2c -delete",
                "find . -size +1c -delete",
                "find . -size 1w -delete",
                "find . -size 1k -delete",
                "find . -size 1M -delete",
                "find . -size 1G -delete",
                "find . -size -2 -delete",
                "find . ! -empty -delete",
                "find . -maxdepth 1 -type f -delete",
                "find . -name x -o -delete",
                "find . \\( -name x -o -name settings.json \\) -delete",
                "find . -name x , -name settings.json -delete",
                "find . -exec grep -q x {} \\; -delete",
                "find . \\( -size 1 , -false \\) -delete",
            ],
            &[
                "find src -delete",
                "find . -name '*.pyc' -delete",
                "find . -iname '*.PYC' -delete",
                "find . -name '\\*' -delete",
                "find . -path './src/*' -delete",
                "find . -regex '.*\\.pyc' -delete",
                "find . -regex '.*\\.\\(pyc\\|pyo\\)' -delete",
                "find . -type d -empty -delete",
                "find . -type d -empty -exec rm -rf {} +",
                "find . -type d -delete",
                "find . -empty -delete",
                "find . -size +100M -delete",
                "find . -size 3c -delete",
                "find . -size +2c -delete",
                "find . -size -2c -delete",
                "find . -size 2w -delete",
                "find . -size 2k -delete",
                "find . -size 2G -delete",
                "find . \\( -false , -false \\) -delete",
                "find . -size 0 -delete",
                "find . -mindepth 3 -delete",
                "find . -false -delete",
                "find . ! -name '*.json' ! -name .ptuf.yaml -delete",
                "find . -type f -not -path './.claude/*' -not -name '.ptuf*' -delete",
                "find . -name x -delete -o -name y",
                "find . -true -o -delete",
                "find . \\( -name x -o -name y \\) -delete",
                "find . ! \\( -name '*.json' -o -name '.ptuf*' \\) -delete",
                "find . -name settings.json , -name x -delete",
            ],
        );
    }

    #[test]
    fn prune_keeps_find_out_unless_contents_come_first() {
        repo().check(
            &[
                "find . -name .claude -prune -o -name settings.json -delete",
                "find . -depth -name .claude -prune -o -name settings.json -exec rm {} +",
                "find -d . -name .claude -prune -o -name settings.json -exec rm {} +",
                "find . -mtime 1 -prune -o -name settings.json -exec rm {} +",
                "find . -name .claude -prune -exec rm -r {} +",
            ],
            &[
                "find . -name .claude -prune -o -name settings.json -exec rm {} +",
                "find . -name .claude -prune -o -name settings.json -print | xargs rm",
            ],
        );
    }

    #[test]
    fn commands_get_the_entry_as_an_argument() {
        repo().check(
            &[
                "find . -name .claude -exec rm -rf {} +",
                "find . -name .claude -exec mv {} /tmp \\;",
                "find . -type d -exec cp x/settings.json {} \\;",
                "find . -type d -exec sh -c 'rm {}/*' \\;",
                "find . -name settings.json -exec sh -c 'echo > {}' \\;",
                "find . -name settings.json -execdir sudo rm {} \\;",
                "find . -name settings.json -exec chmod 000 {} +",
                "find . -type f -exec sed -ni p {} +",
                "find . -type f -exec sed --in-place p {} +",
                "find .claude -exec chmod 000 {}/settings.json \\;",
                "sudo find . -name settings.json -delete",
                "bash -c 'find . -name settings.json -delete'",
                "gfind . -name settings.json -delete",
            ],
            &[
                "find . -type d -exec cp LICENSE {} \\;",
                "find . -type d -exec cp -r LICENSE {} \\;",
                "find . -type f -exec chmod 644 {} +",
                "find . -type f -exec touch {} +",
                "find . -type f -exec sed -n p {} +",
                "find . -type f -exec grep x {} +",
                "find . -type f -exec rm {}.bak \\;",
            ],
        );
    }

    #[test]
    fn printed_entries_reach_xargs() {
        repo().check(
            &[
                "find . -name settings.json | xargs rm",
                "find . -name settings.json -print0 | xargs -0 rm -f",
                "find . -name settings.json | sort | head -1 | xargs rm",
                "find .claude | sudo xargs -I% rm %",
                "find . -name settings.json | parallel rm",
                "find . -name x -o -name settings.json | xargs rm",
            ],
            &[
                "find . -name '*.pyc' | xargs rm",
                "find . -name settings.json | xargs cat",
                "find . -name settings.json | xargs -I% tee out/%",
                "find . -name settings.json | wc -l",
                "find . -name settings.json -fprint out | xargs rm",
                "find . -name settings.json; echo x | xargs rm",
            ],
        );
    }

    #[test]
    fn commands_that_copy_or_read_entries_are_allowed() {
        repo().check(
            &[
                "find . -name settings.json -exec cp {} /tmp/b \\;",
                "find . -name '*.json' -exec cp /tmp/x {} \\;",
                "find . -type f -exec cp -t {} /tmp/x \\;",
                "find .claude -type d -exec cp -t{} x/settings.json \\;",
                "find .claude -type d -exec cp --target-directory {} x/settings.json \\;",
                "find . -type f -exec sh -c 'sed -i 1d {}' \\;",
                "find .claude/settings.json -exec chmod 000 {} \\;",
                "find . -type d -exec tar -xf a.tar -C {} \\;",
                "find . -type d -exec cp -t {} \"$f\" \\;",
            ],
            &[
                "find . -type f -exec cp {} /tmp/b/ \\;",
                "find . -type f -exec cp -t /tmp/b {} +",
                "find . -type f -exec cp -t/tmp/b {} +",
                "find . -type f -exec cp --target-directory /tmp/b {} +",
                "find . -name '*.json' -exec cp {} /tmp/b/ \\;",
                "find . -type f | xargs cp -t /tmp/b",
                "find . -type f -exec sh -c 'sed -n 1p {}' \\;",
                "find . -type f | xargs -I% sh -c 'sed -n 1p %'",
                "find . -type f | parallel sed -n 1p {}",
                "find . -maxdepth 0 -exec tar -xf a.tar -C {} \\;",
                "find . -maxdepth 0 -exec cp \"$f\" {} \\;",
            ],
        );
    }

    #[test]
    fn writes_next_to_an_entry() {
        repo().check(
            &[
                "find . -name settings.json -execdir rm settings.json \\;",
                "find . -name x -execdir mv settings.json y \\;",
                "find . -name x -execdir sh -c 'rm *.json' \\;",
                "find .claude -name x -printf '%h\\n' | sort -u | xargs rm -rf",
                "find .claude -name x -fprintf /dev/stdout '%h\\n' | xargs rm -rf",
            ],
            &[
                "find src -name x -execdir rm settings.json \\;",
                "find . -name x -execdir rm y \\;",
                "find . -name x -execdir sh -c 'rm *.tmp' \\;",
                "find . -name x -printf '%p\\n' | xargs rm -rf",
                "find . -maxdepth 0 -execdir rm settings.json \\;",
            ],
        );
    }

    #[test]
    fn a_find_run_on_entries_empties_them() {
        repo().check(
            &[
                "find . -name .claude | xargs -I% find % -type f -delete",
                "find . -name .claude -exec find {} -type f -exec rm {} + \\;",
            ],
            &[
                "find . -name .claude -exec find {} -type f \\;",
                "find . -name src -exec find {} -name '*.pyc' -delete \\;",
            ],
        );
    }

    #[test]
    fn listed_files_reach_xargs() {
        repo().check(
            &[
                "ls .claude/settings.json | sort | head -1 | xargs rm",
                "ls .claude/*.json | xargs rm",
                "ls -d .claude | xargs rm -rf",
                "ls --directory .claude | xargs rm -rf",
                "cd .claude && ls settings.json | xargs rm",
                "ls .claude/settings.json | xargs -I% rm %",
            ],
            &[
                "ls .claude | xargs -I{} cat .claude/{}",
                "ls .claude | xargs rm -rf",
                "ls src/a.json | xargs rm",
                "ls .claude/settings.json | xargs cat",
                "ls | xargs rm",
                "ls .claude/settings.json",
            ],
        );
    }

    #[test]
    fn other_spellings_of_find() {
        repo().check(
            &[
                "bfs .claude -rm",
                "bfs .claude -unique -delete",
                "bfs -depth .claude -delete",
                "bfs -name settings.json -L -delete . --",
                "find . -d -name .claude -prune -o -name settings.json -exec rm {} +",
                "bfs . ! -name x -printx | xargs rm",
                "bfs . -exclude -name x -delete",
                "find . -name settings.json -fprint /dev/stdout | xargs rm",
                "find -L . -path './link/*' -delete",
                "cd src && find -E ../.claude -delete",
                "find -f .claude -delete",
                "find . -follow -regex './link/.*' -delete",
                "find . -regextype posix-basic -regex '.*\\.\\(json\\|x\\)' -delete",
                "find . -iregex '.*/\\S+\\.JSON' -delete",
            ],
            &[
                "bfs . -exclude -name '*.json' -exclude -name .ptuf.yaml -rm",
                "find . -name .claude -prune -o -name settings.json -exec rm {} +",
                "find -L . -path './x/*.pyc' -delete",
                "find . -regextype egrep -regex '.*\\.\\(json\\)' -delete",
            ],
        );
    }

    #[test]
    fn the_start_path_is_printed_expanded() {
        let home = slashed(&crate::config::scope::home_dir().expect("home"));
        let entry = |raw: &str| {
            let start = Start::read(raw, (None, false));
            match start {
                Start::Path(shown, _) => shown,
                _ => panic!("{raw}"),
            }
        };
        assert_eq!(entry("~/x"), format!("{home}/x"));
        assert_eq!(entry("$HOME/x"), format!("{home}/x"));
    }

    #[test]
    fn repeated_start_paths_do_not_multiply_the_work() {
        let repo = repo();
        let many = |paths: &str| format!("find {paths} {} -name x -delete", "-type f ".repeat(100));
        assert!(!repo.denies(&many(&". ".repeat(5000))));
        let distinct = Vec::from_iter((0..50).map(|i| format!("./{i} ."))).join(" ");
        assert!(repo.denies(&many(&distinct)));
    }

    #[test]
    fn start_paths_that_are_not_literal() {
        repo().check(
            &[
                "find .cl* -delete",
                "find .cl*/ -name settings.json -delete",
                "find src .claude -delete",
                "find $PWD/.claude -delete",
                "find -name settings.json -delete",
                "cd .claude && find . -delete",
                "cd .claude && find -name '*.json' -delete",
                "cd $X && find . -name settings.json -delete",
                "cd $X && find .claude -type f -delete",
                "find $X/.claude -name settings.json -delete",
                "find $X -path '*/.claude/settings.json' -delete",
                "find $X/.claude/settings.json -delete",
            ],
            &[
                "find s* -delete",
                "cd src && find . -delete",
                "cd src && find . -name settings.json -delete",
                "cd $X && find . -delete",
                "cd $X && find . -name x -o -delete",
                "cd $X && find . \\( ! -name settings.json -o -mtime 1 \\) -delete",
                "find $X -delete",
                "find $X -name settings.json -delete",
                "find $X -name '*.json' -delete",
                "find $X/build -delete",
            ],
        );
    }

    #[test]
    fn a_wide_search_finds_only_files_that_exist() {
        repo_with(&["src/a.json"]).check(
            &[
                "find .claude -delete",
                "find .ptuf.yaml -delete",
                "cd .claude && find . -delete",
            ],
            &[
                "find . -name '*.json' -delete",
                "find . -delete",
                "find ROOT -delete",
            ],
        );
    }

    #[test]
    fn an_empty_protected_file_is_empty() {
        let repo = repo();
        fs::write(repo.root.join(".ptuf.yaml"), "").expect("write");
        repo.check(
            &["find . -empty -delete"],
            &["find . -empty -name '*.json' -delete"],
        );
    }

    #[test]
    fn settings_in_a_subdirectory() {
        repo_with(&["sub/.claude/settings.json"]).check(
            &[
                "find sub/.claude -delete",
                "find sub/.claude/settings.json -delete",
                "find sub -name settings.json -delete",
                "find new/.codex -delete",
            ],
            &[
                "find sub -name '*.pyc' -delete",
                "find sub/.claude -name x -delete",
                "find sub/.claude/skills -delete",
                "find src -delete",
                "find /elsewhere/.claude -delete",
            ],
        );
    }

    #[test]
    fn a_long_expression_counts_as_reaching_everything() {
        let long = |n: usize| format!("find . {} -delete", "-name y -a ".repeat(n));
        let repo = repo();
        assert!(!repo.denies(&long(MAX_TOKENS - 1)));
        assert!(repo.denies(&long(MAX_TOKENS)));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_may_pass_either_type() {
        let repo = repo_with(&["real.yaml"]);
        std::os::unix::fs::symlink("real.yaml", repo.root.join(".ptuf.yaml")).expect("symlink");
        repo.check(
            &[
                "find . -type l -delete",
                "find . -type f -name .ptuf.yaml -delete",
            ],
            &["find . -type l -name x -delete"],
        );
    }
}
