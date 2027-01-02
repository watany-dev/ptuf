//! What a Bash line reads into the transcript, for
//! `core.injection.invisible-chars`.
//!
//! The walk follows the shell's order, so a `cd` moves every command after
//! it, and hands the files `find` or `ls` name to the `xargs`, `-exec` or
//! `$(…)` that reads them.

use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};

use crate::config::scope::SystemEnv;
use crate::facts::git::{directory_options, subcommand};
use crate::facts::shell::{
    Argv, Bash, NESTING_BUDGET, Pipeline, Redirect, RedirectOp, find_start_paths, parse,
    short_flag_cluster_contains, unwrap_all_prefix_wrappers,
};

use super::injection_sources::{Filter, Source, Tree, glob_regex, has_glob};
use super::sensitive_bash_read::READER_HEADS;

/// Readers this rule knows in addition to `READER_HEADS`.
const MORE_READERS: &[&str] = &[
    // Search.
    "rg",
    "rgrep",
    "zgrep",
    "zegrep",
    "zfgrep",
    "bzgrep",
    "xzgrep",
    "lzgrep",
    // Pagers.
    "batcat",
    "pager",
    "sensible-pager",
    "bzless",
    "bzmore",
    "xzless",
    "xzmore",
    "lzless",
    "lzmore",
    // Filters and converters.
    "shuf",
    "ptx",
    "m4",
    "pandoc",
    "clang-format",
    "tarcat",
    "bzdiff",
    "split",
    "openssl",
    "ex",
];

/// Reader heads that must *not* count as content readers. `xxd` / `od` /
/// `hexdump` render bytes as a hex dump, so a hidden character shows up
/// plainly in their output. `xxd` is also what the reason recommends as
/// the remediation, so flagging it would be self-defeating.
pub(super) const HEX_DUMP_HEADS: &[&str] = &["xxd", "od", "hexdump"];

/// Commands that print only a number or a checksum of their stdin.
const DIGEST_HEADS: &[&str] = &[
    "wc",
    "cksum",
    "sum",
    "md5sum",
    "md5",
    "shasum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "b2sum",
];

/// Shells print the offending line of a script in their error messages.
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh"];

/// Operands that send a copy of a file (`cp f /dev/stdout`) to the
/// transcript.
const OUTPUT_DEVICES: &[&str] = &[
    "/dev/stdout",
    "/dev/stderr",
    "/dev/tty",
    "/dev/fd/1",
    "/dev/fd/2",
    "/proc/self/fd/1",
];

/// Commands that pass on the file names they are fed (`find | sort | xargs
/// cat`).
const NAME_FILTERS: &[&str] = &[
    "egrep", "fgrep", "rg", "tr", "cut", "xargs", "sort", "uniq", "head", "tail", "tac", "grep",
    "sed", "awk",
];

/// Files one command names for another to read.
#[derive(Debug, Clone)]
enum Named {
    Word(String),
    Tree(Tree, Option<Regex>),
}

/// Everything `bash` reads, which is `command` parsed.
pub(super) fn bash_reads(bash: &Bash, command: &str) -> Vec<Source> {
    let mut reads = Reads {
        out: Vec::new(),
        dirs: vec![PathBuf::new()],
        returns: may_return(command),
        depth: 0,
    };
    for pipe in &bash.segments {
        reads.pipeline(pipe);
    }
    reads.out
}

/// Whether the shell may be back in an earlier directory after a `cd`. The
/// parsed line does not tell a subshell from a list.
fn may_return(command: &str) -> bool {
    Regex::new(r"\(\s*(cd|pushd)\b|\bpopd\b|\bcd\s+-|\|\|").map_or(true, |r| r.is_match(command))
}

struct Reads {
    out: Vec<Source>,
    /// Every directory the line has been in, the current one last. A
    /// named file is looked up in all of them, which costs little.
    dirs: Vec<PathBuf>,
    /// Trees and git commands start in all of them too, not only in the
    /// last.
    returns: bool,
    /// Layers of `bash -c` around the current command.
    depth: usize,
}

/// Directories of one line that are followed.
const MAX_DIRS: usize = 16;

impl Reads {
    fn pipeline(&mut self, pipe: &Pipeline) {
        let has_stdin = pipe.redirects.iter().any(|r| r.op == RedirectOp::Stdin);
        self.stages(&pipe.commands, has_stdin);
        // `xxd < f | head`. Which command a redirect belongs to is not
        // recorded; it is nearly always the first.
        if pipe.commands.first().is_some_and(hides_stdin) {
            return;
        }
        self.redirects(&pipe.redirects);
        // `cat < $(echo f)`: the body belongs to the command.
        if pipe.redirects.iter().any(is_substituted_input) {
            let bodies = pipe.commands.iter().flat_map(|c| &c.subst_argv);
            let named: Vec<Named> = bodies.flat_map(|body| self.names(body)).collect();
            self.read_named(&named, &Filter::default());
        }
    }

    /// The commands of one pipeline.
    fn stages(&mut self, commands: &[Argv], has_stdin: bool) {
        for (i, argv) in commands.iter().enumerate() {
            let fed = if unwrap_all_prefix_wrappers(argv).head_basename() == "xargs" {
                self.names_from_pipe(&commands[..i])
            } else {
                Vec::new()
            };
            self.command(argv, &fed, has_stdin || i > 0);
        }
    }

    fn redirects(&mut self, redirects: &[Redirect]) {
        for redirect in redirects {
            if redirect.op == RedirectOp::Stdin {
                self.word(&redirect.target, &Filter::default());
            }
        }
    }

    /// `fed`: files whose names arrive as arguments at run time.
    fn command(&mut self, argv: &Argv, fed: &[Named], has_stdin: bool) {
        // Which inner command a redirect belongs to is not recorded.
        let mut inner = argv.inner_argv.iter().chain(&argv.subst_argv).peekable();
        if inner.peek().is_none() || !inner.all(hides_stdin) {
            self.redirects(&argv.inner_redirects);
        }
        let command = unwrap_all_prefix_wrappers(argv);
        self.change_dir(&command);
        self.reader(&command, &argv.subst_argv, fed, has_stdin);
        let found = if command.head_basename() == "find" {
            self.found(&command)
        } else {
            Vec::new()
        };
        let passed_on = if found.is_empty() { fed } else { &found };
        // `sh -c 'cat "$1"' _ FILE`: with file names passed on, every reader
        // in the code is taken to read them, without parsing it again.
        let rereads = passed_on.is_empty() && !argv.inner_code.is_empty();
        if rereads && self.depth < NESTING_BUDGET {
            // `inner_argv` does not tell `a | b` from `a; b`.
            self.depth += 1;
            for code in &argv.inner_code {
                for pipe in &parse(code).segments {
                    self.pipeline(pipe);
                }
            }
            self.depth -= 1;
        } else {
            let takes_operands = matches!(&*command.head_basename(), "find" | "xargs");
            for inner in &argv.inner_argv {
                self.command(inner, passed_on, takes_operands);
            }
        }
        for subst in &argv.subst_argv {
            if subst.head.is_empty() {
                // `$(a | b)`
                self.stages(&subst.inner_argv, false);
            } else {
                self.command(subst, &[], false);
            }
        }
    }

    /// Where a relative path may start.
    fn starts(&self) -> &[PathBuf] {
        let all = if self.returns { 0 } else { self.dirs.len() - 1 };
        &self.dirs[all..]
    }

    fn cwd(&self) -> &Path {
        self.dirs
            .last()
            .map_or_else(|| Path::new(""), PathBuf::as_path)
    }

    fn change_dir(&mut self, argv: &Argv) {
        if !matches!(&*argv.head_basename(), "cd" | "pushd") {
            return;
        }
        let Some(target) = argv.positional().next() else {
            return;
        };
        let dir = self.cwd().join(expand(target));
        if !dir.is_dir() {
            return;
        }
        if self.dirs.len() < MAX_DIRS {
            self.dirs.push(dir);
        } else {
            self.out.push(Source::TooMany);
        }
    }

    /// `bodies`: what the substitutions in its words run.
    fn reader(&mut self, argv: &Argv, bodies: &[Argv], fed: &[Named], has_stdin: bool) {
        let head = &*argv.head_basename();
        if head == "git" {
            self.git(argv);
            return;
        }
        if head == "xargs" {
            self.xargs_file(argv);
            return;
        }
        if head == "curl" {
            for path in argv.args.iter().filter_map(|a| file_url_path(a)) {
                self.file(path);
            }
            return;
        }
        if SHELLS.contains(&head) {
            if !argv
                .args
                .iter()
                .any(|a| short_flag_cluster_contains(a, 'c'))
                && let Some(script) = argv.positional().next()
            {
                self.file(script);
            }
            return;
        }
        if !reads_operands(argv) {
            return;
        }
        for word in operands(argv) {
            self.file(word);
        }
        if !prints_operands(argv) {
            return;
        }
        let named: Vec<Named> = bodies.iter().flat_map(|s| self.names(s)).collect();
        if let Some(search) = Search::of(argv) {
            if search.quiet {
                return;
            }
            let filter = search.filter();
            for path in &search.paths {
                self.glob(path, &filter);
            }
            let or_here = fed.is_empty() && !(head == "rg" && has_stdin);
            for tree in self.search_trees(argv, &search, or_here) {
                self.tree(tree, filter.clone());
            }
            self.read_named(fed, &filter);
            self.read_named(&named, &filter);
            return;
        }
        // The first operand of these is a program, not a file.
        let skip = usize::from(matches!(
            head,
            "sed" | "awk" | "gawk" | "mawk" | "jq" | "yq"
        ));
        for word in argv.positional().skip(skip) {
            self.glob(word, &Filter::default());
        }
        if head == "diff" && has_recursive_flag(argv) {
            for word in argv.positional() {
                let roots: Vec<PathBuf> =
                    self.starts().iter().map(|d| d.join(expand(word))).collect();
                for root in roots {
                    self.tree(Tree::all(root), Filter::default());
                }
            }
        }
        self.read_named(fed, &Filter::default());
        self.read_named(&named, &Filter::default());
    }

    /// The directories a recursive search goes through. `or_here`: without
    /// a path, it searches the current directory.
    fn search_trees(&self, argv: &Argv, search: &Search<'_>, or_here: bool) -> Vec<Tree> {
        let recursive =
            matches!(&*argv.head_basename(), "rg" | "rgrep") || has_recursive_flag(argv);
        if !recursive {
            return Vec::new();
        }
        let here = (search.paths.is_empty() && or_here).then_some(".");
        let paths = || search.paths.iter().copied().chain(here);
        self.starts()
            .iter()
            .flat_map(|dir| paths().map(|p| dir.join(expand(p))))
            .filter(|root| root.is_dir())
            .map(|root| Tree {
                root,
                ..search.tree.clone()
            })
            .collect()
    }

    /// `xargs -a FILE` reads its arguments from FILE and passes them on.
    fn xargs_file(&mut self, argv: &Argv) {
        let mut words = argv.args.iter().map(String::as_str);
        while let Some(arg) = words.next() {
            if matches!(arg, "-a" | "--arg-file") {
                if let Some(file) = words.next() {
                    self.file(file);
                }
            } else if let Some(file) = arg.strip_prefix("--arg-file=") {
                self.file(file);
            }
        }
    }

    fn git(&mut self, argv: &Argv) {
        let Some((i, sub)) = subcommand(argv) else {
            return;
        };
        let rest: Vec<&str> = argv.args[i + 1..].iter().map(String::as_str).collect();
        for start in self.starts().to_vec() {
            let mut dir = start;
            dir.extend(
                directory_options(argv, "--work-tree")
                    .0
                    .into_iter()
                    .map(expand),
            );
            self.git_in(&dir, &git_dir(&argv.args[..i], argv), sub, &rest);
        }
    }

    fn git_in(&mut self, dir: &Path, git_dir: &[String], sub: &str, rest: &[&str]) {
        let operands = || rest.iter().filter(|a| !a.starts_with('-'));
        if sub == "diff" && rest.contains(&"--no-index") {
            for word in operands() {
                self.out.push(if has_glob(word) {
                    Source::glob(dir, &expand(word), Filter::default())
                } else {
                    Source::Tree(Tree::all(dir.join(expand(word))), Filter::default())
                });
            }
            return;
        }
        if matches!(sub, "blame" | "annotate") {
            for word in operands() {
                self.out.push(Source::File(dir.join(expand(word))));
            }
        }
        if let Some(command) = super::injection_git::read_only_command(sub, rest) {
            let mut full = vec!["-C".to_owned(), dir.to_string_lossy().into_owned()];
            full.extend_from_slice(git_dir);
            full.extend(command);
            self.out.push(Source::Git(full));
        }
    }

    /// A file the command names, in any directory the line has been in.
    fn file(&mut self, word: &str) {
        let path = expand(word);
        for dir in &self.dirs {
            self.out.push(Source::File(dir.join(&path)));
        }
    }

    fn glob(&mut self, word: &str, filter: &Filter) {
        if !has_glob(word) {
            return;
        }
        for dir in &self.dirs {
            self.out
                .push(Source::glob(dir, &expand(word), filter.clone()));
        }
    }

    fn word(&mut self, word: &str, filter: &Filter) {
        self.file(word);
        self.glob(word, filter);
    }

    fn tree(&mut self, tree: Tree, filter: Filter) {
        self.out.push(Source::Tree(tree, filter));
    }

    fn read_named(&mut self, named: &[Named], filter: &Filter) {
        for name in named {
            match name {
                Named::Word(word) => self.word(word, filter),
                Named::Tree(tree, contains) => {
                    let filter = Filter {
                        contains: contains.clone(),
                        ..filter.clone()
                    };
                    self.tree(tree.clone(), filter);
                },
            }
        }
    }

    /// The files the commands left of an `xargs` name.
    fn names_from_pipe(&self, before: &[Argv]) -> Vec<Named> {
        before
            .iter()
            .rev()
            .map(|argv| (argv.head_basename(), self.names(argv)))
            .find(|(head, names)| !names.is_empty() || !NAME_FILTERS.contains(&&**head))
            .map_or_else(Vec::new, |(_, names)| names)
    }

    /// The files whose names `argv` prints.
    fn names(&self, argv: &Argv) -> Vec<Named> {
        let argv = unwrap_all_prefix_wrappers(argv);
        let words = || argv.positional().map(|w| Named::Word(w.to_owned()));
        match &*argv.head_basename() {
            "echo" | "printf" => words()
                .chain(argv.subst_argv.iter().flat_map(|body| self.names(body)))
                .collect(),
            "ls" => {
                let mut roots: Vec<&str> = argv.positional().collect();
                if roots.is_empty() {
                    roots.push(".");
                }
                let trees = self.starts().iter().flat_map(|dir| {
                    roots.iter().map(|root| Tree {
                        max_depth: 1,
                        ..Tree::all(dir.join(expand(root)))
                    })
                });
                words()
                    .chain(trees.map(|tree| Named::Tree(tree, None)))
                    .collect()
            },
            "find" => self.found(&argv),
            "git" if subcommand(&argv).is_some_and(|(_, sub)| sub == "ls-files") => {
                let trees = self.starts().iter().map(|dir| {
                    let mut root = dir.join(".");
                    root.extend(
                        directory_options(&argv, "--work-tree")
                            .0
                            .into_iter()
                            .map(expand),
                    );
                    Tree {
                        skip_ignored: true,
                        ..Tree::all(root)
                    }
                });
                trees.map(|tree| Named::Tree(tree, None)).collect()
            },
            _ => Search::of(&argv)
                .filter(|search| search.quiet)
                .map_or_else(Vec::new, |search| {
                    self.search_trees(&argv, &search, true)
                        .into_iter()
                        .map(|tree| Named::Tree(tree, search.pattern.clone()))
                        .collect()
                }),
        }
    }

    /// The files a `find` command visits.
    fn found(&self, argv: &Argv) -> Vec<Named> {
        let filter = FindFilter::of(&argv.args);
        let follow = argv
            .args
            .iter()
            .any(|a| matches!(a.as_str(), "-L" | "-follow"));
        let starts = find_start_paths(argv);
        self.starts()
            .iter()
            .flat_map(|dir| starts.iter().map(move |start| (dir, *start)))
            .map(|(dir, start)| {
                let tree = Tree {
                    names: filter.names.clone(),
                    skip_dirs: filter.skip_dirs.clone(),
                    skip_paths: filter.skip_paths.clone(),
                    label: start.trim_end_matches('/').to_owned(),
                    max_depth: filter.max_depth,
                    follow,
                    ..Tree::all(dir.join(expand(start)))
                };
                Named::Tree(tree, None)
            })
            .collect()
    }
}

/// The options that name the repository of a git command, from its words
/// before the subcommand.
fn git_dir(globals: &[String], argv: &Argv) -> Vec<String> {
    let mut words = globals.iter();
    let mut dir = argv
        .env_assignments
        .iter()
        .find(|env| env.key == "GIT_DIR")
        .map(|env| env.value.clone());
    while let Some(word) = words.next() {
        if word == "--git-dir" {
            dir = words.next().cloned();
        } else if let Some(value) = word.strip_prefix("--git-dir=") {
            dir = Some(value.to_owned());
        }
    }
    dir.map(|dir| format!("--git-dir={}", expand(&dir).to_string_lossy()))
        .into_iter()
        .collect()
}

/// Whether the operands of `argv` are files it prints.
fn reads_operands(argv: &Argv) -> bool {
    let head = &*argv.head_basename();
    if HEX_DUMP_HEADS.contains(&head) {
        return false;
    }
    READER_HEADS.contains(&head)
        || MORE_READERS.contains(&head)
        || argv.args.iter().any(|a| OUTPUT_DEVICES.contains(&a.as_str()))
        // `tar cf - f`
        || (matches!(head, "tar" | "bsdtar") && argv.args.iter().any(|a| a == "-"))
        || (matches!(head, "perl" | "ruby") && loops_over_input(argv))
}

/// `perl -ne` / `-pe`, unless `-i` sends the result back to the file.
fn loops_over_input(argv: &Argv) -> bool {
    let flags: String = argv
        .args
        .iter()
        .filter_map(|a| a.strip_prefix('-'))
        .filter(|cluster| !cluster.starts_with(['M', 'I']))
        // The program follows `-e` in the same word.
        .filter_map(|cluster| cluster.split(['e', 'E']).next())
        .collect();
    flags.contains(['n', 'p']) && !flags.contains('i')
}

fn is_substituted_input(redirect: &Redirect) -> bool {
    redirect.op == RedirectOp::Stdin && redirect.target.contains(['$', '`'])
}

/// Commands whose output does not show what is hidden in their stdin.
fn hides_stdin(argv: &Argv) -> bool {
    let argv = unwrap_all_prefix_wrappers(argv);
    let head = &*argv.head_basename();
    HEX_DUMP_HEADS.contains(&head) || DIGEST_HEADS.contains(&head)
}

/// Operands, and the files options name (`--file=f`, `if=f`).
fn operands(argv: &Argv) -> impl Iterator<Item = &str> {
    let values = argv
        .args
        .iter()
        .filter_map(|a| a.split_once('='))
        .filter(|(name, _)| *name != "of")
        .map(|(_, value)| value);
    argv.positional().chain(values)
}

/// Whether a reader prints its operands this time. A file named on the
/// line is checked either way; for patterns and whole trees, where one
/// hidden character is likely, `sed -i` and `wc -l` must stay usable.
fn prints_operands(argv: &Argv) -> bool {
    let has = |short: char, long: &str| {
        argv.args
            .iter()
            .any(|a| short_flag_cluster_contains(a, short) || a.starts_with(long))
    };
    match &*argv.head_basename() {
        "sed" => !has('i', "--in-place"),
        "gzip" | "bzip2" | "xz" | "zstd" => has('c', "--stdout"),
        "diff" => !has('q', "--brief"),
        "file" => false,
        head => !DIGEST_HEADS.contains(&head),
    }
}

fn has_recursive_flag(argv: &Argv) -> bool {
    argv.args.iter().any(|a| {
        short_flag_cluster_contains(a, 'r')
            || short_flag_cluster_contains(a, 'R')
            || matches!(a.as_str(), "--recursive" | "--dereference-recursive")
    })
}

/// The path of a `file://` URL.
fn file_url_path(word: &str) -> Option<&str> {
    let rest = word.strip_prefix("file:")?;
    let Some(rest) = rest.strip_prefix("//") else {
        return Some(rest);
    };
    Some(rest.strip_prefix("localhost").unwrap_or(rest))
}

/// Expand `~`, `$HOME` and the spellings of the current directory.
fn expand(raw: &str) -> PathBuf {
    let here = ["~+/", "$PWD/", "${PWD}/"]
        .iter()
        .find_map(|prefix| raw.strip_prefix(prefix));
    match here {
        Some(rest) => PathBuf::from(rest),
        None => crate::facts::path::resolve_with_env(raw, None, &SystemEnv),
    }
}

/// What a `grep`-like command looks for, and where.
struct Search<'a> {
    /// `None` when it cannot be told which lines are printed.
    pattern: Option<Regex>,
    /// Lines around a match are printed too.
    context: bool,
    /// Prints the lines of binary files too.
    binary_too: bool,
    /// Prints only file names or counts, or is not a valid search.
    quiet: bool,
    paths: Vec<&'a str>,
    /// What a recursive search goes through; the root is left open.
    tree: Tree,
}

/// Options of `grep` / `rg` whose value may be the next word.
const SEARCH_VALUE_LONG: &[&str] = &[
    "regexp",
    "file",
    "include",
    "exclude",
    "exclude-dir",
    "exclude-from",
    "max-count",
    "context",
    "after-context",
    "before-context",
    "label",
    "binary-files",
    "directories",
    "devices",
    "glob",
    "iglob",
    "type",
    "type-not",
    "max-depth",
    "replace",
    "encoding",
    "threads",
    "sort",
    "sortr",
    "max-columns",
    "max-filesize",
    "engine",
    "colors",
    "pre",
    "pre-glob",
    "ignore-file",
];
const GREP_VALUE_SHORT: &[char] = &['A', 'B', 'C', 'D', 'd', 'e', 'f', 'm'];
const RG_VALUE_SHORT: &[char] = &[
    'A', 'B', 'C', 'E', 'd', 'e', 'f', 'g', 'j', 'm', 'M', 'r', 'T', 't',
];

/// The options of a command line as `(name, value)`, a name being a letter,
/// a long name or `-20`, and the operands.
type Options<'a> = (Vec<(&'a str, Option<&'a str>)>, Vec<&'a str>);

/// Whether an option is a whole `-20`, which [`split_options`] keeps with
/// its dash.
pub(super) fn is_number(name: &str) -> bool {
    name.strip_prefix('-')
        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn split_options<'a>(
    mut args: impl Iterator<Item = &'a str>,
    short_values: &[char],
    long_values: &[&str],
) -> Options<'a> {
    let (mut options, mut operands) = (Vec::new(), Vec::new());
    while let Some(arg) = args.next() {
        if arg == "--" {
            operands.extend(args.by_ref());
        } else if let Some(long) = arg.strip_prefix("--") {
            let (name, mut value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            if value.is_none() && long_values.contains(&name) {
                value = args.next();
            }
            options.push((name, value));
        } else if let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) {
            // `-20`
            if is_number(arg) {
                options.push((arg, None));
                continue;
            }
            for (i, c) in cluster.char_indices() {
                let (flag, rest) = cluster[i..].split_at(c.len_utf8());
                if short_values.contains(&c) {
                    let value = if rest.is_empty() {
                        args.next()
                    } else {
                        Some(rest)
                    };
                    options.push((flag, value));
                    break;
                }
                options.push((flag, None));
            }
        } else {
            operands.push(arg);
        }
    }
    (options, operands)
}

impl<'a> Search<'a> {
    fn of(argv: &'a Argv) -> Option<Self> {
        let head = &*argv.head_basename();
        let is_rg = head == "rg";
        if !is_rg && !head.ends_with("grep") {
            return None;
        }
        let short = if is_rg {
            RG_VALUE_SHORT
        } else {
            GREP_VALUE_SHORT
        };
        let words = argv.args.iter().map(String::as_str);
        let (options, mut paths) = split_options(words, short, SEARCH_VALUE_LONG);
        let has = |names: &[&str]| options.iter().any(|(name, _)| names.contains(name));
        let values = |names: &[&str]| -> Vec<&'a str> {
            options
                .iter()
                .filter(|(name, _)| names.contains(name))
                .filter_map(|(_, value)| *value)
                .collect()
        };
        let globs = |name: &str| -> Vec<Regex> {
            values(&[name])
                .into_iter()
                .filter_map(|glob| glob_regex(glob, false))
                .collect()
        };
        let mut patterns = values(&["e", "regexp"]);
        let lists_files = is_rg && has(&["files"]);
        // Without its value, `-f` is an error and nothing is read.
        let from_file = !values(&["f", "file"]).is_empty();
        if patterns.is_empty() && !from_file && !lists_files && !paths.is_empty() {
            patterns.push(paths.remove(0));
        }
        let syntax = if has(&["F", "fixed-strings"]) || head.ends_with("fgrep") {
            Syntax::Fixed
        } else if is_rg || has(&["E", "P", "extended-regexp", "perl-regexp"]) || head == "egrep" {
            Syntax::Extended
        } else {
            Syntax::Basic
        };
        let inverted = has(&["v", "invert-match"]);
        let ignore_case = has(&["i", "y", "ignore-case", "S", "smart-case"]);
        let unmatched = has(&["files-without-match"]) || (!is_rg && has(&["L"]));
        let unknown = patterns.iter().any(|p| is_unexpanded(p));
        let readable = !(from_file || inverted || lists_files || unmatched || unknown);
        if !is_rg {
            // To `grep`, a pattern is a list with one entry per line.
            patterns = patterns.into_iter().flat_map(|p| p.split('\n')).collect();
        }
        let unrestricted = options
            .iter()
            .filter(|(name, _)| matches!(*name, "u" | "unrestricted"))
            .count();
        Some(Self {
            pattern: readable
                .then(|| any_of(&patterns, syntax, ignore_case))
                .flatten(),
            context: has(&[
                "A",
                "B",
                "C",
                "context",
                "after-context",
                "before-context",
                "passthru",
                "U",
                "multiline",
                "z",
                "null-data",
            ]) || options.iter().any(|(name, _)| {
                name.trim_start_matches('-')
                    .starts_with(|c: char| c.is_ascii_digit())
            }),
            binary_too: has(&["a", "text"]) || values(&["binary-files"]).contains(&"text"),
            quiet: lists_files
                || (patterns.is_empty() && !from_file)
                || has(&[
                    "l",
                    "c",
                    "q",
                    "quiet",
                    "silent",
                    "count",
                    "count-matches",
                    "files-with-matches",
                ])
                || unmatched,
            paths,
            tree: Tree {
                names: globs("include"),
                skip_dirs: globs("exclude-dir"),
                skip_hidden: is_rg && unrestricted < 2 && !has(&["hidden", "."]),
                skip_ignored: is_rg && unrestricted < 1 && !has(&["no-ignore"]),
                follow: has(if is_rg {
                    &["L", "follow"]
                } else {
                    &["R", "dereference-recursive"]
                }),
                ..Tree::all(PathBuf::new())
            },
        })
    }

    fn filter(&self) -> Filter {
        Filter {
            lines: self.pattern.clone().filter(|_| !self.context),
            contains: None,
            text_only: !self.binary_too,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Syntax {
    Fixed,
    Basic,
    Extended,
}

/// One regex for all patterns of a search. `None` if the regex crate cannot
/// read one of them (look-around, back-references).
fn any_of(patterns: &[&str], syntax: Syntax, ignore_case: bool) -> Option<Regex> {
    let alternatives: Vec<String> = patterns
        .iter()
        .map(|p| match syntax {
            Syntax::Fixed => regex::escape(p),
            Syntax::Basic => from_basic(p),
            Syntax::Extended => (*p).to_owned(),
        })
        .map(|p| format!("(?:{p})"))
        .collect();
    RegexBuilder::new(&alternatives.join("|"))
        .case_insensitive(ignore_case)
        // `^` must also work on the text of a whole file.
        .multi_line(true)
        .build()
        .ok()
}

/// A pattern whose value only the shell knows: `$P`, `${P}`, `$(…)`. In a
/// regex, `$` comes last or before a `)` or `|`.
fn is_unexpanded(pattern: &str) -> bool {
    pattern.contains('`')
        || pattern.split('$').skip(1).any(|rest| {
            rest.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '{' | '('))
        })
}

/// A POSIX basic regex in the syntax of the regex crate: there the special
/// characters are `\|`, `\(` and so on, and the bare ones are literal.
fn from_basic(pattern: &str) -> String {
    const SWAPPED: &[char] = &['|', '(', ')', '{', '}', '+', '?'];
    let mut out = String::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) if SWAPPED.contains(&next) => out.push(next),
                next => {
                    out.push('\\');
                    out.extend(next);
                },
            },
            c if SWAPPED.contains(&c) => out.extend(['\\', c]),
            c => out.push(c),
        }
    }
    out
}

/// The tests of a `find` expression that are followed. All others are
/// ignored, which only adds files.
#[derive(Debug)]
struct FindFilter {
    names: Vec<Regex>,
    skip_dirs: Vec<Regex>,
    skip_paths: Vec<Regex>,
    max_depth: usize,
}

impl FindFilter {
    fn of(args: &[String]) -> Self {
        let mut filter = Self {
            names: Vec::new(),
            skip_dirs: Vec::new(),
            skip_paths: Vec::new(),
            max_depth: usize::MAX,
        };
        // `! ( -name a -o -name b )`
        let negated_group =
            |pair: &[String]| matches!(pair[0].as_str(), "!" | "-not") && pair[1] == "(";
        if args.windows(2).any(negated_group) {
            return filter;
        }
        let mut unnamed_branch = false;
        for branch in args.split(|a| a == "-o" || a == "-or") {
            unnamed_branch |= !filter.branch(branch);
        }
        if unnamed_branch {
            filter.names.clear();
        }
        filter
    }

    /// Read one `-o` branch. `false` if it lets files of any name through.
    fn branch(&mut self, args: &[String]) -> bool {
        let prunes = args.iter().any(|a| a == "-prune");
        let mut named = prunes;
        let mut negated = false;
        for pair in args.windows(2) {
            let (test, value) = (pair[0].as_str(), pair[1].as_str());
            if matches!(test, "!" | "-not") {
                negated = true;
                continue;
            }
            match test {
                "-maxdepth" => self.max_depth = value.parse().unwrap_or(usize::MAX),
                "-name" | "-iname" | "-path" | "-wholename" => {
                    self.name_test(test, value, prunes, negated);
                    named |= !negated && test.ends_with("name") && test != "-wholename";
                },
                _ => {},
            }
            negated = false;
        }
        named
    }

    fn name_test(&mut self, test: &str, value: &str, prunes: bool, negated: bool) {
        let is_path = matches!(test, "-path" | "-wholename");
        let ignore_case = test == "-iname";
        if prunes || (negated && is_path && value.ends_with("/*")) {
            // `-path ./target -prune`, `! -path '*/target/*'`
            let dir = value.strip_suffix("/*").unwrap_or(value);
            let skip = glob_regex(dir, ignore_case);
            if is_path {
                self.skip_paths.extend(skip);
            } else {
                self.skip_dirs.extend(skip);
            }
        } else if !negated && !is_path {
            self.names.extend(glob_regex(value, ignore_case));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use tempfile::TempDir;

    use crate::decision::Decision;
    use crate::hook_input::HookInput;
    use crate::rules::ConfigRule;
    use crate::rules::injection_content::InvisibleChars;
    use crate::testing::bash_path;

    use super::*;

    const HIDDEN: &str = "head\na\u{200B}b\ntail\n";

    /// A directory with `hidden` files, which hold a U+200B next to an `a`,
    /// and files without one.
    fn fixture() -> TempDir {
        let dir = TempDir::new().expect("tempdir");
        for hidden in [
            "z.txt",
            "d/y.txt",
            "d/.dot",
            "d/sub/x.md",
            "node_modules/n.js",
            "r[id]/p",
            "b/build/q.md",
        ] {
            let path = dir.path().join(hidden);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, HIDDEN).expect("write");
        }
        std::fs::create_dir(dir.path().join("clean")).expect("mkdir");
        for clean in ["ok.txt", "clean/ok.md"] {
            std::fs::write(dir.path().join(clean), "head\nab\ntail\n").expect("write");
        }
        dir
    }

    fn reason_in(dir: &Path, cmd: &str) -> Option<String> {
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({
                "command": format!("cd {} && {cmd}", bash_path(dir)),
            }),
        };
        match InvisibleChars.evaluate(&crate::facts::extract(&input), &input) {
            Some(Decision::Ask { reason, .. }) => Some(reason),
            _ => None,
        }
    }

    #[track_caller]
    fn check(dir: &Path, asks: &[&str], silent: &[&str]) {
        let wrong: Vec<String> = asks
            .iter()
            .filter(|cmd| !reason_in(dir, cmd).is_some_and(|r| r.contains(" contains a ")))
            .map(|cmd| format!("no ask: {cmd}"))
            .chain(
                silent
                    .iter()
                    .filter_map(|cmd| Some(format!("asks: {cmd}: {}", reason_in(dir, cmd)?))),
            )
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn stdin_redirects() {
        check(
            fixture().path(),
            &[
                "cat < z.txt",
                "tee < z.txt",
                "anything <z.txt",
                "echo \"$(< z.txt)\"",
                "mapfile -t A < z.txt; echo \"${A[@]}\"",
                "while read -r l; do echo \"$l\"; done < z.txt",
                "bash -c 'cat < z.txt'",
                "cat < z.tx?",
                "F=z.txt; cat < $F",
                "cat < $(echo z.txt)",
                "cat < `echo z.txt`",
                "tee < $(echo z.txt)",
                "for f in ok.txt z.txt; do cat < \"$f\"; done",
                "echo \"$(wc -l < ok.txt; cat < z.txt)\"",
            ],
            &[
                "cat < ok.txt",
                "xxd < z.txt",
                "wc -l < z.txt",
                "sudo wc -l < z.txt",
                "echo \"$(wc -l < z.txt)\"",
                "echo x > z.txt",
                "cat <<< z.txt",
                "echo $(echo z.txt) < ok.txt",
                "echo > $(echo z.txt)",
            ],
        );
    }

    #[test]
    fn ways_to_name_a_file() {
        check(
            fixture().path(),
            &[
                "cat z.tx?",
                "cat 'r[id]'/*",
                "cd 'r[id]' && cat *",
                "sudo cat $(echo z.txt)",
                "cat d/*",
                "gzip -c d/*",
                "xz --stdout d/*",
                "cat d/[xy].txt",
                "cat **/x.md",
                "head ./d/**/*.md",
                "sed -n p d/*.txt",
                "for f in d/*; do cat \"$f\"; done",
                "cat $(echo z.txt)",
                "timeout 5 cat $(ls d/y.txt)",
                "cat $(find . -name z.txt)",
                "cat ~+/z.txt",
                "cat $PWD/z.txt",
                "cat ${PWD}/z.txt",
                "cd d; cat y.txt",
                "(cd clean; ls); cat z.txt",
                "pushd d; cat y.txt",
                "cd missing; cat z.txt",
                "grep --file=z.txt x",
                "dd if=z.txt",
            ],
            &[
                "cat ok.tx?",
                "cat clean/*",
                "cat *.md",
                "cat d/[!xy].txt",
                "sed 's/z*/d/' ok.txt",
                "sed z.tx? ok.txt",
                "cat y.txt",
                "dd if=ok.txt of=z.txt",
                "wc -l d/*",
                "file d/*",
                "gzip d/*",
                "sed -i s/a/b/ d/*",
                "sed --in-place=.bak s/a/b/ d/*",
                "ls d/*",
            ],
        );
    }

    #[test]
    fn commands_that_print_a_file() {
        check(
            fixture().path(),
            &[
                "rg a z.txt",
                "zgrep a z.txt",
                "batcat z.txt",
                "xzless z.txt",
                "shuf z.txt",
                "openssl enc -in z.txt",
                "split --filter=cat z.txt",
                "perl -pe1 z.txt",
                "ruby -ne 'puts $_' z.txt",
                "cp z.txt /dev/stdout",
                "tar cf - z.txt",
                "bash z.txt",
                "xargs -a z.txt",
                "xargs --arg-file z.txt echo",
                "xargs --arg-file=z.txt echo",
            ],
            &[
                "cp z.txt q.txt",
                "tar cf q.tar z.txt",
                "perl -CSD -i -pe 's/x//' z.txt",
                "perl -e 'print 1' z.txt",
                "perl -Mopen -e1 z.txt",
                "perl run.pl z.txt",
                "bash -c true z.txt",
                "bash ok.txt z.txt",
                "xargs -n 1 echo z.txt",
                "curl https://example.com/z.txt",
            ],
        );
    }

    #[test]
    fn file_urls() {
        let dir = fixture();
        let path = bash_path(&dir.path().join("z.txt"));
        if path.starts_with('/') {
            for url in ["file://", "file:", "file://localhost"] {
                check(dir.path(), &[&format!("curl -s {url}{path}")], &[]);
            }
        }
    }

    #[test]
    fn names_handed_to_a_reader() {
        check(
            fixture().path(),
            &[
                "find . -name z.txt -exec cat {} +",
                "find . -iname 'Z.*' -exec cat {} \\;",
                "find d -exec bash -c 'cat \"$1\"' _ {} \\;",
                "find . -name '*.txt' -exec grep a {} +",
                "find . -name '*.txt' | xargs cat",
                "find . -type f | sort | head -n 3 | xargs cat",
                "find . \\( -name '*.q' -o -name z.txt \\) -exec cat {} +",
                "find . -name '*.q' -o -type f -exec cat {} +",
                "find . -name node_modules -prune -o -name '*.txt' -exec cat {} +",
                "find . ! -name '*.txt' -exec cat {} +",
                "find . -path './d/*' -exec cat {} +",
                "find d -path 'd/sub/*' -name x.md -exec cat {} +",
                "find . -name '*.q' -o ! -name '*.q' -exec cat {} +",
                "find . -name '*.q' -o -path './d/*' -exec cat {} +",
                "ls | xargs cat",
                "ls d | xargs -I{} cat d/{}",
                "ls -d d/*.txt | xargs cat",
                "echo z.txt | xargs cat",
                "echo $(echo z.txt) | xargs cat",
                "printf '%s\\n' *.txt | xargs cat",
                "grep -rl a d | xargs cat",
                "rg --files | xargs cat",
                "find d -type f | sudo xargs cat",
                "find d -type f | xargs bash -c 'cat \"$@\"' _",
                "xargs cat z.txt",
                "find d -type f ! \\( -name '*.png' -o -name '*.jpg' \\) -exec cat {} +",
                "find . -path ./build -prune -o -name q.md -exec cat {} +",
                "find . ! -path './build/*' -name q.md -exec cat {} +",
                "find d/ -path d/build -prune -o -name y.txt -exec cat {} +",
                "find d | egrep y | xargs cat",
                "find d -type f | xargs grep -l a | xargs cat",
                "find d -type f | tr '\\n' '\\0' | xargs -0 cat",
                "grep -rl '^a' d | xargs cat",
                "grep -rL nothing d | xargs cat",
                "echo \"$(find d | xargs cat)\"",
            ],
            &[
                "find . -name ok.txt -exec cat {} +",
                "find . ! -name q.md -name ok.txt -exec cat {} +",
                "find . -name '*.q' -o -name ok.txt -exec cat {} +",
                "find . -maxdepth 1 -name '*.md' -exec cat {} +",
                "find . -name 'n.js' -print",
                "find . -name '*.txt' -exec grep head {} +",
                "find . -name '*.txt' -exec grep -l a {} +",
                "find . -name '*.txt' -exec xxd {} +",
                "find . -name '*.js' -not -path '*/node_modules/*' -exec cat {} +",
                "find . -path ./node_modules -prune -o -name '*.js' -exec cat {} +",
                "find ./ -path '*/build' -prune -o -name q.md -exec cat {} +",
                "find . ! -path './b/build/*' -name q.md -exec cat {} +",
                "find clean | xargs cat",
                "find . | xargs ls",
                "find . -type f | xargs wc -l",
                "find . | wc -l | xargs cat",
                "ls clean | xargs cat",
                "git branch | xargs cat",
                "ls b | xargs cat",
                "cd b && ls | xargs cat",
                "find . -name node_modules -prune -o -name '*.js' -exec cat {} +",
                "grep -rl nothing . | xargs cat",
                "grep -rl a . | xargs sed -i s/a/b/",
            ],
        );
    }

    #[test]
    fn recursive_searches() {
        check(
            fixture().path(),
            &[
                "grep -r a d",
                "grep -rn 'x\\|a' .",
                "grep -r a",
                "grep -R --include='*.md' a .",
                "grep -rE 'x|a' .",
                "grep -riF A d",
                "grep -r -e x -e a d",
                "grep --recursive a d",
                "grep -rv nothing d",
                "grep -rC1 head d",
                "grep -r -1 head d",
                "grep -rf ok.txt d",
                "grep -rP '(?=a)a' d",
                "rgrep a d",
                "rg a",
                "rg a d",
                "rg a d/*.txt",
                "(cd clean && ls); grep -rn a .",
                "pushd clean; popd; rg a",
                "cd clean; cd -; find . | xargs cat",
                "bash -c 'rg a'",
                "echo $(rg a)",
                "grep -r \"$P\" d",
                "grep -r \"$(cat pat)\" d",
                "grep -r 'nope\na' d",
                "grep -rn2 head d",
                "git diff --no-index clean d",
                "rg --hidden 'a' d -g .dot",
                "diff -r d clean",
                "diff --recursive clean d",
                "cat x | grep -r a d",
            ],
            &[
                "grep -r head .",
                "grep -r",
                "grep -rf",
                "grep -r 'x|a' .",
                "grep -rF '[a]' .",
                "grep -rl a .",
                "grep -rc a .",
                "grep -r a clean",
                "grep -r --include='*.q' a .",
                "grep -r --exclude-dir=sub --exclude-dir build --include='*.md' a .",
                "grep a d",
                "rg head",
                "rg a clean",
                "rg -l a",
                "rg --files",
                "rg head d/*",
                "echo a | rg a",
                "echo \"$(echo a | rg a)\"",
                "bash -c 'echo a | rg a'",
                "cd clean && rg a",
                "cd clean && grep -r a .",
                "grep -r 'zz$' .",
                "rg a < ok.txt",
                "diff d clean",
                "diff -rq d clean",
                "diff -r --brief d clean",
            ],
        );
    }

    #[test]
    fn searches_skip_binary_files() {
        let dir = TempDir::new().expect("tempdir");
        std::fs::create_dir(dir.path().join("d")).expect("mkdir");
        std::fs::write(dir.path().join("d/f"), format!("\0{HIDDEN}")).expect("write");
        check(
            dir.path(),
            &[
                "grep -ra a d",
                "grep -r --text a d",
                "grep -r --binary-files=text a d",
                "rg -a a d",
                "find d -type f -exec cat {} +",
                "cat d/*",
            ],
            &["grep -r a d", "rg a d", "grep a d/*", "grep -r"],
        );
    }

    #[test]
    fn rg_restrictions() {
        let dir = TempDir::new().expect("tempdir");
        std::fs::create_dir(dir.path().join("d")).expect("mkdir");
        std::fs::write(dir.path().join("d/.dot"), HIDDEN).expect("write");
        check(
            dir.path(),
            &[
                "rg -uu a d",
                "rg -uuu a d",
                "rg -u -u a d",
                "rg --unrestricted -nu a d",
                "rg --hidden a d",
                "rg -. a d",
            ],
            &["rg a d", "rg -u a d", "rg --no-ignore a d"],
        );
    }

    #[cfg(unix)]
    #[test]
    fn searches_that_follow_links() {
        let dir = fixture();
        std::os::unix::fs::symlink("../d", dir.path().join("clean/link")).expect("link");
        check(
            dir.path(),
            &[
                "grep -R a clean",
                "rg -L a clean",
                "rg --follow a clean",
                "find -L clean -type f -exec cat {} +",
            ],
            &[
                "grep -r a clean",
                "rg a clean",
                "find clean -type f -exec cat {} +",
            ],
        );
    }

    #[test]
    fn asks_after_too_many_directories() {
        let dir = fixture();
        let asks = |n: usize| reason_in(dir.path(), &format!("{} true", "cd .;".repeat(n)));
        // The start and the `cd` to the fixture are two more.
        assert_eq!(asks(MAX_DIRS - 2), None);
        assert!(asks(MAX_DIRS - 1).is_some_and(|r| r.contains("more files")));
    }

    #[test]
    fn basic_patterns_swap_their_escapes() {
        for (basic, want) in [
            (r"a\|b", "a|b"),
            (r"f(x)", r"f\(x\)"),
            (r"\.\w*$", r"\.\w*$"),
            (r"a\", r"a\"),
        ] {
            assert_eq!(from_basic(basic), want);
        }
    }

    #[test]
    fn nested_code_is_read_again_a_few_times() {
        let trees = |cmd: &str| {
            bash_reads(&parse(cmd), cmd)
                .iter()
                .filter(|source| matches!(source, Source::Tree(..)))
                .count()
        };
        // Read again, `rg` is known to search its stdin.
        let nested = |n: usize| {
            (0..n).fold("echo a | rg a".to_owned(), |code, _| {
                format!("eval '{}'", code.replace('\'', r"'\''"))
            })
        };
        assert_eq!(trees(&nested(NESTING_BUDGET)), 0);
        assert_eq!(trees(&nested(NESTING_BUDGET + 1)), 1);
        let in_turn = "eval 'echo a | rg a'; ".repeat(2 * NESTING_BUDGET);
        assert_eq!(trees(&in_turn), 0);
    }

    #[test]
    fn nested_code_ends() {
        assert_eq!(
            reason_in(fixture().path(), &format!("{} true", "eval ".repeat(2_000))),
            None
        );
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
            .args(args)
            .status()
            .expect("git runs");
        assert!(status.success(), "{args:?}");
    }

    /// The hidden character is only in the history, not in the work tree.
    fn repository() -> TempDir {
        let dir = fixture();
        let root = dir.path();
        git(root, &["init", "-q"]);
        std::fs::write(root.join(".gitignore"), "node_modules\n").expect("write");
        for dir in ["b", "d", "r[id]"] {
            std::fs::remove_dir_all(root.join(dir)).expect("rm");
        }
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "one"]);
        std::fs::write(root.join("z.txt"), "head\nab\ntail\n").expect("write");
        git(root, &["commit", "-qam", "two"]);
        dir
    }

    #[test]
    fn git_objects() {
        let dir = repository();
        check(
            dir.path(),
            &[
                "git show HEAD~1:z.txt",
                "git show HEAD",
                "git log -p",
                "git log -1 -p",
                "git log --patch --follow -- z.txt",
                "git log -L 1,3:z.txt",
                "git log -p -M90%",
                "git log -p -C90",
                "git diff HEAD~1 HEAD",
                "git diff HEAD~1 HEAD -- z.txt",
                "git grep --context=3 head HEAD~1",
                "git grep --context 3 head HEAD~1",
                "git --git-dir=.git show HEAD~1:z.txt",
                "cd clean; git --git-dir ../.git show HEAD~1:z.txt",
                "GIT_DIR=.git git show HEAD~1:z.txt",
                "git diff HEAD~1..HEAD",
                "git cat-file -p HEAD~1:z.txt",
                "git cat-file blob HEAD~1:z.txt",
                "git blame HEAD~1 z.txt",
                "git blame HEAD~1 -- z.txt",
                "git grep -n a HEAD~1",
                "git -C . show HEAD~1:z.txt",
                "git log -p | head -n 20",
                "git log -p --output x",
            ],
            &[
                "git show HEAD:z.txt",
                "git show --stat HEAD",
                "git log",
                "git log -p -- ok.txt",
                "git log -p --skip 2",
                "git log -p -n 0",
                "git diff --stat HEAD~1..HEAD",
                "git diff --stat HEAD~1 HEAD",
                "git diff HEAD~1 HEAD -- ok.txt",
                "git --git-dir=clean show HEAD~1:z.txt",
                "git diff ../z.txt",
                "git cat-file -t HEAD~1:z.txt",
                "git grep -n a",
                "git grep -l a HEAD~1",
                "git grep -n head HEAD~1",
                "git blame z.txt",
                "git status",
                "git status | xargs cat",
                "git show missing",
                // `.gitignore` keeps `node_modules` out.
                "rg a",
                "git ls-files | xargs cat",
            ],
        );
        check(
            dir.path(),
            &[
                "rg --no-ignore a",
                "rg -u a",
                "grep -r a .",
                "git diff --no-index /dev/null node_modules/n.js",
                "git diff --no-index /dev/null node_modules/?.js",
                "git blame node_modules/n.js",
                "git grep --no-index a",
            ],
            &[],
        );
        assert!(!dir.path().join("x").exists(), "--output must be dropped");
        let elsewhere = TempDir::new().expect("tempdir");
        let git_dir = bash_path(&dir.path().join(".git"));
        let show = "show HEAD~1:z.txt";
        check(
            elsewhere.path(),
            &[
                &format!("GIT_DIR={git_dir} git {show}"),
                &format!("git --git-dir={git_dir} {show}"),
                &format!("git --git-dir {git_dir} {show}"),
            ],
            &[
                &format!("git {show}"),
                &format!("OTHER={git_dir} git {show}"),
            ],
        );
        std::fs::write(dir.path().join("z.txt"), HIDDEN).expect("write");
        git(dir.path(), &["add", "z.txt"]);
        check(
            dir.path(),
            &[
                "git diff --cached",
                "git diff --staged -U0",
                "git ls-files | xargs cat",
                "git grep a",
                "rg a",
            ],
            &["git diff"],
        );
    }

    #[test]
    fn rg_enters_nested_repositories() {
        let dir = repository();
        let nested = dir.path().join("nested");
        std::fs::create_dir(&nested).expect("mkdir");
        git(&nested, &["init", "-q"]);
        std::fs::write(nested.join("n.txt"), HIDDEN).expect("write");
        git(&nested, &["add", "."]);
        git(&nested, &["commit", "-qm", "one"]);
        check(dir.path(), &["rg a"], &["rg head"]);
    }

    /// ptuf runs git before the user has agreed, so nothing the repository
    /// configures may run with it.
    #[cfg(unix)]
    #[test]
    fn git_runs_no_configured_program() {
        let dir = repository();
        let root = dir.path();
        let ran = root.join(".git/ran");
        let program = format!("touch {}; true", ran.display());
        for key in [
            "core.fsmonitor",
            "core.pager",
            "diff.external",
            "diff.evil.textconv",
            "diff.evil.command",
            "filter.evil.clean",
            "filter.evil.smudge",
            "filter.evil.process",
            "gpg.program",
        ] {
            git(root, &["config", key, &program]);
        }
        git(root, &["config", "log.showSignature", "true"]);
        git(root, &["config", "format.pretty", "%G?"]);
        std::fs::write(
            root.join(".git/info/attributes"),
            "* diff=evil filter=evil\n",
        )
        .expect("write");
        for cmd in [
            "git show HEAD",
            "git show --ext-diff --textconv --format=%G? HEAD",
            "git show HEAD:z.txt",
            "git log -p",
            "git diff HEAD~1..HEAD",
            "git diff --cached",
            "git diff",
            "git diff z.txt ok.txt",
            "git diff HEAD z.txt",
            "git --git-dir=.git log -p",
            "git blame HEAD~1 z.txt",
            "git grep -O a",
            "git grep --open-files-in-pager=x --textconv a",
            "git cat-file -p HEAD:z.txt",
            "git ls-files | xargs cat",
            "rg a",
        ] {
            reason_in(root, cmd);
            assert!(!ran.exists(), "{cmd}");
        }
    }

    #[test]
    fn the_reason_names_the_file() {
        let dir = fixture();
        let reason = reason_in(dir.path(), "grep -r a d/sub").expect("asks");
        assert!(reason.contains("x.md\" contains a zero-width"), "{reason}");
        let reason = reason_in(repository().path(), "git log -p").expect("asks");
        assert!(
            reason.contains("The output of the git command contains"),
            "{reason}"
        );
    }
}
