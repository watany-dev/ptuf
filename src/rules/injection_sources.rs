//! Where the bytes that a Bash line prints come from, and how to get at
//! them: files, glob patterns, directory trees, and objects in a git
//! repository. [`super::injection_reads`] decides which of these a line
//! reads; [`super::injection_content`] scans what they yield.
//!
//! Everything here is bounded. A source that does not fit the bounds ends
//! in [`TooMuch`], which the rule turns into an `Ask`.

use std::collections::HashSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use regex::Regex;

use super::injection_content::{FULL_SCAN_BYTES, binary_prefix};

/// The bounds of one hook call ran out before everything was checked.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooMuch;

const PAGE_BYTES: u64 = 4096;

/// What one hook call may still look at.
#[derive(Debug)]
pub(super) struct Budget {
    /// Directory entries listed.
    pub(super) entries: usize,
    /// Files opened.
    pub(super) files: usize,
    /// Bytes read from those files.
    pub(super) bytes: u64,
    /// Time left to wait for git.
    pub(super) git: Duration,
}

impl Budget {
    pub(super) const fn new() -> Self {
        Self {
            entries: 100_000,
            files: 20_000,
            bytes: 128 * 1024 * 1024,
            git: Duration::from_secs(3),
        }
    }

    fn entry(&mut self) -> Result<(), TooMuch> {
        self.entries = self.entries.checked_sub(1).ok_or(TooMuch)?;
        Ok(())
    }

    /// Charge for reading `path`. `false` when `filter` leaves nothing of it
    /// to read.
    pub(super) fn file(&mut self, path: &Path, filter: &Filter) -> Result<bool, TooMuch> {
        let len = std::fs::metadata(path).map_or(0, |m| m.len());
        // Images and archives must not use up what a search may read. A
        // FIFO and most kernel files, which could block here, are no longer
        // than a page.
        if filter.text_only
            && len > PAGE_BYTES
            && let Some(read) = binary_prefix(path)
        {
            self.bytes = self.bytes.checked_sub(read).ok_or(TooMuch)?;
            return Ok(false);
        }
        // A larger file is only read in windows.
        let len = len.min(FULL_SCAN_BYTES);
        self.files = self.files.checked_sub(1).ok_or(TooMuch)?;
        self.bytes = self.bytes.checked_sub(len).ok_or(TooMuch)?;
        Ok(true)
    }
}

/// Which part of a file reaches the transcript.
#[derive(Debug, Clone, Default)]
pub(super) struct Filter {
    /// Only lines that match, as `grep PATTERN` prints them.
    pub(super) lines: Option<Regex>,
    /// Only files with a match, as `grep -l PATTERN | xargs cat` does.
    pub(super) contains: Option<Regex>,
    /// Only text files: of a binary one, `grep` prints just that it matches.
    pub(super) text_only: bool,
}

/// A directory tree, or a single file when `root` is one.
#[derive(Debug, Clone)]
pub(super) struct Tree {
    pub(super) root: PathBuf,
    /// File names to read; empty for all.
    pub(super) names: Vec<Regex>,
    /// Directory names that are not entered.
    pub(super) skip_dirs: Vec<Regex>,
    /// Paths of directories that are not entered, spelled from `label`.
    pub(super) skip_paths: Vec<Regex>,
    /// `root` as the line spells it.
    pub(super) label: String,
    pub(super) max_depth: usize,
    /// Leave out hidden files, as `rg` does.
    pub(super) skip_hidden: bool,
    /// Leave out what `.gitignore` names, as `rg` does.
    pub(super) skip_ignored: bool,
    /// Enter directories through links.
    pub(super) follow: bool,
}

impl Tree {
    pub(super) const fn all(root: PathBuf) -> Self {
        Self {
            root,
            names: Vec::new(),
            skip_dirs: Vec::new(),
            skip_paths: Vec::new(),
            label: String::new(),
            max_depth: usize::MAX,
            skip_hidden: false,
            skip_ignored: false,
            follow: false,
        }
    }

    fn enters(&self, dir: &Path, name: &std::ffi::OsStr) -> bool {
        let below = dir.strip_prefix(&self.root).unwrap_or(dir);
        let spelled = format!("{}/{}", self.label, below.to_string_lossy());
        let spelled = spelled.replace(std::path::MAIN_SEPARATOR, "/");
        !matches_any(&self.skip_dirs, name) && !self.skip_paths.iter().any(|p| p.is_match(&spelled))
    }
}

impl Source {
    pub(super) fn glob(base: &Path, pattern: &Path, filter: Filter) -> Self {
        let pattern = pattern.to_string_lossy();
        let pattern = if cfg!(windows) {
            pattern.replace('\\', "/")
        } else {
            pattern.into_owned()
        };
        Self::Glob(base.to_path_buf(), pattern, filter)
    }
}

#[derive(Debug, Clone)]
pub(super) enum Source {
    /// A file the line names.
    File(PathBuf),
    /// A pattern, and the directory it starts from.
    Glob(PathBuf, String, Filter),
    Tree(Tree, Filter),
    /// The output of a git command that only reads.
    Git(Vec<String>),
    /// More than ptuf follows.
    TooMany,
}

/// Kernel file systems: some of their files block or never end.
pub(super) const PSEUDO_DIRS: &[&str] = &["/proc", "/sys"];

/// Hand every file of `tree` to `visit` until it returns something.
pub(super) fn walk<T>(
    tree: &Tree,
    filter: &Filter,
    budget: &mut Budget,
    visit: &mut dyn FnMut(&Path) -> Option<T>,
) -> Result<Option<T>, TooMuch> {
    if !tree.root.is_dir() {
        let wanted = tree.root.file_name().is_some_and(|n| is_wanted(tree, n));
        return if wanted && budget.file(&tree.root, filter)? {
            Ok(visit(&tree.root))
        } else {
            Ok(None)
        };
    }
    if tree.skip_ignored
        && !tree.follow
        && let Some(files) = unignored_files(&tree.root, budget)?
    {
        for file in files {
            budget.entry()?;
            if tree.skip_hidden && file.split('/').any(|part| part.starts_with('.')) {
                continue;
            }
            let path = tree.root.join(file);
            // Another repository: git names only its directory.
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                let nested = Tree {
                    root: path,
                    ..tree.clone()
                };
                if let Some(found) = walk(&nested, filter, budget, visit)? {
                    return Ok(Some(found));
                }
                continue;
            }
            if budget.file(&path, filter)?
                && let Some(found) = visit(&path)
            {
                return Ok(Some(found));
            }
        }
        return Ok(None);
    }
    let mut entered = HashSet::new();
    let mut pending = vec![(tree.root.clone(), 1)];
    while let Some((dir, depth)) = pending.pop() {
        if depth > tree.max_depth || PSEUDO_DIRS.iter().any(|p| dir == Path::new(p)) {
            continue;
        }
        // Links may lead back up.
        if tree.follow && !std::fs::canonicalize(&dir).is_ok_and(|real| entered.insert(real)) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            budget.entry()?;
            let name = entry.file_name();
            if tree.skip_hidden && name.to_string_lossy().starts_with('.') {
                continue;
            }
            let path = entry.path();
            // A link to a file is always followed.
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if is_dir || (tree.follow && path.is_dir()) {
                if tree.enters(&path, &name) {
                    pending.push((path, depth + 1));
                }
            } else if is_wanted(tree, &name)
                && budget.file(&path, filter)?
                && let Some(found) = visit(&path)
            {
                return Ok(Some(found));
            }
        }
    }
    Ok(None)
}

fn matches_any(patterns: &[Regex], name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    patterns.iter().any(|p| p.is_match(&name))
}

fn is_wanted(tree: &Tree, name: &std::ffi::OsStr) -> bool {
    tree.names.is_empty() || matches_any(&tree.names, name)
}

pub(super) fn has_glob(word: &str) -> bool {
    word.contains(['*', '?', '['])
}

/// A shell pattern for one path component.
pub(super) fn glob_regex(pattern: &str, ignore_case: bool) -> Option<Regex> {
    let mut out = String::from(if ignore_case { "(?is)^" } else { "(?s)^" });
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            // `[]a]` holds a `]`.
            '[' if rest.get(1..).is_some_and(|r| r.contains(']')) => {
                let negated = rest.starts_with(['!', '^']);
                let body = &rest[usize::from(negated)..];
                let first = body.chars().next().map_or(0, char::len_utf8);
                let end = first + body[first..].find(']')?;
                out.push_str(if negated { "[^" } else { "[" });
                for c in body[..end].chars() {
                    if matches!(c, '[' | ']' | '\\' | '&' | '~' | '^') {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out.push(']');
                rest = &body[end + 1..];
            },
            _ => out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    out.push('$');
    Regex::new(&out).ok()
}

/// The paths a shell pattern expands to, from the directory `base`. `**` also stands for any number
/// of directories, as in zsh.
pub(super) fn expand_glob(
    base: &Path,
    pattern: &str,
    budget: &mut Budget,
) -> Result<Vec<PathBuf>, TooMuch> {
    let meta = pattern.find(['*', '?', '[']).unwrap_or(pattern.len());
    let split = pattern[..meta].rfind('/').map_or(0, |i| i + 1);
    let mut found = vec![base.join(&pattern[..split])];
    for part in pattern[split..].split('/').filter(|p| !p.is_empty()) {
        let mut next = Vec::new();
        for dir in &found {
            // `r\[id\]` and `r[id]` arrive spelled the same.
            let literal = dir.join(part);
            if !has_glob(part) || literal.exists() {
                next.push(literal);
                continue;
            }
            if part == "**" {
                next.push(dir.clone());
            }
            let Some(regex) = glob_regex(part, false) else {
                continue;
            };
            let mut pending = vec![dir.clone()];
            while let Some(dir) = pending.pop() {
                let listed = if dir.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    &dir
                };
                let Ok(entries) = std::fs::read_dir(listed) else {
                    continue;
                };
                for entry in entries.flatten() {
                    budget.entry()?;
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if (name.starts_with('.') && !part.starts_with('.')) || !regex.is_match(&name) {
                        continue;
                    }
                    let path = dir.join(entry.file_name());
                    if part == "**" && entry.file_type().is_ok_and(|t| t.is_dir()) {
                        pending.push(path.clone());
                    }
                    next.push(path);
                }
            }
        }
        found = next;
    }
    Ok(found)
}

/// The files under `root` that `.gitignore` does not name, relative to it.
/// `None` outside a repository, or when git lists nothing.
fn unignored_files(root: &Path, budget: &mut Budget) -> Result<Option<Vec<String>>, TooMuch> {
    let args = [
        "-C",
        &root.to_string_lossy(),
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ];
    let out = git_output(&args.map(str::to_owned), budget)?;
    let files: Vec<String> = String::from_utf8_lossy(&out)
        .split_terminator('\0')
        .map(str::to_owned)
        .collect();
    Ok((!files.is_empty()).then_some(files))
}

/// How much output of one git command is read.
const GIT_OUTPUT_BYTES: u64 = 8 * 1024 * 1024;

/// Settings of the repository that would make a reading git command start
/// another program or reach the network. ptuf runs git before the user has
/// agreed to anything, so none of them may take effect.
const GIT_SAFE_CONFIG: &[&str] = &[
    "core.fsmonitor=false",
    "log.showSignature=false",
    "protocol.allow=never",
];

/// What git prints for `args`; empty when it fails, as the command of the
/// agent then does too.
pub(super) fn git_output(args: &[String], budget: &mut Budget) -> Result<Vec<u8>, TooMuch> {
    if budget.git.is_zero() {
        return Err(TooMuch);
    }
    let mut command = Command::new("git");
    command.args(["--no-pager", "--no-optional-locks"]);
    for setting in GIT_SAFE_CONFIG {
        command.args(["-c", setting]);
    }
    let child = command
        .args(args)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return Ok(Vec::new());
    };
    let Some(stdout) = child.stdout.take() else {
        return Ok(Vec::new());
    };
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let read = stdout.take(GIT_OUTPUT_BYTES + 1).read_to_end(&mut out);
        // The receiver is gone after a timeout.
        let _ = sender.send(read.map(|_| out));
    });
    let started = Instant::now();
    let out = receiver.recv_timeout(budget.git);
    budget.git = budget.git.saturating_sub(started.elapsed());
    // Ends a git that still has output to write; one that is done is
    // only reaped.
    let _ = child.kill();
    let _ = child.wait();
    match out {
        Ok(Ok(out)) if out.len() as u64 <= GIT_OUTPUT_BYTES => Ok(out),
        _ => Err(TooMuch),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn matches(pattern: &str, name: &str) -> bool {
        glob_regex(pattern, false).is_some_and(|r| r.is_match(name))
    }

    #[test]
    fn glob_components_match_like_the_shell() {
        for (pattern, name) in [
            ("*.md", "a.md"),
            ("?.md", "a.md"),
            ("[ab].md", "a.md"),
            ("[a-c]x", "bx"),
            ("[!ab]x", "cx"),
            ("[^ab]x", "cx"),
            ("[]a]x", "]x"),
            ("[!]a]x", "bx"),
            ("[a\\]x", "\\x"),
            ("a[", "a["),
            ("a.b", "a.b"),
            ("*", "a\nb"),
        ] {
            assert!(matches(pattern, name), "{pattern} {name}");
        }
        for (pattern, name) in [
            ("*.md", "a.mdx"),
            ("?.md", ".md"),
            ("[!ab]x", "ax"),
            ("[]a]x", "bx"),
            ("[!]a]x", "]x"),
            ("a.b", "acb"),
            ("A", "a"),
        ] {
            assert!(!matches(pattern, name), "{pattern} {name}");
        }
        assert!(glob_regex("A*", true).expect("regex").is_match("ab"));
    }

    fn tree_with(files: &[&str]) -> TempDir {
        let dir = TempDir::new().expect("tempdir");
        for file in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, "12345").expect("write");
        }
        dir
    }

    fn visited(tree: &Tree, budget: &mut Budget) -> Result<usize, TooMuch> {
        let mut count = 0;
        walk::<()>(tree, &Filter::default(), budget, &mut |_| {
            count += 1;
            None
        })?;
        Ok(count)
    }

    #[test]
    fn globs_leave_hidden_names_out() {
        let dir = tree_with(&["a", ".b", "s/c", "s/t/d"]);
        let expand = |pattern: &str| {
            let mut found = expand_glob(dir.path(), pattern, &mut Budget::new()).expect("fits");
            found.sort();
            found
                .iter()
                .map(|p| {
                    p.strip_prefix(dir.path())
                        .expect("below")
                        .to_string_lossy()
                        .replace('\\', "/")
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(expand("*"), ["a", "s"]);
        assert_eq!(expand(".*"), [".b"]);
        assert_eq!(expand("*/c"), ["a/c", "s/c"]);
        assert_eq!(expand("s/**/d"), ["s/c/d", "s/d", "s/t/d", "s/t/d/d"]);
        // An absolute pattern leaves the base.
        let root = expand_glob(dir.path(), "/*", &mut Budget::new()).expect("fits");
        assert_ne!(root, [] as [PathBuf; 0]);
        assert!(root.iter().all(|p| !p.starts_with(dir.path())), "{root:?}");
    }

    #[test]
    fn git_output_is_read_up_to_eight_mebibytes() {
        let dir = TempDir::new().expect("tempdir");
        let output_of = |mebibytes: usize| {
            let file = dir.path().join("f");
            std::fs::write(&file, "0123456\n".repeat(mebibytes * 128 * 1024)).expect("write");
            let file = file.to_string_lossy().into_owned();
            let args = ["diff", "--no-index", "/dev/null", &file].map(str::to_owned);
            let mut budget = Budget {
                git: Duration::from_secs(60),
                ..Budget::new()
            };
            git_output(&args, &mut budget).map(|out| out.len() >> 20)
        };
        assert_eq!(output_of(6), Ok(6));
        assert_eq!(output_of(9), Err(TooMuch));
    }

    #[test]
    fn a_walk_ends_with_its_budget() {
        let dir = tree_with(&["a", "s/b", "s/c"]);
        let tree = Tree::all(dir.path().to_path_buf());
        // Four entries, three files of five bytes.
        let budget = |entries, files, bytes| Budget {
            entries,
            files,
            bytes,
            ..Budget::new()
        };
        assert_eq!(visited(&tree, &mut budget(4, 3, 15)), Ok(3));
        assert_eq!(visited(&tree, &mut budget(3, 3, 15)), Err(TooMuch));
        assert_eq!(visited(&tree, &mut budget(4, 2, 15)), Err(TooMuch));
        assert_eq!(visited(&tree, &mut budget(4, 3, 14)), Err(TooMuch));
        assert_eq!(
            expand_glob(dir.path(), "*", &mut budget(1, 9, 99)),
            Err(TooMuch)
        );
    }

    #[test]
    fn a_search_passes_binary_files_cheaply() {
        let dir = TempDir::new().expect("tempdir");
        let page = usize::try_from(PAGE_BYTES).expect("fits");
        let cost = |len: usize, nul: Option<usize>, text_only| {
            let path = dir.path().join("f");
            let mut bytes = vec![b'a'; len];
            if let Some(nul) = nul {
                bytes[nul] = 0;
            }
            std::fs::write(&path, bytes).expect("write");
            let filter = Filter {
                text_only,
                ..Filter::default()
            };
            let all = Budget::new();
            let mut left = Budget::new();
            let read = left.file(&path, &filter).expect("fits");
            (read, all.files - left.files, all.bytes - left.bytes)
        };
        let whole = PAGE_BYTES + 1;
        assert_eq!(cost(page + 1, Some(9), true), (false, 0, 10));
        assert_eq!(cost(page + 1, Some(9), false), (true, 1, whole));
        assert_eq!(cost(page + 1, None, true), (true, 1, whole));
        assert_eq!(cost(page, Some(9), true), (true, 1, PAGE_BYTES));
    }

    #[test]
    fn a_walk_keeps_to_its_depth_and_names() {
        let dir = tree_with(&["a", ".h", "s/b", "s/t/c"]);
        let all = Tree::all(dir.path().to_path_buf());
        let count = |tree: Tree| visited(&tree, &mut Budget::new()).expect("fits");
        assert_eq!(count(all.clone()), 4);
        for (max_depth, want) in [(1, 2), (2, 3)] {
            assert_eq!(
                count(Tree {
                    max_depth,
                    ..all.clone()
                }),
                want
            );
        }
        assert_eq!(
            count(Tree {
                skip_hidden: true,
                ..all.clone()
            }),
            3
        );
        let only = |name: &str| vec![glob_regex(name, false).expect("regex")];
        assert_eq!(
            count(Tree {
                names: only("c"),
                ..all.clone()
            }),
            1
        );
        assert_eq!(
            count(Tree {
                skip_dirs: only("t"),
                ..all.clone()
            }),
            3
        );
        let file = Tree::all(dir.path().join("a"));
        assert_eq!(count(file.clone()), 1);
        assert_eq!(
            count(Tree {
                names: only("c"),
                ..file
            }),
            0
        );
    }

    #[cfg(unix)]
    #[test]
    fn links_to_directories_are_entered_on_request() {
        use std::os::unix::fs::symlink;
        let dir = tree_with(&["a/f", "b/g"]);
        symlink("../b", dir.path().join("a/to-b")).expect("link");
        symlink("..", dir.path().join("a/up")).expect("link");
        symlink("../b/g", dir.path().join("a/to-g")).expect("link");
        let all = Tree::all(dir.path().join("a"));
        let count = |tree: Tree| visited(&tree, &mut Budget::new()).expect("fits");
        // The links themselves are visited, which opens nothing.
        assert_eq!(count(all.clone()), 4);
        // `f`, `to-g`, and `b/g` once.
        assert_eq!(
            count(Tree {
                follow: true,
                ..all
            }),
            3
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_walk_stays_out_of_kernel_file_systems() {
        assert_eq!(
            visited(&Tree::all("/proc".into()), &mut Budget::new()),
            Ok(0)
        );
    }

    #[test]
    fn git_output_is_bounded() {
        let dir = TempDir::new().expect("tempdir");
        let git = |args: &[&str]| {
            let mut full = vec!["-C".to_owned(), dir.path().to_string_lossy().into_owned()];
            full.extend(args.iter().map(ToString::to_string));
            git_output(&full, &mut Budget::new())
        };
        git(&["init", "-q"]).expect("fits");
        let limit = usize::try_from(GIT_OUTPUT_BYTES).expect("fits");
        for (len, fits) in [(limit, true), (limit + 1, false)] {
            std::fs::write(dir.path().join("big"), vec![b'a'; len]).expect("write");
            let hash = git(&["hash-object", "-w", "big"]).expect("fits");
            let hash = String::from_utf8(hash).expect("utf-8");
            let out = git(&["cat-file", "-p", hash.trim()]);
            assert_eq!(
                out.map(|o| o.len()),
                if fits { Ok(len) } else { Err(TooMuch) }
            );
        }
        assert_eq!(git(&["cat-file", "-p", "missing"]), Ok(Vec::new()));
        let mut budget = Budget {
            git: Duration::ZERO,
            ..Budget::new()
        };
        assert_eq!(
            git_output(&["version".to_owned()], &mut budget),
            Err(TooMuch)
        );
    }
}
