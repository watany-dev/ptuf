//! What a command prints, as far as the command line tells: enough to judge
//! `rm -rf $(echo /usr)` and `ls -d /* | xargs rm -rf`, whose targets are
//! the output of another command.
//!
//! Nothing is run. A command that is not modelled prints something unknown,
//! so a caller can tell "harmless" from "not readable".

use std::cell::Cell;

use super::shell::{
    Argv, Budget, EXPANSION_BYTES, Enclosure, FIND_HEADS, PipeText, Pipeline, Redirect, RedirectOp,
    find_substitution_end, literal_output, long_flag_matches, parse_inner_code,
    short_flag_cluster_contains, skip_backquoted, unescape_backquoted, unwrap_all_prefix_wrappers,
};

/// Stands in a [`readings`] word for a name that is no absolute path, or one
/// that the command picked itself (`mktemp`, `find build -name x`).
pub(crate) const NAME: char = '\u{e000}';

/// Stands in a [`readings`] word for text that could be anything.
pub(crate) const UNKNOWN: char = '\u{e001}';

/// Encloses, in a [`readings`] word, the `DIR` of a `$(cd DIR && pwd)` that
/// climbs from the working directory. The word still holds the `..`, so a
/// caller that does not know the marker takes it for any other `..`.
pub(crate) const CLIMBED: char = '\u{e002}';

/// Commands whose [`Output`] is only `names`, respectively only `unknown`.
const PRINTS_NAMES: &str = "$(ls)";
const PRINTS_UNKNOWN: &str = "$(cat)";

/// What stands in a word for output that is not known.
pub(crate) const STAND_INS: [&str; 2] = [PRINTS_NAMES, PRINTS_UNKNOWN];

/// Substitutions within substitutions that [`readings`] follows.
const MAX_DEPTH: usize = 3;

/// Readings of one word, counted before they are split at blanks. Small, so
/// that a line of many such words stays cheap.
const MAX_READINGS: usize = 64;

/// How much longer than its arguments the output of `printf` may be.
const MAX_PRINTF_GROWTH: usize = 16;

/// Everything a command may print. The parts add up: `echo a; cat f` prints
/// known and unknown text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Output {
    /// Known text. It may hold substitutions of its own.
    pub(super) text: Vec<PipeText>,
    /// See [`NAME`].
    pub(super) names: bool,
    /// See [`UNKNOWN`].
    pub(super) unknown: bool,
}

impl Output {
    pub(super) fn unknown() -> Self {
        Self {
            unknown: true,
            ..Self::default()
        }
    }

    fn names() -> Self {
        Self {
            names: true,
            ..Self::default()
        }
    }

    pub(super) fn plain(text: String) -> Self {
        Self {
            text: vec![PipeText::plain(text)],
            ..Self::default()
        }
    }

    pub(super) fn add(&mut self, other: Self) {
        self.text.extend(other.text);
        self.names |= other.names;
        self.unknown |= other.unknown;
    }

    /// The output as text alone: what is not known is a substitution that
    /// prints the same.
    pub(super) fn into_text(self) -> Vec<PipeText> {
        let stand_ins = [(self.names, PRINTS_NAMES), (self.unknown, PRINTS_UNKNOWN)];
        let stand_ins = stand_ins.iter().filter(|(present, _)| *present);
        let stand_ins = stand_ins.map(|(_, text)| PipeText::plain((*text).to_string()));
        self.text.into_iter().chain(stand_ins).collect()
    }

    /// The output once some lines are left out: of a tree, not even its
    /// root is sure to be among the rest.
    fn narrowed(mut self) -> Self {
        let before = self.text.len();
        self.text.retain(|t| !t.tree);
        self.names |= self.text.len() < before;
        self
    }
}

/// Words `word` may stand for once its `$(…)` and `` `…` `` have run, split
/// at blanks as an unquoted substitution is. What they print that is not
/// known is a [`NAME`] or [`UNKNOWN`].
pub(crate) fn readings(word: &str) -> Vec<String> {
    if !word.contains("$(") && !word.contains('`') {
        return vec![word.to_string()];
    }
    let texts = expand(word, MAX_DEPTH);
    let mut words: Vec<String> = Vec::new();
    for word in texts.iter().flat_map(|text| text.split_ascii_whitespace()) {
        if !words.iter().any(|known| known == word) {
            words.push(word.to_string());
        }
    }
    words
}

fn expand(word: &str, depth: usize) -> Vec<String> {
    let mut out = vec![String::new()];
    for piece in pieces(word) {
        let options = match piece {
            Piece::Plain(text) => vec![text.to_string()],
            Piece::Substitution {
                body: Body::Number, ..
            } => vec![NAME.to_string()],
            Piece::Substitution {
                body: Body::Unreadable,
                ..
            } => vec![UNKNOWN.to_string()],
            Piece::Substitution {
                body: Body::Code(body),
                ..
            } => substitution_texts(&body, depth),
        };
        if out.len() * options.len() > MAX_READINGS {
            return vec![UNKNOWN.to_string()];
        }
        out = out
            .iter()
            .flat_map(|before| options.iter().map(move |o| format!("{before}{o}")))
            .collect();
    }
    out
}

/// What a substitution puts in its place, in every possible reading.
fn substitution_texts(body: &str, depth: usize) -> Vec<String> {
    let Some(depth) = depth.checked_sub(1) else {
        return vec![UNKNOWN.to_string()];
    };
    let expansion = Cell::new(EXPANSION_BYTES);
    let code = parse_inner_code(body, Budget::new(&expansion));
    // Further in, another substitution may have moved first.
    if depth + 1 == MAX_DEPTH
        && let Some(dir) = entered_and_printed(&code.segments)
    {
        let mut dirs = expand(dir, depth);
        if dirs.iter().all(|dir| climbs(dir)) {
            for dir in &mut dirs {
                *dir = format!("{CLIMBED}{dir}{CLIMBED}");
            }
            return dirs;
        }
    }
    let output = script_output(&code.segments, depth);
    let mut out = Vec::new();
    if !output.text.is_empty() {
        // A command that is read in two ways may print the same in both.
        let mut texts: Vec<&str> = output.text.iter().map(|t| t.text.as_str()).collect();
        texts.dedup();
        out.extend(expand(&texts.join("\n"), depth));
    }
    out.extend(output.names.then(|| NAME.to_string()));
    out.extend(output.unknown.then(|| UNKNOWN.to_string()));
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// `DIR`, if the code is `cd DIR && pwd` and nothing else.
fn entered_and_printed(segments: &[Pipeline]) -> Option<&str> {
    let [cd, pwd] = segments else { return None };
    let ([cd], [pwd]) = (cd.commands.as_slice(), pwd.commands.as_slice()) else {
        return None;
    };
    let is_option = |arg: &str| ["-P", "-L", "--"].contains(&arg);
    let mut operands = cd.args.iter().filter(|arg| !is_option(arg));
    let dir = operands.next()?;
    let only = operands.next().is_none() && pwd.args.iter().all(|arg| is_option(arg));
    (cd.head == "cd" && pwd.head == "pwd" && only).then_some(dir)
}

/// Whether `dir` is `..`, with more of them or plain names behind it. Starting
/// with a dot also keeps `CDPATH` out of it.
fn climbs(dir: &str) -> bool {
    let plain = |c: char| c.is_alphanumeric() || "._-/".contains(c);
    let names = dir.trim_start_matches(['.', '/']);
    let dots = &dir[..dir.len() - names.len()];
    dir.chars().all(plain)
        && !dots.starts_with('/')
        && dots.split('/').any(|part| part == "..")
        && dots.split('/').all(|part| ["", ".", ".."].contains(&part))
        && (names.is_empty() || dots.ends_with('/'))
        && !names.contains("..")
}

/// Commands that print nothing, or nothing that a script around them uses.
const SILENT: &[&str] = &[
    "", ":", "[", "[[", "cd", "export", "false", "mkdir", "set", "test", "true",
];

pub(super) fn is_silent(argv: &Argv) -> bool {
    SILENT.contains(&&*argv.head_basename())
}

/// What shell code prints. Substitutions in it are followed `depth` deep.
pub(super) fn script_output(segments: &[Pipeline], depth: usize) -> Output {
    let mut out = Output::default();
    let mut moved_to: Option<String> = None;
    for pipe in segments {
        let last = pipe.commands.last().map(unwrap_all_prefix_wrappers);
        if let (Some(last), [_]) = (&last, pipe.commands.as_slice()) {
            if last.head == "cd" {
                moved_to = Some(join_dir(moved_to, last.positional().last().unwrap_or("~")));
            }
            // `$(cd DIR && pwd)` is a common way to make DIR absolute.
            if last.head_basename() == "pwd"
                && let Some(dir) = &moved_to
            {
                out.add(Output::plain(dir.clone()));
                continue;
            }
        }
        if last.is_some_and(|c| is_silent(&c)) {
            continue;
        }
        out.add(pipeline_output(&pipe.commands, &pipe.redirects, depth));
    }
    out
}

/// Where `cd to` leads from `from`. A `-` names a directory that is not known.
fn join_dir(from: Option<String>, to: &str) -> String {
    match from {
        _ if to == "-" => PRINTS_UNKNOWN.to_string(),
        Some(from) if !to.starts_with(['/', '~', '$', '`']) => format!("{from}/{to}"),
        _ => to.to_string(),
    }
}

/// What `stages`, the first commands of a pipeline with these `redirects`,
/// print.
pub(super) fn pipeline_output(stages: &[Argv], redirects: &[Redirect], depth: usize) -> Output {
    // Which command a heredoc belongs to is not recorded.
    let mut stdin = Output::default();
    for redirect in redirects {
        if redirect.op == RedirectOp::Heredoc {
            stdin.add(Output::plain(redirect.target.clone()));
        }
    }
    if stdin.text.is_empty() {
        stdin = Output::unknown();
    }
    stages.iter().fold(stdin, |stdin, stage| {
        stage_output(&unwrap_all_prefix_wrappers(stage), stdin, depth)
    })
}

/// What `argv`, a command without its prefix wrappers, prints.
pub(super) fn stage_output(argv: &Argv, stdin: Output, depth: usize) -> Output {
    let has = |short: char, long: &str| {
        let matches = |a: &str| short_flag_cluster_contains(a, short) || long_flag_matches(a, long);
        argv.flags().any(matches)
    };
    // Option values (`-n 5`) are the only operands that are numbers.
    let only_stdin = || argv.positional().all(|a| a.parse::<u64>().is_ok());
    let head = &*argv.head_basename();
    match head {
        "echo" => Output {
            text: literal_output(argv, &[]),
            ..Output::default()
        },
        "printf" => printf_text(argv).map_or_else(Output::unknown, Output::plain),
        "tee" => stdin,
        "cat" if argv.positional().next().is_none() => stdin,
        "sort" | "uniq" | "tac" if only_stdin() => stdin,
        // These cut inside a line.
        "head" | "tail" if has('c', "bytes") => Output::unknown(),
        "head" if only_stdin() => {
            // The root of a tree comes first.
            let mut out = stdin;
            out.names |= out.text.iter().any(|t| t.tree);
            for text in &mut out.text {
                text.tree = false;
            }
            out
        },
        "tail" if only_stdin() => stdin.narrowed(),
        "grep" | "egrep" | "fgrep" | "rg" if argv.flags().any(lists_files) => Output::names(),
        "grep" | "egrep" | "fgrep" if prints_lines_of_stdin(argv) => stdin.narrowed(),
        "ls" => listed(argv, has('d', "directory")),
        "realpath" if argv.flags().any(|a| a.starts_with("--relative")) => Output::names(),
        "realpath" => operand_output(argv),
        "readlink" if has('f', "canonicalize") || has('e', "") || has('m', "") => {
            operand_output(argv)
        },
        "dirname" => parents(argv, depth),
        "pwd" => Output::plain("$PWD".to_string()),
        "basename" | "mktemp" => Output::names(),
        "date" | "hostname" | "id" | "nproc" | "seq" | "uname" | "whoami"
            if !argv.args.iter().any(|a| a.contains('/')) =>
        {
            Output::names()
        },
        "git" if argv.args.iter().any(|a| a == "--show-toplevel") => {
            Output::plain("$PWD".to_string())
        },
        "git" if prints_repository_names(&argv.args) => Output::names(),
        _ if FIND_HEADS.contains(&head) => {
            let text = literal_output(argv, &[]);
            let only_paths = prints_only_paths(&argv.args);
            Output {
                names: text.is_empty() && only_paths,
                unknown: text.is_empty() && !only_paths,
                text,
            }
        },
        _ => match super::fd::search(argv) {
            Some(search) if search.commands.is_empty() => {
                let text = literal_output(argv, &[]);
                Output {
                    names: text.is_empty(),
                    text,
                    ..Output::default()
                }
            },
            _ => Output::unknown(),
        },
    }
}

/// Whether a `find` with these arguments prints nothing but what it found.
fn prints_only_paths(args: &[String]) -> bool {
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if word.starts_with("-exec") || word.starts_with("-ok") {
            return false;
        }
        if word == "-printf" {
            let mut format = words.next().cloned().unwrap_or_default();
            for part in ["%h/%f", "%p", "%P", "%h", "%f", "\\n", "\\0"] {
                format = format.replace(part, "");
            }
            if !format.trim().is_empty() {
                return false;
            }
        }
    }
    true
}

/// `printf FORMAT WORD…` with the words put in, unless the format holds
/// something other than text, `\n`, `\t`, `\0` and the plain conversions.
fn printf_text(argv: &Argv) -> Option<String> {
    let mut operands = argv.args.iter().skip_while(|a| *a == "--").peekable();
    let format = operands.next()?;
    // `\057` is an octal escape, not a NUL before text.
    let octal = |rest: &str| rest.starts_with(|c: char| c.is_ascii_digit());
    if format.split("\\0").skip(1).any(octal) {
        return None;
    }
    let mut format = format
        .replace("\\n", "\n")
        .replace("\\0", "\n")
        .replace("\\t", "\t");
    for conversion in ["%b", "%d", "%q"] {
        format = format.replace(conversion, "%s");
    }
    let parts: Vec<&str> = format.split("%s").collect();
    if parts.iter().any(|p| p.contains(['%', '\\'])) {
        return None;
    }
    let given: usize = argv.args.iter().map(String::len).sum();
    let mut out = String::new();
    loop {
        out.push_str(parts[0]);
        for after in &parts[1..] {
            out.push_str(
                &operands
                    .next()
                    .map_or("", String::as_str)
                    .replace("\\n", "\n"),
            );
            out.push_str(after);
        }
        if parts.len() == 1 || operands.peek().is_none() {
            return Some(out);
        }
        if out.len() > given * MAX_PRINTF_GROWTH {
            return None;
        }
    }
}

/// Whether `flag` makes `grep` print the names of files. What follows an `e`
/// or `f` is a value.
fn lists_files(flag: &str) -> bool {
    flag == "--files-with-matches"
        || (short_flag_cluster_contains(flag, 'l') && !flag.contains(['e', 'f']))
}

/// Whether this `grep` prints lines of its stdin: whole ones, and with no
/// file operand. An attached pattern (`-ex`) leaves the one operand unclear.
fn prints_lines_of_stdin(argv: &Argv) -> bool {
    let partial = |a: &str| {
        short_flag_cluster_contains(a, 'o')
            || long_flag_matches(a, "only-matching")
            || a.starts_with("--regexp=")
            || a.starts_with("--file=")
            || (!a.starts_with("--") && a.find(['e', 'f']).is_some_and(|i| i + 1 < a.len()))
    };
    let operands = argv.positional().filter(|a| a.parse::<u64>().is_err());
    !argv.flags().any(partial) && operands.count() <= 1
}

/// `ls` prints operands as they are with `-d`, and the files a glob matches.
/// What it lists in a directory are bare names.
fn listed(argv: &Argv, directories: bool) -> Output {
    let printed: Vec<&str> = argv
        .positional()
        .filter(|a| directories || a.contains(['*', '?', '[']))
        .collect();
    if printed.is_empty() {
        return Output::names();
    }
    Output::plain(printed.join("\n"))
}

fn operand_output(argv: &Argv) -> Output {
    let operands: Vec<&str> = argv.positional().collect();
    if operands.is_empty() {
        return Output::unknown();
    }
    Output::plain(operands.join("\n"))
}

/// `dirname`, with the substitutions in its operands followed first.
fn parents(argv: &Argv, depth: usize) -> Output {
    let mut out = Output::default();
    let operands: Vec<&str> = argv.positional().collect();
    for path in operands.iter().flat_map(|a| expand(a, depth)) {
        let path = path.trim_end_matches('/');
        // `$(cd .. && pwd)` prints an absolute path, so its parent is not `.`.
        let above = format!("{path}/..");
        let name = path.rsplit('/').next().unwrap_or(path);
        // `$(cd .. && pwd)x` is next to the directory above, `..x` is a name.
        let beside = name.starts_with("..") && !operands.iter().any(|o| o.ends_with(name));
        let two_up = format!("{}../..", path.strip_suffix(name).unwrap_or_default());
        let parent = match path.rsplit_once('/') {
            _ if matches!(name, "." | "..") => above.as_str(),
            _ if beside => two_up.as_str(),
            Some((parent, _)) => parent.trim_end_matches('/'),
            None if path.contains(UNKNOWN) => PRINTS_UNKNOWN,
            None if ["$PWD", "${PWD}"].contains(&path) => "..",
            // `dirname "$0"` is where the script lives.
            None if path.starts_with('$') && !["$0", "$BASH_SOURCE"].contains(&path) => {
                PRINTS_UNKNOWN
            },
            None if path.is_empty() => path,
            None => ".",
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        let parent = parent
            .replace(NAME, PRINTS_NAMES)
            .replace(UNKNOWN, PRINTS_UNKNOWN);
        out.add(Output::plain(parent));
    }
    out
}

/// Whether git prints paths inside the repository or the repository itself.
fn prints_repository_names(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some("ls-files" | "rev-parse") => true,
        Some("diff" | "diff-tree" | "grep" | "show") => args
            .iter()
            .any(|a| ["--name-only", "-l", "--files-with-matches"].contains(&a.as_str())),
        _ => false,
    }
}

enum Piece<'a> {
    Plain(&'a str),
    Substitution { raw: &'a str, body: Body },
}

enum Body {
    Code(String),
    /// `$((1 + 2))`
    Number,
    Unreadable,
}

/// What `$(…)` runs, from its start at `start`, and the index past it. One that
/// cannot be read takes the rest of the word.
fn dollar_body(bytes: &[u8], start: usize) -> (usize, Body) {
    let Some(end) = find_substitution_end(bytes, start, Enclosure::Parens) else {
        return (bytes.len(), Body::Unreadable);
    };
    let mut bodies = Vec::new();
    end.push_body(bytes, start, &mut bodies);
    let body = match (end.is_arithmetic, bodies.len()) {
        (true, _) => Body::Number,
        (false, 0 | 1) => Body::Code(bodies.pop().unwrap_or_default()),
        _ => Body::Unreadable,
    };
    (end.close + 1, body)
}

/// Cut a parsed word at its `$(…)` and `` `…` ``.
fn pieces(word: &str) -> Vec<Piece<'_>> {
    let bytes = word.as_bytes();
    let mut out = Vec::new();
    let mut plain_from = 0;
    let mut i = 0;
    while i < bytes.len() {
        let (end, body) = if bytes[i..].starts_with(b"$(") {
            dollar_body(bytes, i + 2)
        } else if bytes[i] == b'`' {
            let end = skip_backquoted(bytes, i + 1);
            let close = end.map_or(bytes.len(), |end| end - 1);
            let body = unescape_backquoted(&bytes[i + 1..close], false);
            (end.unwrap_or(bytes.len()), Body::Code(body))
        } else {
            i += 1;
            continue;
        };
        out.push(Piece::Plain(&word[plain_from..i]));
        out.push(Piece::Substitution {
            raw: &word[i..end],
            body,
        });
        i = end;
        plain_from = end;
    }
    out.push(Piece::Plain(&word[plain_from..]));
    out.retain(|piece| !matches!(piece, Piece::Plain("")));
    out
}

/// Split output into words the way `xargs` does, except that a substitution
/// whose text is still in it stays in one piece.
pub(super) fn split_words(text: &str, quoting: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    for piece in pieces(text) {
        match piece {
            Piece::Substitution { raw, .. } => word.push_str(raw),
            Piece::Plain(plain) => {
                for part in plain.split_inclusive(|c: char| c.is_ascii_whitespace()) {
                    word.push_str(&part.trim_ascii_end().replace(quoting, ""));
                    if part.ends_with(|c: char| c.is_ascii_whitespace()) && !word.is_empty() {
                        out.push(std::mem::take(&mut word));
                    }
                }
            },
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`readings`] with the markers spelled `N`, `U` and `C`.
    fn read(word: &str) -> Vec<String> {
        let words = readings(word).into_iter();
        words
            .map(|w| {
                w.replace(NAME, "N")
                    .replace(UNKNOWN, "U")
                    .replace(CLIMBED, "C")
            })
            .collect()
    }

    #[test]
    fn a_directory_above_the_working_directory_is_marked() {
        for (word, expected) in [
            ("$(cd .. && pwd)", &["C..C"][..]),
            ("$(cd ../.. ; pwd)/b", &["C../..C/b"]),
            ("`cd ./../a_b/c-1.2 && pwd`/b", &["C./../a_b/c-1.2C/b"]),
            ("$(cd -P -- ../ && pwd -P)/b", &["C../C/b"]),
            ("$(cd $(dirname $0)/.. && pwd)/b", &["C./..C/b"]),
            ("$(cd .. 2>/dev/null && pwd)", &["C..C"]),
        ] {
            assert_eq!(read(word), expected, "{word}");
        }
        for word in [
            "$(cd . && pwd)",
            "$(cd a && pwd)",
            "$(cd a/.. && pwd)",
            "$(cd /a/.. && pwd)",
            "$(cd /.. && pwd)",
            "$(cd ~/.. && pwd)",
            "$(cd ../a/.. && pwd)",
            "$(cd ... && pwd)",
            "$(cd ..a && pwd)",
            "$(cd ../...a && pwd)",
            "$(cd ../.a && pwd)",
            "$(cd $D/.. && pwd)",
            "$(cd ../$D && pwd)",
            "$(cd ../* && pwd)",
            "$(cd '../a b' && pwd)",
            "$(cd .. .. && pwd)",
            "$(cd -e .. && pwd)",
            "$(cd .. && pwd x)",
            "$(cd .. && cd .. && pwd)",
            "$(cd /a; cd ..; pwd)",
            "$(pushd /a; cd ..; pwd)",
            "$(source x; cd ..; pwd)",
            "$(cd .. && pwd; echo a)",
            "$(cd .. | pwd)",
            "$(env -C /a cd .. && pwd)",
            "$(ls .. && pwd)",
            "$(cd .. && ls)",
            "$(cd /a; echo $(cd .. && pwd))",
            "$(dirname $(cd .. && pwd))",
            "$(realpath ..)",
        ] {
            let words = read(word);
            assert!(words.iter().all(|w| !w.contains('C')), "{word}: {words:?}");
        }
    }

    #[test]
    fn known_output_is_put_into_the_word() {
        for (word, expected) in [
            ("a b", &["a b"][..]),
            ("$(echo a)", &["a"]),
            ("x$(echo a b)y", &["xa", "by"]),
            ("`echo a`/`echo b`", &["a/b"]),
            ("`echo a", &["a"]),
            ("$(true)x", &["x"]),
            ("$(echo a; echo b)", &["a", "b"]),
            ("$(printf '%s\\n' a b)", &["a", "b"]),
            ("$(printf -- '/%s' a b)", &["/a/b"]),
            ("$(printf 'x%sy%s' a)", &["xay"]),
            ("$(printf a)", &["a"]),
            ("$(cat <<E\na\nE\n)", &["a"]),
            ("$(echo a | tee f | cat)", &["a"]),
            ("$(echo a | sort -k 2 | uniq | tac)", &["a"]),
            ("$(echo a | grep -v b | tail -n 3 | head -1)", &["a"]),
            ("$(echo a | grep -e b)", &["a"]),
            ("$(sudo echo a | grep -A 3 b)", &["a"]),
            ("$(ls -d a b)", &["a", "b"]),
            ("$(ls --directory a)", &["a"]),
            ("$(ls a/* b)", &["a/*"]),
            ("$(realpath -m a b)", &["a", "b"]),
            ("$(readlink -f a)", &["a"]),
            ("$(readlink -e a)", &["a"]),
            ("$(readlink -m a)", &["a"]),
            ("$(dirname /a/b/)", &["/a"]),
            ("$(dirname /a)", &["/"]),
            ("$(dirname /)", &["/"]),
            ("$(dirname a)", &["."]),
            ("$(dirname $(echo /a/b))", &["/a"]),
            ("$(cd a && pwd)", &["a"]),
            ("$(cd a; cd b; pwd)", &["a/b"]),
            ("$(cd a; cd /b; pwd)", &["/b"]),
            ("$(cd && pwd)", &["~"]),
            ("$(pwd)", &["$PWD"]),
            ("$(pwd; cd a)", &["$PWD"]),
            ("$(git rev-parse --show-toplevel)", &["$PWD"]),
            ("$(dirname $PWD)", &[".."]),
            ("$(dirname ${PWD})", &[".."]),
            ("$(dirname $(pwd))", &[".."]),
            ("$(dirname $(cd .. && pwd))", &["../.."]),
            ("$(dirname $(cd .. && pwd)-old)", &["../.."]),
            ("$(dirname $(cd ./.. && pwd)-old)", &["./../.."]),
            ("$(dirname $(cd a/.. && pwd)-old)", &["a/../.."]),
            ("$(dirname ..old)", &["."]),
            ("$(dirname a/..old)", &["a"]),
            ("$(dirname $(realpath ..))/b", &["../../b"]),
            ("$(dirname $(realpath .))", &["./.."]),
            ("$(dirname $(cd a/.. && pwd))", &["a/../.."]),
            ("$(dirname $(cd a && pwd))", &["."]),
            ("$(dirname $0)", &["."]),
            ("$((echo a); true)", &["a"]),
            ("$((echo a) )", &["a"]),
            ("$(printf '/%b' a)", &["/a"]),
            ("$(printf '%s/%s\\n' a b c d)", &["a/b", "c/d"]),
            ("$(printf '%s' 'a\\nb')", &["a", "b"]),
            ("$(find a b)", &["a", "b"]),
            ("$(find a | sort)", &["a"]),
            ("$(echo $(echo a))", &["a"]),
        ] {
            assert_eq!(read(word), expected, "{word}");
        }
    }

    #[test]
    fn output_of_names_cannot_be_an_absolute_path() {
        for (word, expected) in [
            ("$(ls)", &["N"][..]),
            ("$(ls a)", &["N"]),
            ("`ls`", &["N"]),
            ("$(mktemp -d)/x", &["N/x"]),
            ("$(basename /a)", &["N"]),
            ("$(date +%F)", &["N"]),
            ("$((1 + 2))", &["N"]),
            ("$(find a -name b)", &["N"]),
            ("$(find a | tail -3)", &["N"]),
            ("$(find a | grep b)", &["N"]),
            ("$(find a | head -3)", &["a", "N"]),
            ("$(find a | head -3 | tail -1)", &["a", "N"]),
            ("$(grep -rl a b)", &["N"]),
            ("$(rg --files-with-matches a)", &["N"]),
            ("$(git ls-files -o)", &["N"]),
            ("$(git rev-parse --show-prefix)", &["N"]),
            ("$((1 + (2)))", &["N"]),
            ("$(realpath --relative-to / a)", &["N"]),
            ("$(find a -name b -printf '%h/%f\\n')", &["N"]),
            ("$(git diff --name-only)", &["N"]),
            ("$(git grep -l a)", &["N"]),
            ("$(dirname $(ls))", &["."]),
            ("$(dirname $(ls)/a)", &["N"]),
        ] {
            assert_eq!(read(word), expected, "{word}");
        }
    }

    #[test]
    fn everything_else_is_unknown() {
        for (word, expected) in [
            ("$(./gen)", &["U"][..]),
            ("$(cat)", &["U"]),
            ("$(cat f)", &["U"]),
            ("x$(echo a", &["xU"]),
            ("$(cat <<E)", &["U"]),
            ("$(echo a; ./gen)", &["a", "U"]),
            ("$(echo a | sort f)", &["U"]),
            ("$(echo a | head -1 f)", &["U"]),
            ("$(echo a | tail f)", &["U"]),
            ("$(echo a | sed s/a/b/)", &["U"]),
            ("$(echo a | grep a f)", &["U"]),
            ("$(echo a | grep -ea f)", &["U"]),
            ("$(echo a | grep --regexp=a f)", &["U"]),
            ("$(echo a | grep --file=a f)", &["U"]),
            ("$(echo a | grep -o a)", &["U"]),
            ("$(echo a | grep --only-matching a)", &["U"]),
            ("$(echo a | grep -el f)", &["U"]),
            ("$(readlink a)", &["U"]),
            ("$(realpath)", &["U"]),
            ("$(echo a | cat f)", &["U"]),
            ("$(printf '\\057a')", &["U"]),
            ("$(printf '%c' a)", &["U"]),
            ("$(printf)", &["U"]),
            ("$(echo a | head -c 3)", &["U"]),
            ("$(echo a | tail --bytes=3)", &["U"]),
            ("$(cd - && pwd)", &["U"]),
            ("$(dirname $X)", &["U"]),
            ("$(find a -name b -printf 'c\\n')", &["U"]),
            ("$(find a -name b -ok cat {} +)", &["U"]),
            ("$(dirname $(./gen))", &["U"]),
            ("$(dirname $(./gen)/a)", &["U"]),
            ("$(date +/usr)", &["U"]),
            ("$(git log)", &["U"]),
            ("$(git diff)", &["U"]),
            ("$(git)", &["U"]),
            ("$(find a -name b -exec cat {} +)", &["U"]),
            ("$(echo $(echo $(echo $(echo a))))", &["U", "a"]),
        ] {
            assert_eq!(read(word), expected, "{word}");
        }
    }

    #[test]
    fn output_that_would_grow_too_much_is_unknown() {
        assert_eq!(read(&"$(echo a; ls)".repeat(6)).len(), 64);
        assert_eq!(read(&"$(echo a; ls)".repeat(7)), ["U"]);
        assert_eq!(read(&"$(echo a)".repeat(20)), ["a".repeat(20)]);
        // 17 of 18 times: 17 * 304 = 16 * (305 + 18).
        for (len, fits) in [(303, true), (304, false)] {
            let (format, words) = ("b".repeat(len), " a".repeat(18));
            let words = read(&format!("$(printf '{format}%s'{words})"));
            assert_eq!(words != ["U"], fits, "{len}");
        }
    }

    #[test]
    fn substitutions_stay_whole_when_text_is_split() {
        let quoting = &['\\', '\'', '"'];
        for (text, expected) in [
            (" a  'b'\nc ", &["a", "b", "c"][..]),
            ("x$(cat 'a b')y z", &["x$(cat 'a b')y", "z"]),
            ("`cat f` z", &["`cat f`", "z"]),
            ("", &[]),
        ] {
            assert_eq!(split_words(text, quoting), expected, "{text}");
        }
        assert_eq!(split_words("'a'", &[]), ["'a'"]);
    }
}
