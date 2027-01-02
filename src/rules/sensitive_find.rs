//! Which credentials files a `find` or `fd` names.
//!
//! `find . -name .env -exec cat {} \;` reads a secret although `cat` gets
//! no name. The secrets are taken from the start paths and the tests, and
//! the expression is evaluated for each: `! -name .env -exec …` and
//! `-name .env -prune -o -exec …` name one to leave it out. The disk is
//! never read, and a tree that merely may hold a secret (`find . -type f`)
//! names none.

use std::collections::HashMap;

use crate::facts::carrier::{fd_exec_option, fd_value_option};
use crate::facts::shell::{Argv, FindPrimary, FindValue, find_actions, split_find_args};
use crate::self_paths::wildcard_matches;

use super::patterns::matches_sensitive_path;
use super::secret_args::is_secret_file;
use super::sensitive_glob::{Opened, secrets_opened_by};

/// Entries times words of an expression evaluated in one `find`. Beyond
/// that, every action counts as reached.
const MAX_STEPS: usize = 1 << 18;

/// Start paths times names tried together.
const MAX_PAIRS: usize = 1 << 10;

/// Steps for turning one regular expression into globs.
const MAX_GLOBS: usize = 64;

pub(super) const FD_HEADS: &[&str] = &["fd", "fdfind"];

const NAME_TESTS: &[&str] = &["-name", "-iname"];
const PATH_TESTS: &[&str] = &["-path", "-ipath", "-wholename", "-iwholename"];
const REGEX_TESTS: &[&str] = &["-regex", "-iregex"];

/// What a search does with a secret it names.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Found {
    /// The secret whose name is printed.
    pub(super) printed: Option<String>,
    /// The commands run on a secret, with its name filled in.
    pub(super) runs: Vec<Vec<String>>,
}

/// A secret the expression may be evaluated for.
struct Entry {
    path: String,
    /// The file name, if it is certain.
    name: Option<String>,
    /// The operand that names it, for which its test holds.
    named_by: String,
}

/// The better of two names for a secret: rules make exceptions for
/// `.env.example`.
pub(super) fn prefer(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(a), Some(b)) if !is_secret_file(&a) && is_secret_file(&b) => Some(b),
        (a, b) => a.or(b),
    }
}

/// A secret that `word`, a path or a glob, names.
pub(super) fn secret_named(word: &str) -> Option<String> {
    entries_named(word, word)
        .into_iter()
        .map(|entry| Some(entry.path))
        .fold(None, prefer)
}

/// The secret files with a fixed name that lie right in `dir` (`~/.kube`).
fn files_inside(dir: &str) -> impl Iterator<Item = String> {
    let opened = secrets_opened_by(&format!("{dir}/*"));
    opened.into_iter().filter_map(|opened| match opened {
        Opened::File(path) => Some(path),
        Opened::Dir(_) | Opened::Like(_) => None,
    })
}

/// A secret that `path` names, or that lies right in it.
pub(super) fn secret_inside(path: &str) -> Option<String> {
    secret_named(path).or_else(|| files_inside(path).next())
}

fn file_name(path: &str) -> Option<String> {
    path.rsplit('/').next().map(str::to_owned)
}

fn entries_named(word: &str, named_by: &str) -> Vec<Entry> {
    let entry = |path: String, name| Entry {
        path,
        name,
        named_by: named_by.to_owned(),
    };
    if !word.contains(['*', '?', '[']) {
        return matches_sensitive_path(word)
            .then(|| entry(word.to_owned(), file_name(word)))
            .into_iter()
            .collect();
    }
    let mut entries: Vec<Entry> = secrets_opened_by(word)
        .into_iter()
        .map(|opened| match opened {
            Opened::File(path) => {
                let name = file_name(&path);
                entry(path, name)
            },
            Opened::Dir(path) => entry(format!("{path}/"), None),
            Opened::Like(path) => entry(path, None),
        })
        .collect();
    if entries.is_empty() && matches_sensitive_path(word) {
        entries.push(entry(word.to_owned(), None));
    }
    // `.e*` takes `.env.prod` as well, which has no fixed name.
    let last = word.rsplit('/').next().unwrap_or(word);
    if !entries.is_empty() && wildcard_matches(&last.to_lowercase(), ".env.\u{1}") {
        entries.push(entry(".env.x".to_owned(), None));
    }
    entries
}

/// Unlike a shell glob, a `find` pattern takes a leading dot for `*`.
fn entries_of_name(pattern: &str) -> Vec<Entry> {
    let mut entries = entries_named(pattern, pattern);
    let spelled = pattern.chars().filter(char::is_ascii_alphabetic).count();
    if entries.is_empty() && spelled >= 3 && wildcard_matches(&pattern.to_lowercase(), ".env") {
        entries.push(Entry {
            path: ".env".to_owned(),
            name: Some(".env".to_owned()),
            named_by: pattern.to_owned(),
        });
    }
    entries
}

/// A regular expression as the globs it amounts to, one for each way
/// through its groups: `.*\.\(pem\|key\)` is `*.pem` and `*.key`. One with
/// too many of them counts as naming a secret.
fn regex_as_globs(regex: &str) -> Vec<String> {
    let plain = regex
        .replace(r"\.", "\u{1}")
        .replace(".*", "*")
        .replace(".+", "*")
        .replace('.', "?")
        .replace('\u{1}', ".")
        .replace(['\\', '^', '$'], "");
    let mut globs = Vec::new();
    let mut unread = vec![plain];
    for _ in 0..MAX_GLOBS {
        let Some(glob) = unread.pop() else {
            return globs;
        };
        // The first group that holds no other.
        let group = glob.split_once(')').and_then(|(start, after)| {
            let (before, branches) = start.rsplit_once('(')?;
            Some((before, branches, after))
        });
        let Some((before, branches, after)) = group else {
            globs.extend(glob.split('|').map(str::to_owned));
            continue;
        };
        let rest = after.trim_start_matches(['?', '*', '+']);
        let may_be_absent = after.starts_with(['?', '*']).then_some("");
        let branches = branches.trim_start_matches("?:").split('|');
        unread.extend(
            branches
                .chain(may_be_absent)
                .map(|branch| format!("{before}{branch}{rest}")),
        );
    }
    vec![".env".to_owned()]
}

/// A secret that a regular expression names.
pub(super) fn secret_matched(regex: &str) -> Option<String> {
    regex_as_globs(regex)
        .iter()
        .map(|glob| secret_named(glob))
        .fold(secret_named(regex.trim_matches(['^', '$'])), prefer)
}

/// Every secret that the start paths and tests of a `find` name.
fn entries(starts: &[&str], expression: &[String]) -> Vec<Entry> {
    let operands = |tests: &'static [&str]| {
        expression
            .windows(2)
            .filter(|pair| tests.contains(&pair[0].as_str()))
            .map(|pair| pair[1].as_str())
    };
    let mut entries: Vec<Entry> = starts
        .iter()
        .filter_map(|start| secret_named(start))
        .map(|path| Entry {
            path,
            name: None,
            named_by: String::new(),
        })
        .collect();
    for start in starts {
        // `find ~/.kube -type f`
        entries.extend(files_inside(start).map(|path| Entry {
            name: file_name(&path),
            path,
            named_by: String::new(),
        }));
    }
    let mut dirs: Vec<&str> = starts.to_vec();
    for path in operands(PATH_TESTS) {
        entries.extend(entries_named(path, path));
        dirs.push(path.trim_end_matches(['*', '/']));
    }
    for regex in operands(REGEX_TESTS) {
        for glob in regex_as_globs(regex) {
            entries.extend(entries_named(&glob, regex));
        }
    }
    let mut names = Vec::new();
    for name in operands(NAME_TESTS) {
        let secrets = entries_of_name(name);
        if secrets.is_empty() {
            names.push(name);
        }
        entries.extend(secrets);
    }
    dirs.sort_unstable();
    dirs.dedup();
    names.sort_unstable();
    names.dedup();
    // `find ~/.kube -name config`
    let mut pairs = dirs
        .iter()
        .flat_map(|dir| names.iter().map(move |name| (dir, name)));
    for (dir, name) in pairs.by_ref().take(MAX_PAIRS) {
        entries.extend(entries_named(&format!("{dir}/{name}"), name));
    }
    if pairs.next().is_some() {
        entries.push(Entry {
            path: ".env".to_owned(),
            name: None,
            named_by: String::new(),
        });
    }
    entries
}

/// The text after the last wildcard.
fn literal_end(pattern: &str) -> &str {
    pattern.rsplit(['*', '?', ']']).next().unwrap_or(pattern)
}

impl Entry {
    /// Whether the test may hold for this entry.
    fn value(&self, test: &str, operand: Option<&str>) -> FindValue {
        let Some(operand) = operand else {
            return if test == "-false" {
                FindValue::FALSE
            } else {
                FindValue::EITHER
            };
        };
        let is_name = NAME_TESTS.contains(&test);
        let is_path = PATH_TESTS.contains(&test);
        if operand == self.named_by && (is_name || is_path || REGEX_TESTS.contains(&test)) {
            return FindValue::TRUE;
        }
        let fold = |text: &str| {
            if test.starts_with("-i") {
                text.to_lowercase()
            } else {
                text.to_owned()
            }
        };
        if is_path {
            // Where the entry lies is not known, so only a pattern for the
            // end of its path is certain to fit.
            let is_certain = self.name.is_some() || self.path.ends_with('/');
            let path = fold(&format!("/{}", self.path));
            return if is_certain
                && operand.starts_with('*')
                && wildcard_matches(&fold(operand), &path)
            {
                FindValue::TRUE
            } else {
                FindValue::EITHER
            };
        }
        if !is_name {
            return FindValue::EITHER;
        }
        if let Some(name) = &self.name {
            return if wildcard_matches(&fold(operand), &fold(name)) {
                FindValue::TRUE
            } else {
                FindValue::FALSE
            };
        }
        if self.named_by.is_empty() || self.named_by.contains('/') {
            return FindValue::EITHER;
        }
        // If a full name is a secret, it has an entry of its own.
        if !operand.contains(['*', '?', '[']) {
            return FindValue::FALSE;
        }
        let ends = [&self.named_by, operand].map(|p| literal_end(p).to_lowercase());
        let fits = ends[0].ends_with(&ends[1]) || ends[1].ends_with(&ends[0]);
        if fits {
            FindValue::EITHER
        } else {
            FindValue::FALSE
        }
    }
}

/// The secrets `argv`, a `find`, names and does something with.
pub(super) fn secrets_found(argv: &Argv) -> Found {
    let (mut starts, expression) = split_find_args(&argv.args);
    if starts.is_empty() {
        starts.push(".");
    }
    let mut entries = entries(&starts, expression);
    let mut is_too_long = false;
    if !(..=MAX_STEPS).contains(&entries.len().saturating_mul(expression.len())) {
        is_too_long = true;
        entries.sort_by_key(|entry| !is_secret_file(&entry.path));
        entries.truncate(1);
    }
    let mut printed = None;
    let mut order = Vec::new();
    let mut reached: HashMap<Vec<&str>, Option<String>> = HashMap::new();
    for entry in &entries {
        let actions = find_actions(argv, |test, operand, _: FindPrimary| {
            if is_too_long {
                FindValue::EITHER
            } else {
                entry.value(test, operand)
            }
        });
        for action in actions {
            let path = Some(entry.path.clone());
            match action[0] {
                "-print" | "-print0" | "-printf" | "-ls" => printed = prefer(printed, path),
                _ => {
                    let best = reached.entry(action.clone()).or_insert_with(|| {
                        order.push(action);
                        None
                    });
                    *best = prefer(best.take(), path);
                },
            }
        }
    }
    let mut runs = Vec::new();
    for action in order {
        let (Some(Some(path)), [_, command @ ..]) = (reached.get(&action), action.as_slice())
        else {
            continue;
        };
        if matches!(command.first(), Some(&("echo" | "ls" | "printf"))) {
            printed = prefer(printed, Some(path.clone()));
        }
        if command.iter().any(|word| word.contains("{}")) {
            let filled = command.iter().map(|word| word.replace("{}", path));
            runs.push(filled.collect());
        }
    }
    Found { printed, runs }
}

/// The same for `fd`, whose first operand is a regular expression.
pub(super) fn secrets_found_by_fd(argv: &Argv) -> Found {
    let exec = argv
        .args
        .iter()
        .enumerate()
        .find_map(|(at, arg)| Some((at, fd_exec_option(arg)?.1)));
    let search = &argv.args[..exec.as_ref().map_or(argv.args.len(), |(at, _)| *at)];
    let mut secret = None;
    let mut is_pattern = true;
    let mut words = search.iter().map(String::as_str);
    while let Some(word) = words.next() {
        let named = if let Some((option, attached)) = fd_value_option(word) {
            let value = attached.or_else(|| words.next()).unwrap_or_default();
            let value = value.trim_start_matches('=');
            match option {
                Some("extension") => secret_named(&format!("*.{value}")),
                Some("search-path" | "base-directory") => secret_inside(value),
                Some("and") => secret_matched(value),
                _ => None,
            }
        } else if word.starts_with('-') {
            None
        } else if std::mem::take(&mut is_pattern) {
            secret_matched(word)
        } else {
            secret_inside(word)
        };
        secret = prefer(secret, named);
    }
    let (Some(secret), Some((at, attached))) = (&secret, exec) else {
        return Found {
            printed: secret,
            runs: Vec::new(),
        };
    };
    let block = argv.args[at + 1..].iter().take_while(|word| *word != ";");
    let mut command: Vec<String> = attached.into_iter().chain(block.cloned()).collect();
    let mut is_filled = false;
    for word in &mut command {
        for placeholder in ["{}", "{.}", "{/}", "{//}", "{/.}"] {
            is_filled |= word.contains(placeholder);
            *word = word.replace(placeholder, secret);
        }
    }
    if !is_filled {
        command.push(secret.clone());
    }
    Found {
        printed: None,
        runs: vec![command],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(command: &str) -> Argv {
        crate::facts::shell::parse(command)
            .commands()
            .first()
            .map(|argv| (*argv).clone())
            .expect("a command")
    }

    /// Whether `cat`, run or fed by `find . EXPRESSION`, gets a secret.
    fn hands_over(expression: &str) -> bool {
        let Found { printed, runs } = secrets_found(&argv(&format!("find {expression}")));
        printed.is_some() || !runs.is_empty()
    }

    #[test]
    fn tests_and_start_paths_name_secrets() {
        for expression in [
            ". -name .env",
            "-name .env",
            "~/.aws -type f",
            "~/.aws",
            "src ~/.aws -type f",
            "~/.a*",
            ". -name '.e*'",
            ". -name '*env'",
            ". -name '*env*'",
            ". -iname '*.PEM'",
            ". -name '*.pem' -name 'server*'",
            ". -path '*/.aws/*'",
            ". -path './.e*'",
            "~ -name credentials -path '*/.aws/*'",
            "~ -path '*/.aws/*' -name credentials",
            "~/.kube -name config",
            "~/.kube -name 'conf*'",
            "~ -path '*/.kube/*' -name config",
            ". -regex '.*/\\.env'",
            r". -regex '.*\.\(pem\|key\)'",
            ". -regextype egrep -regex '.*[.](env|key)' -o -regex '.*/id_rsa'",
            ". -name '*.md' -o -name .env",
            r". -type f \( -name '*.md' -o -name .env \)",
            ". -type f -mtime -3 -name .env -size +0",
            ". -name '.env*' ! -name .env.example",
            ". -name '.env*' ! -name .env",
            ". -name '.env*' -name '*.md'",
            ". -name '*.pem' ! -name ca.pem",
            ". -not -path '*/node_modules/*' -name .env",
            ". -path ./node_modules -prune -o -name .env -print",
            ". -type f -o -name .env",
            ". -name .env -name '.[e]*' ! -name '.env.*'",
            ". -name .env -path '*/.en*' ! -path '*/.env.*'",
        ] {
            assert!(hands_over(expression), "missed {expression}");
        }
    }

    #[test]
    fn secrets_left_out_are_not_named() {
        for expression in [
            ".",
            ". -type f",
            "src -name '*.rs'",
            ". -name '*.json'",
            ". -name '*.yml' -o -name '*.yaml'",
            ". -name 'e*'",
            ". ! -name .env",
            ". -type f -not -name '.env*'",
            ". -type f -not -path '*/.*'",
            ". -type f -not -path './.env'",
            ". -not -path '*/.*' -name .env",
            ". -type f ! -name '*.pem' ! -name '*.key'",
            r". -type f ! \( -name .env -o -name '*.pem' \)",
            ". -name .env -prune -o -type f -print",
            "~ -path '*/.ssh' -prune -o -type f -print",
            ". -name .env -false",
            ". -name .env -name '*.md'",
            ". -name '*.pem' -name '*.md'",
            ". -name '*.pem' -name README",
            ". -iname '*.MD' -name .env",
            ". ! -regex '.*/\\.env' -type f",
            ". -name '*.pem' -exec true {} + -o -name '*.md' -print",
            "~/.config -name config.toml",
        ] {
            let Found { printed, .. } = secrets_found(&argv(&format!("find {expression}")));
            assert_eq!(printed, None, "{expression}");
        }
    }

    #[test]
    fn the_command_gets_the_name() {
        let runs = |command: &str| secrets_found(&argv(command)).runs;
        assert_eq!(
            runs("find . -name '.e*' -exec cat {} + -exec cp {} x{} ';' -exec date ';'"),
            [vec!["cat", ".env"], vec!["cp", ".env", "x.env"]]
        );
        assert_eq!(
            runs("find . -name '.env*' -okdir sh -c 'cat {}' ';'"),
            [["sh", "-c", "cat .env"]]
        );
        // A real secret is preferred over a sample.
        assert_eq!(
            runs(r"find . \( -name .env.example -o -name .env \) -exec cp {} x ';'"),
            [["cp", ".env", "x"]]
        );
    }

    #[test]
    fn some_commands_print_the_name_they_get() {
        let printed = |command: &str| secrets_found(&argv(command)).printed;
        assert!(printed("find . -name .env -exec echo {} +").is_some());
        assert!(printed("find . -name .env -exec ls {} +").is_some());
        assert!(printed("find . -name .env -exec rm {} +").is_none());
        assert!(printed("find . -name .env -fprint x").is_none());
        assert!(printed("find . -name .env -print0").is_some());
        assert!(printed(r"find . -name .env -printf '%p\n'").is_some());
        assert!(printed("find . -name .env -ls").is_some());
    }

    #[test]
    fn an_endless_expression_counts_as_reached() {
        let repeat = |count: usize, test: &str| {
            let tests = (0..count).map(|i| test.replace('N', &i.to_string()));
            tests.collect::<String>()
        };
        let many = repeat(900, " ! -name N.pem");
        assert!(hands_over(&format!(". -type f{many}")));
        let pairs = repeat(1100, " -o -name nN");
        assert!(hands_over(&format!(". -name x{pairs}")));
        let few = repeat(90, " ! -name N.pem");
        assert!(!hands_over(&format!(". -type f{few}")));
        let pairs = repeat(90, " -o -name nN");
        assert!(!hands_over(&format!(". -name x{pairs}")));
    }

    #[test]
    fn a_line_too_long_to_evaluate_names_a_real_secret() {
        let names = " -o -name .env".repeat(600);
        let found = secrets_found(&argv(&format!(
            "find . -name .env.example{names} -exec cat {{}} +"
        )));
        assert_eq!(found.runs, [["cat", ".env"]]);
    }

    #[test]
    fn every_way_through_a_regex_is_read() {
        let mut globs = regex_as_globs(r"^(a|b)?(c|(?:d|e))+\.x$");
        globs.sort_unstable();
        globs.dedup();
        let want = [
            "ac.x", "ad.x", "ae.x", "bc.x", "bd.x", "be.x", "c.x", "d.x", "e.x",
        ];
        assert_eq!(globs, want);
        assert_eq!(regex_as_globs(&"(a|b)".repeat(20)), [".env"]);
    }

    #[test]
    fn fd_names_secrets_as_well() {
        let found = |command: &str| secrets_found_by_fd(&argv(command));
        for command in [
            "fd -H .env",
            r"fd -H '^\.env$'",
            "fd -H '^.env$'",
            r"fd '\.(pem|key)$'",
            "fd -e pem",
            "fd --extension key . src",
            "fd . ~/.aws",
            "fd -g '.e*'",
        ] {
            assert!(found(command).printed.is_some(), "missed {command}");
        }
        for command in [
            "fd",
            "fd -e md",
            "fd -E .env .",
            "fd --exclude .env . src",
            "fd foo src",
        ] {
            assert_eq!(found(command), Found::default(), "{command}");
        }
        for (command, run) in [
            ("fd .env -x cat", vec!["cat", ".env"]),
            ("fd .env -X cat {} ';' x", vec!["cat", ".env"]),
            ("fd .env -xcat", vec!["cat", ".env"]),
            ("fd .env --exec=cp {} {/}x", vec!["cp", ".env", ".envx"]),
        ] {
            assert_eq!(found(command).runs, [run], "{command}");
            assert_eq!(found(command).printed, None, "{command}");
        }
        assert_eq!(found("fd foo -x cat .env"), Found::default());
    }
}
