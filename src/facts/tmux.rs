//! `tmux` command lines: which shell code `tmux new-session -d CODE`,
//! `tmux send-keys CODE Enter` and the like run.
//!
//! The results are returned as shell code for the caller to re-parse.
//! Option letters are those of tmux 3.4 and of its 2026 main branch.
//!
//! tmux commands also carry other tmux commands as text (`if-shell`,
//! `bind-key`, `set-hook`). That text has its own syntax, so it is read
//! here rather than by the shell parser.

use super::parallel::quote;
use super::shell::is_long_prefix;

/// Emitted in place of code that is run but cannot be spelled out. Its
/// name is decided at run time, so `core.engine.dynamic-eval` asks.
const OPAQUE_CODE: &str = "$TMUX_CODE";

/// Bound on tmux commands nested in each other as text.
const NESTING_MAX: usize = 8;

/// Options of `tmux` itself, before the first command.
const CLIENT_OPTIONS: &str = "2c:CDdf:hlL:NqS:T:uUvV";

/// What the operands of a tmux command are.
#[derive(Clone, Copy)]
enum Operands {
    /// One operand is shell code, several are a program and its arguments.
    Program,
    /// The first is shell code.
    Code,
    /// `run-shell`: as [`Self::Code`], or a tmux command with `-C`.
    RunShell,
    /// `if-shell`: shell code (a format with `-F`), then tmux commands.
    Condition,
    /// A tmux command, after this many other operands.
    Tmux(usize),
    /// `display-menu`: `NAME KEY COMMAND` triples.
    Menu,
    /// `send-keys`: what is typed into a pane.
    Keys,
    /// `set-option NAME VALUE`.
    Setting,
    /// `source-file`: paths of files with tmux commands.
    Files,
    /// Nothing that runs, but `-E` holds shell code.
    OnlyExitCode,
}

/// The tmux commands that run something: name, alias, `getopt` string.
const COMMANDS: &[(&str, &str, &str, Operands)] = &[
    (
        "new-session",
        "new",
        "Ac:dDe:EF:f:n:Ps:t:x:Xy:",
        Operands::Program,
    ),
    ("new-window", "neww", "abc:de:EF:kn:PSt:", Operands::Program),
    ("split-window", "splitw", SPLIT_OPTIONS, Operands::Program),
    ("split-pane", "splitp", SPLIT_OPTIONS, Operands::Program),
    (
        "new-pane",
        "newp",
        "AbB:Cc:Dde:EfF:hIkl:KLMm:Op:PR:s:S:t:T:vWx:X:y:Y:Z",
        Operands::Program,
    ),
    ("respawn-pane", "respawnp", "c:e:Ekt:", Operands::Program),
    ("respawn-window", "respawnw", "c:e:Ekt:", Operands::Program),
    (
        "display-popup",
        "popup",
        "Bb:Cc:d:e:Eh:kNs:S:t:T:w:x:y:",
        Operands::Program,
    ),
    ("pipe-pane", "pipep", "IOot:", Operands::Code),
    ("run-shell", "run", "bc:Cd:En:s:t:", Operands::RunShell),
    ("if-shell", "if", "bFt:", Operands::Condition),
    ("confirm-before", "confirm", "bc:p:t:y", Operands::Tmux(0)),
    (
        "command-prompt",
        "",
        "1CbeFiklI:NPp:t:T:",
        Operands::Tmux(0),
    ),
    ("choose-tree", "", CHOOSE_OPTIONS, Operands::Tmux(0)),
    ("choose-client", "", CHOOSE_OPTIONS, Operands::Tmux(0)),
    ("choose-buffer", "", CHOOSE_OPTIONS, Operands::Tmux(0)),
    (
        "display-panes",
        "displayp",
        "bd:kNPs:t:Z",
        Operands::Tmux(0),
    ),
    ("bind-key", "bind", "nrN:T:", Operands::Tmux(1)),
    ("set-hook", "", "agpERTt:uB:w", Operands::Tmux(1)),
    (
        "display-menu",
        "menu",
        "b:c:C:H:MOs:S:t:T:Wx:y:",
        Operands::Menu,
    ),
    ("send-keys", "send", "c:FHKlMN:Rt:X", Operands::Keys),
    ("set-option", "set", "aFgopqst:uUw", Operands::Setting),
    ("set-window-option", "setw", "aFgoqt:u", Operands::Setting),
    ("source-file", "source", "Fnqt:v", Operands::Files),
    (
        "detach-client",
        "detach",
        "aE:s:t:P",
        Operands::OnlyExitCode,
    ),
];
const SPLIT_OPTIONS: &str = "bB:c:de:EfF:hIkl:m:p:PR:s:S:t:T:vWZ";
const CHOOSE_OPTIONS: &str = "F:f:GhiK:kNO:rst:wyZ";

/// Hooks are options too. `-style` / `-format` options share the prefixes.
const HOOK_PREFIXES: &[&str] = &[
    "after-", "alert-", "client-", "pane-", "session-", "window-",
];

/// Options whose value is shell code.
const CODE_SETTINGS: &[&str] = &["default-command", "lock-command", "copy-command", "editor"];

/// Shell code run by `tmux ARGS`.
pub(super) fn codes(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let client = getopt(CLIENT_OPTIONS, args);
    out.extend(client.values('c').map(String::from));
    // Control mode (`-C`) reads commands from stdin.
    if client.has('C') || client.values('f').any(is_unseen_file) {
        out.push(OPAQUE_CODE.to_string());
    }
    run_words(client.operands, NESTING_MAX, &mut out);
    out
}

/// Words of a command line: commands separated by `;`, which may also end
/// a word (`'ls;'`) unless it is escaped there.
fn run_words(words: &[String], nesting: usize, out: &mut Vec<String>) {
    let mut command = Vec::new();
    // `send-keys 'cat ' \; send-keys .env` type into the same prompt.
    let mut typed = String::new();
    for word in words {
        if let Some(text) = word.strip_suffix("\\;") {
            command.push(format!("{text};"));
        } else if let Some(text) = word.strip_suffix(';') {
            if !text.is_empty() {
                command.push(text.to_string());
            }
            run_command(&command, nesting, &mut typed, out);
            command.clear();
        } else {
            command.push(word.clone());
        }
    }
    run_command(&command, nesting, &mut typed, out);
    // A single character is a keypress (`q`, `?`), not a command.
    if typed.trim().chars().count() > 1 {
        out.push(typed);
    }
}

fn run_text(text: &str, nesting: usize, out: &mut Vec<String>) {
    let Some(nesting) = nesting.checked_sub(1) else {
        out.push(OPAQUE_CODE.to_string());
        return;
    };
    for words in split_commands(text) {
        run_words(&words, nesting, out);
    }
}

fn run_command(words: &[String], nesting: usize, typed: &mut String, out: &mut Vec<String>) {
    out.extend(words.iter().flat_map(|word| format_jobs(word)));
    // An unset variable may leave an empty word before the name, and tmux
    // text may set variables there (`A=b run ls`).
    let Some(at) = words.iter().position(|w| !w.is_empty() && !w.contains('=')) else {
        return;
    };
    let name = words[at].as_str();
    // `%if 1 run ls %endif` is a directive of the tmux parser.
    if name.contains(['$', '`']) || name.starts_with('%') {
        out.push(OPAQUE_CODE.to_string());
        return;
    }
    let Some((options, kind)) = find_command(name) else {
        return;
    };
    let call = getopt(options, &words[at + 1..]);
    if call.unknown {
        // The code may sit one word later than where it is read.
        out.push(OPAQUE_CODE.to_string());
    }
    let operands = call.operands;
    match kind {
        Operands::Program => match operands {
            [] => {},
            [code] => out.push(code.clone()),
            words => out.push(words.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" ")),
        },
        Operands::RunShell if call.has('C') => run_nested(operands, nesting, out),
        Operands::Code | Operands::RunShell => {
            if let Some(code) = operands.first() {
                out.extend(expand_formats(code));
            }
        },
        Operands::Condition => {
            if let [condition, commands @ ..] = operands {
                if !call.has('F') {
                    out.extend(expand_formats(condition));
                }
                for command in commands {
                    run_text(command, nesting, out);
                }
            }
        },
        Operands::Tmux(skip) => {
            run_nested(operands.get(skip..).unwrap_or_default(), nesting, out);
        },
        Operands::Menu => {
            for command in operands {
                run_text(command, nesting, out);
            }
        },
        Operands::Keys => send_keys(&call, typed, out),
        Operands::Setting => {
            if let [name, value, ..] = operands {
                run_setting(name, value, nesting, out);
            }
        },
        Operands::Files => {
            if operands.iter().any(|path| is_unseen_file(path)) {
                out.push(OPAQUE_CODE.to_string());
            }
        },
        Operands::OnlyExitCode => out.extend(call.values('E').map(String::from)),
    }
}

/// A tmux command given as one text or as separate words.
fn run_nested(operands: &[String], nesting: usize, out: &mut Vec<String>) {
    match operands {
        [text] => run_text(text, nesting, out),
        words => run_words(words, nesting, out),
    }
}

fn run_setting(name: &str, value: &str, nesting: usize, out: &mut Vec<String>) {
    if CODE_SETTINGS.iter().any(|full| is_long_prefix(name, full)) {
        out.push(value.to_string());
    } else if name.starts_with("command-alias") {
        // `command-alias[0] NAME=COMMAND`
        let command = value.split_once('=').map_or(value, |(_, command)| command);
        run_text(command, nesting, out);
    } else if name == "default-client-command"
        || HOOK_PREFIXES.iter().any(|p| name.starts_with(p))
            && !name.ends_with("-style")
            && !name.ends_with("-format")
    {
        run_text(value, nesting, out);
    }
}

/// Shell code after tmux has expanded the formats in it. `#{pane_id}` and
/// `#S` become a variable of unknown value: left as they are, the shell
/// parser would take them for a comment and drop the rest of the line.
/// Any other `#{…}` can build arbitrary text, which adds [`OPAQUE_CODE`].
fn expand_formats(code: &str) -> Vec<String> {
    let mut text = String::new();
    let mut opaque = false;
    let mut rest = code;
    while let Some((before, after)) = rest.split_once('#') {
        text.push_str(before);
        rest = after;
        let Some(next) = after.chars().next() else {
            text.push('#');
            break;
        };
        match next {
            '{' => {
                let name = after[1..].split('}').next().unwrap_or_default();
                let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '-');
                opaque |= !name.chars().all(is_plain);
                text.push('$');
            },
            '(' => text.push('$'),
            '#' | ',' | '}' => {
                text.push(next);
                rest = &after[1..];
            },
            _ if next.is_ascii_alphabetic() => {
                text.push_str("${");
                text.push(next);
                text.push('}');
                rest = &after[1..];
            },
            _ => text.push('#'),
        }
    }
    text.push_str(rest);
    let opaque = opaque.then(|| OPAQUE_CODE.to_string());
    std::iter::once(text).chain(opaque).collect()
}

/// tmux accepts an alias or any unique prefix of a name. Uniqueness is not
/// checked: tmux rejects an ambiguous one, so reading it does no harm.
fn find_command(name: &str) -> Option<(&'static str, Operands)> {
    // The alias of `display-message`, not short for `display-popup`.
    if name == "display" {
        return None;
    }
    COMMANDS
        .iter()
        .find(|(_, alias, ..)| *alias == name)
        .or_else(|| COMMANDS.iter().find(|(full, ..)| full.starts_with(name)))
        .map(|&(_, _, options, kind)| (options, kind))
}

/// Content that comes from a pipe or a process substitution, so that no
/// file on disk shows it.
fn is_unseen_file(path: &str) -> bool {
    matches!(path, "-" | "/dev/stdin")
        || ["<(", "/dev/fd/", "/proc/"]
            .iter()
            .any(|p| path.starts_with(p))
}

/// Add what `send-keys` types to `typed`. A pane may run something other
/// than a shell, and Enter may be sent by a later call; neither is visible
/// here, so any typed text is read as code.
fn send_keys(call: &Call<'_>, typed: &mut String, out: &mut Vec<String>) {
    if call.has('X') {
        // `copy-pipe-and-cancel CODE`
        if let [command, code, ..] = call.operands
            && command.contains("pipe")
        {
            out.push(code.clone());
        }
    } else if call.has('H') && !call.operands.is_empty() {
        out.push(OPAQUE_CODE.to_string());
    } else {
        typed.extend(call.operands.iter().map(|word| match typed_by_key(word) {
            Some(text) if !call.has('l') => text,
            _ => word,
        }));
    }
}

/// The text a key name stands for; `None` when `word` is typed as it is.
/// Keys that edit or abandon the line count as its end.
fn typed_by_key(word: &str) -> Option<&'static str> {
    let key = word.to_ascii_lowercase();
    let is_modified = ["c-", "m-", "s-", "^"].iter().any(|m| {
        key.strip_prefix(m)
            .is_some_and(|rest| rest.chars().count() == 1)
    });
    match key.as_str() {
        "space" | "tab" => Some(" "),
        "enter" | "kpenter" | "escape" | "bspace" | "btab" | "up" | "down" | "left" | "right"
        | "home" | "end" | "pageup" | "pgup" | "ppage" | "pagedown" | "pgdn" | "npage"
        | "insert" | "ic" | "delete" | "dc" => Some("\n"),
        _ if is_modified => Some("\n"),
        _ => None,
    }
}

/// Bodies of the `#(CODE)` formats in `word`; `##` is a literal `#`.
fn format_jobs(word: &str) -> Vec<String> {
    let mut jobs = Vec::new();
    let mut rest = word;
    while let Some((_, after)) = rest.split_once('#') {
        let Some(body) = after.strip_prefix('(') else {
            rest = after.strip_prefix('#').unwrap_or(after);
            continue;
        };
        let mut depth = 1_usize;
        let end = body.find(|c| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {},
            }
            depth == 0
        });
        let (code, tail) = body.split_at(end.unwrap_or(body.len()));
        jobs.push(code.to_string());
        rest = tail;
    }
    jobs
}

/// The options and operands of one command.
struct Call<'a> {
    options: Vec<(char, Option<&'a str>)>,
    operands: &'a [String],
    /// An option is not in the `getopt` string. It is read as valueless.
    unknown: bool,
}

impl<'a> Call<'a> {
    fn has(&self, name: char) -> bool {
        self.options.iter().any(|(option, _)| *option == name)
    }

    fn values(&self, name: char) -> impl Iterator<Item = &'a str> {
        self.options
            .iter()
            .filter(move |(option, _)| *option == name)
            .filter_map(|(_, value)| *value)
    }
}

/// POSIX `getopt`: options end at the first operand or `--`.
fn getopt<'a>(spec: &str, args: &'a [String]) -> Call<'a> {
    let mut call = Call {
        options: Vec::new(),
        operands: args,
        unknown: false,
    };
    while let [arg, rest @ ..] = call.operands {
        let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) else {
            break;
        };
        call.operands = rest;
        if cluster == "-" {
            break;
        }
        for (at, name) in cluster.char_indices() {
            let known = spec.split_once(name).filter(|_| name != ':');
            call.unknown |= known.is_none();
            if !known.is_some_and(|(_, after)| after.starts_with(':')) {
                call.options.push((name, None));
                continue;
            }
            let inline = &cluster[at + name.len_utf8()..];
            let value = if inline.is_empty() {
                let next = call.operands.split_first();
                call.operands = next.map_or(&[], |(_, rest)| rest);
                next.map(|(value, _)| value.as_str())
            } else {
                Some(inline)
            };
            call.options.push((name, value));
            break;
        }
    }
    call
}

/// Split tmux command text into the words of each command. `{ … }` is one
/// word holding the text between the braces.
fn split_commands(text: &str) -> Vec<Vec<String>> {
    let mut commands = vec![Vec::new()];
    // `None` between words, so that `''` still yields an empty word.
    let mut word: Option<String> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => word
                .get_or_insert_default()
                .extend(chars.by_ref().take_while(|c| *c != '\'')),
            '"' => {
                let word = word.get_or_insert_default();
                while let Some(c) = chars.next().filter(|c| *c != '"') {
                    word.extend(if c == '\\' {
                        unescape(&mut chars)
                    } else {
                        Some(c)
                    });
                }
            },
            '\\' => word.get_or_insert_default().extend(unescape(&mut chars)),
            '{' if word.is_none() => word = Some(take_block(&mut chars)),
            '#' if word.is_none() => {
                // The newline that ends the comment separates no words.
                chars.by_ref().find(|c| *c == '\n');
                commands.push(Vec::new());
            },
            ' ' | '\t' | ';' | '\n' => {
                if let Some(last) = commands.last_mut() {
                    last.extend(word.take());
                }
                if matches!(c, ';' | '\n') {
                    commands.push(Vec::new());
                }
            },
            _ => word.get_or_insert_default().push(c),
        }
    }
    if let Some(last) = commands.last_mut() {
        last.extend(word);
    }
    commands
}

/// Read what follows a backslash; a newline there continues the line.
fn unescape(chars: &mut std::str::Chars<'_>) -> Option<char> {
    let (radix, digits) = match chars.clone().next()? {
        '0'..='7' => (8, 3),
        'u' => (16, 4),
        'U' => (16, 8),
        _ => {
            return match chars.next()? {
                'n' => Some('\n'),
                't' => Some('\t'),
                'r' => Some('\r'),
                's' => Some(' '),
                'a' | 'b' | 'e' | 'f' | 'v' => Some('\u{1b}'),
                '\n' => None,
                other => Some(other),
            };
        },
    };
    if radix == 16 {
        chars.next();
    }
    let number: String = chars.by_ref().take(digits).collect();
    u32::from_str_radix(&number, radix)
        .ok()
        .and_then(char::from_u32)
}

/// The text up to the `}` that closes a block just entered.
fn take_block(chars: &mut std::str::Chars<'_>) -> String {
    let mut block = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 1_usize;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if q == c => quote = None,
            (None | Some('"'), '\\') => {
                block.push(c);
                block.extend(chars.next());
                continue;
            },
            (None, '\'' | '"') => quote = Some(c),
            (None, '{') => depth += 1,
            (None, '}') => depth -= 1,
            _ => {},
        }
        if depth == 0 {
            break;
        }
        block.push(c);
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Vec<String> {
        codes(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    #[track_caller]
    fn assert_runs(cases: &[(&[&str], &[&str])]) {
        for (args, want) in cases {
            assert_eq!(run(args), *want, "{args:?}");
        }
    }

    #[test]
    fn commands_that_start_a_program() {
        assert_runs(&[
            (&["new", "-d", "ls -l"], &["ls -l"]),
            (&["new-session", "-ds", "n", "-x", "9", "ls"], &["ls"]),
            (&["new", "-dsname", "-n", "", "ls"], &["ls"]),
            (&["new", "-d", "--", "ls"], &["ls"]),
            (&["new", "-d", "rm", "a b"], &["'rm' 'a b'"]),
            (&["-L", "sock", "-2u", "neww", "-t", "x", "ls"], &["ls"]),
            (&["splitw", "-h", "-p", "50", "ls"], &["ls"]),
            (&["split-pane", "ls"], &["ls"]),
            (&["newp", "-X", "1", "ls"], &["ls"]),
            (&["respawnp", "-k", "ls"], &["ls"]),
            (&["respawnw", "-k", "ls"], &["ls"]),
            (&["popup", "-E", "-w", "80%", "ls"], &["ls"]),
            (&["pipe-pane", "-o", "cat > f"], &["cat > f"]),
            (&["run", "-b", "ls", "ignored"], &["ls"]),
            (&["detach", "-E", "ls"], &["ls"]),
            (&["-c", "ls"], &["ls"]),
            (&["", "new-s", "ls"], &["ls"]),
        ]);
    }

    #[test]
    fn several_commands_on_one_line() {
        assert_runs(&[
            (
                &["run", "a", ";", "run", "b;", "run", "c\\;"],
                &["a", "b", "c;"],
            ),
            (&["attach", ";", "run", "a"], &["a"]),
            (&["bind", "x", "run", "a", "\\;", "run", "b"], &["a", "b"]),
            (
                &["send", "cat ", ";", "send", ".env", "Enter"],
                &["cat .env\n"],
            ),
        ]);
    }

    #[test]
    fn tmux_commands_carried_as_text() {
        assert_runs(&[
            (
                &["if", "c", "run a", "run 'b b'; run \"c \\\"d\\n\""],
                &["c", "a", "b b", "c \"d\n"],
            ),
            (&["if", "-F", "$x", "run a"], &["a"]),
            (&["run", "-C", "run a"], &["a"]),
            (&["bind", "-n", "x", "run", "a"], &["a"]),
            (&["bind", "x", "run a\\;run b \\; run c"], &["a;run", "c"]),
            (
                &["set-hook", "-g", "h", "if c { run '}' ; run \"\\\"}\" }"],
                &["c", "}", "\"}"],
            ),
            (
                &["bind", "x", "if c { if d { run a } } { run b }"],
                &["c", "d", "a", "b"],
            ),
            (&["confirm", "-p", "ok?", "run a"], &["a"]),
            (&["command-prompt", "-p", "q", "run a"], &["a"]),
            (&["choose-tree", "run a"], &["a"]),
            (&["choose-client", "run a"], &["a"]),
            (&["choose-buffer", "run a"], &["a"]),
            (&["displayp", "-d", "0", "run a"], &["a"]),
            (
                &[
                    "menu", "-x", "0", "Name", "n", "run a", "", "More", "m", "run b",
                ],
                &["a", "b"],
            ),
            (&["bind", "x", "A=b run a"], &["a"]),
            (
                &[
                    "bind",
                    "x",
                    "run \"\\143\\u0061\\U00000074\\sa\\r\\ta\\eb\"",
                ],
                &["cat a\r\ta\u{1b}b"],
            ),
            (&["bind", "x", "# run a\n run\tb\\\nc '' # d"], &["bc"]),
        ]);
    }

    #[test]
    fn blocks_and_comments_in_text() {
        assert_runs(&[
            (
                &["bind", "x", "if c { run 'x}' } { run b }"],
                &["c", "x}", "b"],
            ),
            (
                &["bind", "x", "if c { if d { run a }; run e } { run b }"],
                &["c", "d", "a", "e", "b"],
            ),
            (&["bind", "x", "send a{b c; run d"], &["a{bc", "d"]),
            (&["bind", "x", "send a#1b; run c"], &["a#1b", "c"]),
            (&["bind", "x", "# a; run b\nrun c"], &["c"]),
        ]);
    }

    #[test]
    fn typed_keys() {
        assert_runs(&[
            (&["send", "-t", "p", "ls -l", "Enter"], &["ls -l\n"]),
            (
                &["send-keys", "rm", "Space", "a", "C-m", "up", "b"],
                &["rm a\n\nb"],
            ),
            (&["send", "-l", "a", "Enter"], &["aEnter"]),
            (&["send", "-N", "3", "q"], &[]),
            (&["send", "?", "Enter"], &[]),
            (&["send", "C-", "cd"], &["C-cd"]),
            (&["send", "-H", "6c"], &[OPAQUE_CODE]),
            (&["send", "-H"], &[]),
            (&["send", "-X", "copy-pipe", "a"], &["a"]),
            (&["send", "-X", "search-forward", "a"], &[]),
        ]);
    }

    #[test]
    fn formats_and_settings() {
        assert_runs(&[
            (
                &["display", "-p", "#S #(a (b)) ##(c) #[x]#(d"],
                &["a (b)", "d"],
            ),
            (&["set", "-g", "status-right", "#(a)"], &["a"]),
            (&["set", "-g", "default-com", "a"], &["a"]),
            (&["setw", "editor", "a"], &["a"]),
            (&["set", "-g", "status-left", "run a"], &[]),
            (&["set", "-g", "after-new-window", "run a"], &["a"]),
            (&["set", "-g", "window-status-format", "$X"], &[]),
            (&["set", "-g", "window-style", "$X"], &[]),
            (&["set", "-g", "default-client-command", "run a"], &["a"]),
            (&["set", "-s", "command-alias[9]", "z=run a"], &["a"]),
            (
                &["run", "a #{pane_id} #S; b ##, #, #} #[ #"],
                &["a ${pane_id} ${S}; b #, , } #[ #"],
            ),
            (&["pipep", "a #{@x-y}"], &["a ${@x-y}"]),
            (&["run", "a #(b)"], &["b", "a $(b)"]),
            (&["set", "-gu", "default-command"], &[]),
        ]);
    }

    #[test]
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "`${x}` is shell syntax here"
    )]
    fn code_that_cannot_be_read_is_opaque() {
        let mut nested = "run a".to_string();
        for _ in 0..NESTING_MAX - 1 {
            nested = format!("if -F 1 {{ {nested} }}");
        }
        assert_runs(&[
            (&["$X", "a"], &[OPAQUE_CODE]),
            (&["`x`"], &[OPAQUE_CODE]),
            (&["new", "-j", "a"], &[OPAQUE_CODE, "a"]),
            (&["new", "-:", "a"], &[OPAQUE_CODE, "a"]),
            (&["source", "-"], &[OPAQUE_CODE]),
            (&["source", "/dev/fd/0"], &[OPAQUE_CODE]),
            (&["-C", "attach"], &[OPAQUE_CODE]),
            (&["bind", "x", "%if 1 run a %endif"], &[OPAQUE_CODE]),
            (&["run", "#{l:a}"], &["${l:a}", OPAQUE_CODE]),
            (&["if", "#{l:a}", "run b"], &["${l:a}", OPAQUE_CODE, "b"]),
            (&["source", "/dev/stdin"], &[OPAQUE_CODE]),
            (&["-f", "<(x)", "ls"], &[OPAQUE_CODE]),
            (&["bind", "x", &nested], &["a"]),
            (
                &["bind", "x", &format!("if -F 1 {{ {nested} }}")],
                &[OPAQUE_CODE],
            ),
        ]);
    }

    #[test]
    fn commands_that_run_nothing() {
        for args in [
            &["ls"][..],
            &["-V"],
            &["--help"],
            &["-f", "/dev/null", "kill-server"],
            &["attach", "-t", "$X"],
            &["capture-pane", "-p"],
            &["display", "-p", "rm"],
            &["source", "~/.tmux.conf"],
            &["rename-window", "rm"],
            &["detach"],
            &["run"],
            &["if"],
            &["bind"],
            &[],
        ] {
            assert!(run(args).is_empty(), "{args:?}: {:?}", run(args));
        }
    }
}
