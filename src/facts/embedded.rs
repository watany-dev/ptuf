//! Shell code inside the text other programs read: `awk` and `sed`
//! scripts, Ex commands, crontabs and makefiles.
//!
//! These are scans for the constructs that start a shell, not parsers of
//! the languages. Code that is there but is built at run time comes back as
//! [`OPAQUE`], so the call is asked about instead of passing unseen.

use super::shell::EXPANSION_BYTES;

/// Stands for code that the text does not spell out. Its name is decided
/// at run time, so `core.engine.dynamic-eval` asks.
pub(super) const OPAQUE: &str = "$UNREAD_CODE";

/// Commands an `awk` program runs: `system("CMD")`, `print | "CMD"` and
/// `"CMD" | getline`.
pub(super) fn awk_codes(program: &str) -> Vec<String> {
    // `texts[i]` precedes `literals[i]`; the last text ends the program.
    let (texts, literals) = awk_tokens(program);
    let mut out: Vec<String> = Vec::new();
    let mut left = EXPANSION_BYTES;
    for (i, text) in texts.iter().enumerate() {
        let code = text.trim_end();
        let literal_runs = i < literals.len()
            && (code.ends_with("system(")
                || (code.ends_with('|') && !code.ends_with("||"))
                || code.ends_with("|&")
                || after_getline(&texts[i + 1]).is_some());
        if literal_runs {
            let Some(command) = awk_concatenation(&texts[i + 1..], &literals[i..], left) else {
                out.push(OPAQUE.to_string());
                return out;
            };
            // Nested calls repeat the same literals.
            left = left.saturating_sub(command.len());
            out.push(command);
        }
        // The same constructs around something other than a literal.
        let calls = code.match_indices("system(");
        let variable_call = calls
            .map(|(at, call)| code[at + call.len()..].trim_start())
            .any(|argument| !argument.is_empty() && !argument.starts_with(')'));
        let after_read = after_getline(code).unwrap_or(code);
        let variable_pipe = after_read.replace("||", "").split('|').skip(1).any(|to| {
            to.trim_start_matches('&')
                .trim_start()
                .starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '$' | '('))
        });
        if variable_call || variable_pipe {
            out.push(OPAQUE.to_string());
        }
    }
    out
}

/// What follows in `text`, the text after a value, when it starts with
/// `| getline`.
fn after_getline(text: &str) -> Option<&str> {
    let to = text.trim_start().strip_prefix('|')?;
    to.trim_start_matches('&')
        .trim_start()
        .strip_prefix("getline")
}

/// The string `literals[0]` starts: `"rm -rf " dir "/x"` is
/// `rm -rf $dir/x` with a placeholder for the variable. `None` when it is
/// longer than `limit`.
fn awk_concatenation(after: &[String], literals: &[String], limit: usize) -> Option<String> {
    let mut out = literals[0].clone();
    for (text, next) in after.iter().zip(&literals[1..]) {
        if text.contains([')', ';', '}', '\n', '|', ',']) {
            break;
        }
        if !text.trim().is_empty() {
            out.push_str("$v");
        }
        out.push_str(next);
        if out.len() > limit {
            break;
        }
    }
    (out.len() <= limit).then_some(out)
}

/// Split an `awk` program at its string literals, and drop its comments
/// and regexes: a `"` in `/"/` opens no string.
fn awk_tokens(program: &str) -> (Vec<String>, Vec<String>) {
    let mut texts = vec![String::new()];
    let mut literals = Vec::new();
    let mut chars = program.chars();
    while let Some(c) = chars.next() {
        let last = texts.len() - 1;
        let text = &mut texts[last];
        match c {
            '"' => {
                literals.push(read_string(&mut chars, '"'));
                texts.push(String::new());
            },
            '#' => {
                chars.by_ref().find(|c| *c == '\n');
                text.push('\n');
            },
            // After an operand `/` divides.
            '/' if text
                .trim_end()
                .chars()
                .next_back()
                .map_or(last == 0, |p| "(,~!&|{};=?:\n".contains(p))
                || text.ends_with('\n') =>
            {
                skip_regex(&mut chars);
                // An operand, so that what follows is not taken for one.
                text.push('0');
            },
            // `system ("CMD")` is the same call.
            '(' => {
                let name = text.trim_end();
                if name.ends_with("system") {
                    text.truncate(name.len());
                }
                text.push(c);
            },
            _ => text.push(c),
        }
    }
    (texts, literals)
}

fn skip_regex(chars: &mut std::str::Chars<'_>) {
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            },
            '[' => in_class = true,
            ']' => in_class = false,
            '/' if !in_class => return,
            '\n' => return,
            _ => {},
        }
    }
}

/// The rest of a string literal whose opening `quote` was read.
fn read_string(chars: &mut std::str::Chars<'_>, quote: char) -> String {
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            _ if c == quote => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => {},
            },
            _ => out.push(c),
        }
    }
    out
}

/// Commands a GNU `sed` script runs: `e CMD`, and the pattern space for a
/// bare `e` or `s/…/…/e`.
pub(super) fn sed_codes(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = script;
    while !rest.is_empty() {
        rest = skip_sed_address(rest);
        let mut chars = rest.chars();
        let Some(command) = chars.next() else { break };
        let body = chars.as_str();
        let line_end = body.find('\n').unwrap_or(body.len());
        rest = match command {
            'e' => {
                let code = body[..line_end].trim();
                let bare = code.is_empty() || code.starts_with([';', '}']);
                out.push(if bare { OPAQUE } else { code }.to_string());
                &body[line_end..]
            },
            's' | 'y' => {
                let after = skip_sed_operands(body, command == 's');
                let end = after.find([';', '}', '\n']).unwrap_or(after.len());
                // `w FILE` ends the flags.
                let flags = after[..end].split('w').next().unwrap_or_default();
                if command == 's' && flags.contains('e') {
                    out.push(OPAQUE.to_string());
                }
                &after[end..]
            },
            'a' | 'i' | 'c' => skip_sed_text(body),
            // Their operand is the rest of the line.
            'r' | 'R' | 'w' | 'W' | '#' | ':' => &body[line_end..],
            '{' | '}' => body,
            _ => &body[body.find([';', '}', '\n']).unwrap_or(body.len())..],
        };
    }
    out
}

/// Skip separators and the address of the next `sed` command.
fn skip_sed_address(mut text: &str) -> &str {
    loop {
        text = text.trim_start_matches(|c: char| {
            c.is_whitespace() || c.is_ascii_digit() || ";,$~+!".contains(c)
        });
        let regex = if let Some(regex) = text.strip_prefix('/') {
            skip_sed_regex(regex, '/')
        } else if let Some(custom) = text.strip_prefix('\\') {
            let Some(delimiter) = custom.chars().next() else {
                return "";
            };
            skip_sed_regex(&custom[delimiter.len_utf8()..], delimiter)
        } else {
            return text;
        };
        // Regex flags: `/x/I`, `/x/M`.
        text = regex.trim_start_matches(['I', 'M']);
    }
}

/// Skip the two operands of `s`, whose first is a regex, or of `y`.
fn skip_sed_operands(body: &str, is_regex: bool) -> &str {
    let Some(delimiter) = body.chars().next() else {
        return "";
    };
    let operands = &body[delimiter.len_utf8()..];
    let second = if is_regex {
        skip_sed_regex(operands, delimiter)
    } else {
        skip_delimited(operands, delimiter)
    };
    skip_delimited(second, delimiter)
}

/// Skip the text of `a`, `i` or `c`: the line, and those a `\` continues.
fn skip_sed_text(body: &str) -> &str {
    let end = body
        .match_indices('\n')
        .find(|(at, _)| !body[..*at].ends_with('\\'));
    end.map_or("", |(at, _)| &body[at..])
}

/// The text after the regex that ends at `delimiter`, which is an ordinary
/// character in a bracket expression (`[/]`, `[]/]`, `[^]/]`).
fn skip_sed_regex(text: &str, delimiter: char) -> &str {
    let mut chars = text.chars();
    // Cleared once a search found no `]`, so that it is not repeated.
    let mut closes = true;
    while let Some(c) = chars.next() {
        if c == delimiter {
            return chars.as_str();
        }
        match c {
            '\\' => {
                chars.next();
            },
            '[' => {
                let rest = chars.as_str();
                let body = rest.strip_prefix('^').unwrap_or(rest);
                let body = body.strip_prefix(']').unwrap_or(body);
                // Without an end it is no bracket expression.
                match closes.then(|| body.split_once(']')).flatten() {
                    Some((_, after)) => chars = after.chars(),
                    None => closes = false,
                }
            },
            _ => {},
        }
    }
    ""
}

/// The text after the next unescaped `delimiter`.
fn skip_delimited(text: &str, delimiter: char) -> &str {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == delimiter {
            return chars.as_str();
        }
        if c == '\\' {
            chars.next();
        }
    }
    ""
}

/// Shell code an Ex command of `vim` runs: `!CMD`, `w !CMD`, `r!CMD` and
/// `call system('CMD')`.
pub(super) fn vim_codes(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bang = command.match_indices('!').find(|(at, _)| {
        let before = &command[..*at];
        // Elsewhere `!` belongs to the command name (`q!`, `g!/x/d`).
        before.is_empty()
            || before.ends_with(|c: char| !c.is_alphanumeric())
            || matches!(before.trim_start_matches(':'), "r" | "read")
    });
    if let Some((at, _)) = bang {
        out.push(command[at + 1..].to_string());
    }
    let calls = ["system(", "systemlist("];
    for (at, call) in calls.iter().flat_map(|call| command.match_indices(call)) {
        let mut argument = command[at + call.len()..].trim_start().chars();
        out.push(match argument.next() {
            Some(quote @ ('"' | '\'')) => read_string(&mut argument, quote),
            _ => OPAQUE.to_string(),
        });
    }
    out
}

/// The commands of a crontab, one per line.
pub(super) fn crontab_code(text: &str) -> String {
    let commands: Vec<String> = text.lines().filter_map(crontab_command).collect();
    commands.join("\n")
}

fn crontab_command(line: &str) -> Option<String> {
    let line = line.trim_start();
    // `@reboot CMD`, or five time fields.
    let fields = if line.starts_with('@') { 1 } else { 5 };
    let mut rest = line;
    for _ in 0..fields {
        rest = rest.split_once([' ', '\t'])?.1.trim_start();
    }
    // An unescaped `%` ends the command; the rest is its stdin.
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => break,
            '\\' if chars.peek() == Some(&'%') => out.extend(chars.next()),
            _ => out.push(c),
        }
    }
    (!line.starts_with('#')).then_some(out)
}

/// The recipes of a makefile, and its `$(shell CMD)` calls.
pub(super) fn makefile_code(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let recipe = line.strip_prefix('\t').or_else(|| {
            let (_, prerequisites) = line.split_once(':')?;
            Some(prerequisites.split_once(';')?.1)
        });
        if let Some(recipe) = recipe {
            let command = recipe.trim_start_matches(['@', '-', '+', ' ', '\t']);
            out.push(command.replace("$$", "$"));
        }
        let mut rest = line;
        while let Some((_, call)) = rest.split_once("$(shell ") {
            let mut depth = 1_usize;
            let end = call.find(|c| {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {},
                }
                depth == 0
            });
            let (command, after) = call.split_at(end.unwrap_or(call.len()));
            out.push(command.to_string());
            rest = after;
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn awk_runs_literals_next_to_system_and_pipes() {
        for (program, expected) in [
            (r#"BEGIN{system("rm -rf /usr")}"#, vec!["rm -rf /usr"]),
            (r#"BEGIN{ system( "a \"b\"" ) }"#, vec![r#"a "b""#]),
            (r#"{print $1 | "sort -u"}"#, vec!["sort -u"]),
            (r#"{print |& "x"}"#, vec!["x"]),
            (r#"BEGIN{"date" | getline d}"#, vec!["date"]),
            (r#"BEGIN{system("rm -rf " "/usr")}"#, vec!["rm -rf /usr"]),
            (r#"/\/"/{system("x")}"#, vec!["x"]),
            ("/b\n{system(\"x\")}", vec!["x"]),
            (r#"{"x" | getline d; print | c}"#, vec!["x", OPAQUE]),
            (r#"{system("rm -rf " $1 "/x")}"#, vec!["rm -rf $v/x"]),
            (r#"{system ("x")}"#, vec!["x"]),
            ("{system ($0)}", vec![OPAQUE]),
            (r#"/"/{system("x")}"#, vec!["x"]),
            (r#"/[/"]/{system("x")}"#, vec!["x"]),
            ("# it\"s\n{system(\"x\")}", vec!["x"]),
            (r#"{a=b/c; system("x") }"#, vec!["x"]),
            ("{system($0)}", vec![OPAQUE]),
            ("{print | cmd}", vec![OPAQUE]),
            ("{cmd | getline x}", vec![OPAQUE]),
        ] {
            assert_eq!(awk_codes(program), expected, "{program}");
        }
        for program in [
            r#"{print "rm -rf /usr"}"#,
            r#"$1 == "a" || $2 == "b""#,
            r#"$1=="a"||x"#,
            "/a|b/{print}",
            r#"{print "a|b", $1}"#,
            r#"{gsub(/a|b/, "x")}"#,
            "$1 ~ /a|b/",
            "",
        ] {
            assert!(awk_codes(program).is_empty(), "{program}");
        }
    }

    #[test]
    fn awk_concatenation_is_bounded() {
        let after = [const { String::new() }; 3];
        let literals = ["ab", "cd", "ef"].map(String::from);
        let join = |limit| awk_concatenation(&after, &literals, limit);
        assert_eq!(join(6).as_deref(), Some("abcdef"));
        assert_eq!(join(5), None);
        assert_eq!(join(4), None);
    }

    #[test]
    fn sed_runs_the_operand_of_e() {
        for (script, expected) in [
            ("1e rm -rf /usr", "rm -rf /usr"),
            ("e x; y", "x; y"),
            ("s/a/b/;1,$e x", "x"),
            ("/a;e/p;e x", "x"),
            ("\\,a/,Ie x", "x"),
            ("/a/{p;e x\n}", "x"),
            ("a e no\ne x", "x"),
            ("s/a\\/e/b/g\n2!e x", "x"),
            ("/[/]/e x", "x"),
            ("/[^]/]/e x", "x"),
            ("s/[]/]\\//a/;e x", "x"),
            ("/a/{e x\n}", "x"),
            ("s/a/\\\\/e", OPAQUE),
            ("e", OPAQUE),
            ("s/.*/rm &/e", OPAQUE),
            ("s,a,b,ge;p", OPAQUE),
        ] {
            assert_eq!(sed_codes(script), [expected], "{script}");
        }
        for script in [
            "s/e/e/g",
            "s/a/e x/",
            "y/e/f/",
            "s/[/]/e/",
            "y/[/e/",
            "/e x/d",
            "a\\\ne",
            "s/a/b/w e",
            "/a\\/e x/p",
            "r a;e x",
            "s/a/\\/e/",
            "r e",
            "$!N;P;D",
            "\\",
            "s",
            "s/a",
            "",
        ] {
            assert!(sed_codes(script).is_empty(), "{script}");
        }
    }

    #[test]
    fn vim_runs_what_follows_a_bang() {
        for (command, expected) in [
            ("!rm x", "rm x"),
            (":silent !x", "x"),
            ("silent! !x", "x"),
            ("w !sudo tee f", "sudo tee f"),
            ("r!x", "x"),
            ("%!sort", "sort"),
            ("call system('x')", "x"),
            ("call system(\"x\")", "x"),
            ("call system(c)", OPAQUE),
            ("call systemlist('x')", "x"),
        ] {
            assert_eq!(vim_codes(command), [expected], "{command}");
        }
        for command in ["q!", "wq!", "g!/x/d", "set nu", ""] {
            assert!(vim_codes(command).is_empty(), "{command}");
        }
    }

    #[test]
    fn crontab_lines_lose_their_time_fields() {
        let text = "# * * * * x\nMAILTO=me\n*/5 *\t* * *  rm -rf /usr\n@reboot a\\%b\\c%in";
        assert_eq!(crontab_code(text), "rm -rf /usr\na%b\\c");
    }

    #[test]
    fn makefile_recipes_and_shell_calls_are_commands() {
        let text = "x: y; @a $$b\n\t@-c\nz:\nv := $(shell d $(e))$(shell f)\n";
        assert_eq!(makefile_code(text), "a $b\nc\nd $(e)\nf");
    }
}
