//! Parameter expansion operators (`${X:-w}`, `${X%p}`, `${!X}`, …): how a
//! word splits into them, and what they make of a known value.

use crate::self_paths::match_one;

/// A part of a parsed word.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Piece<'a> {
    /// Text to keep, plain `$NAME` / `${NAME}` included.
    Text(&'a str),
    /// `${…}` with an operator, `!` or a subscript, and its source.
    Param(Param<'a>, &'a str),
    /// The body of `$(…)` or `` `…` ``, and its source.
    Output(&'a str, &'a str),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Param<'a> {
    /// `${!NAME}`: the value names the variable meant.
    pub(super) indirect: bool,
    /// With the subscript, if there is one (`F[0]`).
    pub(super) name: &'a str,
    pub(super) op: Op<'a>,
}

/// The operator and its operands, which may hold expansions themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op<'a> {
    Plain,
    /// `-` and `=`.
    Default {
        if_empty: bool,
        assigns: bool,
        word: &'a str,
    },
    /// `+`
    Alternative {
        if_empty: bool,
        word: &'a str,
    },
    /// `#`, `##`, `%`, `%%`
    Trim {
        suffix: bool,
        longest: bool,
        pattern: &'a str,
    },
    /// `/`, `//`, `/#`, `/%`
    Replace {
        mode: Replace,
        pattern: &'a str,
        with: &'a str,
    },
    /// `:OFFSET` and `:OFFSET:LENGTH`
    Slice(&'a str, Option<&'a str>),
    /// `^`, `^^`, `,`, `,,`, `@U`, `@u`, `@L`
    Case {
        upper: bool,
        all: bool,
    },
    /// `^PATTERN`, `@E` and `@P`.
    Unread,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Replace {
    First,
    All,
    Prefix,
    Suffix,
}

/// Length of the name `text` starts with, a subscript included.
fn name_len(text: &str) -> usize {
    let len = super::shell::var_name_len(text);
    let subscript = text[len..].strip_prefix('[').and_then(|t| t.find(']'));
    len + subscript.map_or(0, |end| end + 2)
}

/// Whether [`split`] may find anything but text in `word`.
pub(super) fn has_operator(word: &str) -> bool {
    word.contains('`')
        || word.match_indices('$').any(|(at, _)| {
            let after = &word[at + 1..];
            after.starts_with('(')
                || after
                    .strip_prefix('{')
                    .is_some_and(|body| !body[name_len(body)..].starts_with('}'))
        })
}

/// The names in every `${X:+w}` of `word`, at any depth.
pub(super) fn alternative_names(word: &str) -> impl Iterator<Item = &str> {
    word.match_indices("${").filter_map(|(at, open)| {
        let body = &word[at + open.len()..];
        let (name, op) = body.split_at(name_len(body));
        let op = op.strip_prefix(':').unwrap_or(op);
        (!name.is_empty() && op.starts_with('+')).then_some(name)
    })
}

impl Param<'_> {
    /// Whether it stands for all operands or elements.
    pub(super) fn names_list(&self) -> bool {
        matches!(self.name, "@" | "*") || self.name.ends_with("[@]") || self.name.ends_with("[*]")
    }
}

/// Whether `word` ends inside a `${…}`.
pub(super) fn is_open(word: &str) -> bool {
    let bytes = word.as_bytes();
    let mut i = 0;
    while let Some(at) = word[i..].find("${") {
        // `$${` is the PID and a brace.
        let dollars = bytes[i..=i + at].iter().rev();
        if dollars.take_while(|b| **b == b'$').count() % 2 == 0 {
            i += at + 2;
            continue;
        }
        let Some(close) = super::shell::find_param_close(bytes, i + at + 2) else {
            return true;
        };
        i = close;
    }
    false
}

/// Whether nothing but expansions make up `word`, so that it may vanish or
/// become several words.
pub(super) fn is_whole_expansion(word: &str) -> bool {
    let pieces = split(word);
    !pieces.is_empty() && !pieces.iter().any(|p| matches!(p, Piece::Text(_)))
}

/// Split `word`. What cannot be read stays text.
pub(super) fn split(word: &str) -> Vec<Piece<'_>> {
    let bytes = word.as_bytes();
    let mut out = Vec::new();
    let mut text_start = 0;
    let mut i = 0;
    while let Some(rest @ [_, ..]) = bytes.get(i..) {
        let (end, piece) = match rest {
            // The PID; the second `$` opens nothing.
            [b'$', b'$', ..] => {
                i += 2;
                continue;
            },
            // Arithmetic has no text of its own.
            [b'$', b'(', rest @ ..] => {
                let Some(close) = super::shell::find_group_close(bytes, i + 2) else {
                    break;
                };
                let source = &word[i..=close];
                let body = &word[i + 2..close];
                let output = rest.first() != Some(&b'(');
                (close + 1, output.then_some(Piece::Output(body, source)))
            },
            [b'$', b'{', ..] => {
                let Some(close) = super::shell::find_param_close(bytes, i + 2) else {
                    break;
                };
                let source = &word[i..=close];
                let param = read_param(&word[i + 2..close]);
                (close + 1, param.map(|p| Piece::Param(p, source)))
            },
            [b'`', ..] => {
                let Some(end) = super::shell::skip_backquoted(bytes, i + 1) else {
                    break;
                };
                // The lexer has already taken the backslashes out.
                let body = &word[i + 1..end - 1];
                (end, Some(Piece::Output(body, &word[i..end])))
            },
            _ => {
                i += 1;
                continue;
            },
        };
        if let Some(piece) = piece {
            if text_start < i {
                out.push(Piece::Text(&word[text_start..i]));
            }
            out.push(piece);
            text_start = end;
        }
        i = end;
    }
    if text_start < word.len() {
        out.push(Piece::Text(&word[text_start..]));
    }
    out
}

/// The inside of `${…}`, or `None` for a plain `${NAME}` and for forms that
/// do not name a value (`${#X}`, `${!prefix*}`, `${X@Q}`).
fn read_param(body: &str) -> Option<Param<'_>> {
    let (indirect, body) = match body.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    let (name, op) = body.split_at(name_len(body));
    if name.is_empty() || op.is_empty() && !indirect {
        return None;
    }
    let op = read_op(op)?;
    Some(Param { indirect, name, op })
}

fn read_op(op: &str) -> Option<Op<'_>> {
    let Some(first) = op.chars().next() else {
        return Some(Op::Plain);
    };
    let (if_empty, rest) = match op.strip_prefix(':') {
        Some(rest) => (true, rest),
        None => (false, op),
    };
    match rest.chars().next() {
        Some(c @ ('-' | '=')) => {
            return Some(Op::Default {
                if_empty,
                assigns: c == '=',
                word: &rest[1..],
            });
        },
        Some('+') => {
            return Some(Op::Alternative {
                if_empty,
                word: &rest[1..],
            });
        },
        // The shell stops when there is no value.
        Some('?') => return Some(Op::Plain),
        _ => {},
    }
    let arg = &op[first.len_utf8()..];
    match first {
        ':' => Some(match arg.split_once(':') {
            Some((offset, len)) => Op::Slice(offset, Some(len)),
            None => Op::Slice(arg, None),
        }),
        '#' | '%' => {
            let longest = arg.strip_prefix(first);
            Some(Op::Trim {
                suffix: first == '%',
                longest: longest.is_some(),
                pattern: longest.unwrap_or(arg),
            })
        },
        '/' => {
            let mode = match arg.chars().next() {
                Some('/') => Replace::All,
                Some('#') => Replace::Prefix,
                Some('%') => Replace::Suffix,
                _ => Replace::First,
            };
            let arg = &arg[usize::from(mode != Replace::First)..];
            let (pattern, with) = split_replacement(arg);
            Some(Op::Replace {
                mode,
                pattern,
                with,
            })
        },
        '^' | ',' => {
            let all = arg.starts_with(first);
            Some(if arg.len() == usize::from(all) {
                Op::Case {
                    upper: first == '^',
                    all,
                }
            } else {
                Op::Unread
            })
        },
        '@' => match arg {
            "U" | "L" => Some(Op::Case {
                upper: arg == "U",
                all: true,
            }),
            "u" => Some(Op::Case {
                upper: true,
                all: false,
            }),
            "E" | "P" => Some(Op::Unread),
            _ => None,
        },
        _ => None,
    }
}

/// `PATTERN/WITH` at the first `/` outside an expansion.
fn split_replacement(arg: &str) -> (&str, &str) {
    let mut depth = 0_usize;
    let mut escaped = false;
    for (at, c) in arg.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        match c {
            '\\' => escaped = true,
            '{' | '(' => depth += 1,
            '}' | ')' => depth = depth.saturating_sub(1),
            '/' if depth == 0 => return (&arg[..at], &arg[at + 1..]),
            _ => {},
        }
    }
    (arg, "")
}

pub(super) fn change_case(value: &str, upper: bool, all: bool) -> String {
    let change = |text: &str| {
        if upper {
            text.to_uppercase()
        } else {
            text.to_lowercase()
        }
    };
    let first = value.chars().next().map_or(0, char::len_utf8);
    let (head, tail) = value.split_at(if all { value.len() } else { first });
    change(head) + tail
}

/// The value of an arithmetic expression that is a plain number.
pub(super) fn number(text: &str) -> Option<isize> {
    match text.trim() {
        "" => Some(0),
        digits => digits.parse().ok(),
    }
}

/// `${X:OFFSET:LENGTH}`. Empty where bash reports an error.
pub(super) fn slice(value: &str, offset: isize, len: Option<isize>) -> String {
    let chars: Vec<char> = value.chars().collect();
    // A negative number counts from the end.
    let position = |n: isize, from: usize| {
        if n < 0 {
            chars.len().checked_sub(n.unsigned_abs())
        } else {
            Some(from.saturating_add(n.unsigned_abs()).min(chars.len()))
        }
    };
    let start = position(offset, 0);
    let end = start.and_then(|start| len.map_or(Some(chars.len()), |len| position(len, start)));
    let range = start
        .zip(end)
        .and_then(|(start, end)| chars.get(start..end));
    range.unwrap_or_default().iter().collect()
}

/// What one match of `pattern` in `value` costs, in units of [`Replace`]
/// and [`Op::Trim`] work: a pattern without wildcards is a text search.
pub(super) fn match_cost(value: &str, pattern: &str) -> usize {
    if is_literal(pattern) {
        return 0;
    }
    value
        .len()
        .saturating_mul(value.len())
        .saturating_mul(pattern.len())
        / 16
}

fn is_literal(pattern: &str) -> bool {
    !pattern.contains(['*', '?', '['])
}

/// `\c` is a plain `c` in a pattern, and in the text that replaces it.
fn unescape(text: &str, in_pattern: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let Some(next) = chars.next_if(|_| c == '\\') else {
            out.push(c);
            continue;
        };
        if in_pattern && matches!(next, '*' | '?' | '[') {
            out.extend(['[', next, ']']);
        } else {
            out.push(next);
        }
    }
    out
}

/// Extended patterns (`@(a|b)`) are only read by some shells.
pub(super) fn is_extglob(pattern: &str) -> bool {
    ["@(", "+(", "!(", "?(", "*("]
        .iter()
        .any(|open| pattern.contains(open))
}

/// Lengths, in characters, of the prefixes of `text` that `pattern`
/// matches, shortest first.
fn prefix_matches(pattern: &[char], text: &[char]) -> Vec<usize> {
    // Positions in `pattern` the text read so far can have reached.
    let mut at = vec![false; pattern.len() + 1];
    at[0] = true;
    let mut out = Vec::new();
    for read in 0..=text.len() {
        // `*` may match nothing.
        for p in 0..pattern.len() {
            at[p + 1] |= at[p] && pattern[p] == '*';
        }
        if at[pattern.len()] {
            out.push(read);
        }
        let Some(&c) = text.get(read) else {
            break;
        };
        let mut next = vec![false; pattern.len() + 1];
        for p in (0..pattern.len()).filter(|p| at[*p]) {
            if pattern[p] == '*' {
                next[p] = true;
            } else if let Some(after) = match_one(pattern, p, c) {
                next[after] = true;
            }
        }
        at = next;
    }
    out
}

pub(super) fn trim(value: &str, pattern: &str, suffix: bool, longest: bool) -> String {
    let pattern = unescape(pattern, true);
    let pattern = pattern.as_str();
    if is_literal(pattern) {
        let rest = if suffix {
            value.strip_suffix(pattern)
        } else {
            value.strip_prefix(pattern)
        };
        return rest.unwrap_or(value).to_string();
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let chars: Vec<char> = value.chars().collect();
    if suffix {
        let reaches_end = |start: &usize| {
            prefix_matches(&pattern, &chars[*start..]).last() == Some(&(chars.len() - start))
        };
        let start = if longest {
            (0..=chars.len()).find(reaches_end)
        } else {
            (0..=chars.len()).rev().find(reaches_end)
        };
        return chars[..start.unwrap_or(chars.len())].iter().collect();
    }
    let matches = prefix_matches(&pattern, &chars);
    let end = if longest {
        matches.last()
    } else {
        matches.first()
    };
    chars[end.copied().unwrap_or(0)..].iter().collect()
}

pub(super) fn replace(value: &str, pattern: &str, with: &str, mode: Replace) -> String {
    let (pattern, with) = (unescape(pattern, true), unescape(with, false));
    let (pattern, with) = (pattern.as_str(), with.as_str());
    if pattern.is_empty() {
        return match mode {
            Replace::Prefix => format!("{with}{value}"),
            Replace::Suffix => format!("{value}{with}"),
            Replace::First | Replace::All => value.to_string(),
        };
    }
    if value.is_empty() && pattern.chars().all(|c| c == '*') {
        return with.to_string();
    }
    if is_literal(pattern) {
        return match mode {
            Replace::First => value.replacen(pattern, with, 1),
            Replace::All => value.replace(pattern, with),
            Replace::Prefix => value
                .strip_prefix(pattern)
                .map_or_else(|| value.to_string(), |rest| format!("{with}{rest}")),
            Replace::Suffix => value
                .strip_suffix(pattern)
                .map_or_else(|| value.to_string(), |rest| format!("{rest}{with}")),
        };
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let longest = prefix_matches(&pattern, &chars[i..]).last().copied();
        let found = longest.filter(|len| match mode {
            Replace::Prefix => i == 0,
            Replace::Suffix => i + len == chars.len(),
            Replace::First | Replace::All => true,
        });
        let Some(len) = found else {
            out.push(chars[i]);
            i += 1;
            continue;
        };
        out.push_str(with);
        i += len;
        if mode != Replace::All {
            break;
        }
    }
    out.extend(&chars[i..]);
    out
}

#[cfg(test)]
// `${X:-a}` looks like a format string with a debug argument.
#[allow(clippy::literal_string_with_formatting_args)]
mod tests {
    use super::*;

    #[test]
    fn split_finds_what_can_be_evaluated() {
        let param = |name, op| Param {
            indirect: false,
            name,
            op,
        };
        let default = Op::Default {
            if_empty: true,
            assigns: false,
            word: "${Y%z}",
        };
        assert_eq!(
            split("a${X:-${Y%z}}b$Z"),
            [
                Piece::Text("a"),
                Piece::Param(param("X", default), "${X:-${Y%z}}"),
                Piece::Text("b$Z"),
            ]
        );
        assert_eq!(
            split("$(echo a)`echo b`"),
            [
                Piece::Output("echo a", "$(echo a)"),
                Piece::Output("echo b", "`echo b`"),
            ]
        );
        assert_eq!(
            split("${F[0]:?}"),
            [Piece::Param(param("F[0]", Op::Plain), "${F[0]:?}")]
        );
        for text in [
            "$X", "${X}", "${#X}", "${!X*}", "${X@Q}", "$((1+2))", "$${X%a}", "$(echo", "`echo",
            "${X%", "${}", "${F[0}",
        ] {
            assert_eq!(split(text), [Piece::Text(text)], "{text}");
        }
        assert_eq!(split(""), []);
    }

    #[test]
    fn word_tests() {
        for word in ["${X%a}", "a$(b)", "`b`", "${!X}", "${F[0]%a}"] {
            assert!(has_operator(word), "{word}");
        }
        for word in ["a", "$X", "${X}", "a$", "{X%a}"] {
            assert!(!has_operator(word), "{word}");
        }
        for word in ["${X:-", "a${X%$Y", "${X}${Y", "$$${X", "aaaa$${b${X"] {
            assert!(is_open(word), "{word}");
        }
        for word in ["${X}", "$${X", "a", "${X:-${Y}}", "$${X}${Y}", "${X}$${Y"] {
            assert!(!is_open(word), "{word}");
        }
        assert!(is_whole_expansion("${X:-a}$(b)"));
        for word in ["a${X:-a}", "${X:-a}a", "", "$X"] {
            assert!(!is_whole_expansion(word), "{word}");
        }
        let names = |word| alternative_names(word).collect::<Vec<_>>();
        assert_eq!(names("${X:+a}${Y:-${Z+b}}$W+a${V:-+}"), ["X", "Z"]);
        for pattern in ["@(a)", "+(a)", "!(a)", "?(a)", "*(a)"] {
            assert!(is_extglob(pattern), "{pattern}");
        }
        assert!(!is_extglob("*.a") && !is_extglob("(a)"));
    }

    #[test]
    fn matching_is_paid_for_only_with_wildcards() {
        assert_eq!(match_cost("aaaaaaaa", "a"), 0);
        for pattern in ["*a", "?a", "[a"] {
            assert_eq!(match_cost("aaaaaaaa", pattern), 8, "{pattern}");
        }
    }
}
