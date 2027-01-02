//! Where a secret value ends.
//!
//! The redactor's patterns find where a value starts; this module finds its
//! end, which is the end of the shell word: quotes, escapes and bare text
//! glued together. Text inside quotes is read again as its own shell text, so
//! a value in `bash -c "…"` ends where that inner word ends.
//!
//! Commands inside `$(…)` stay readable. Masking them would hide what was run
//! (`KEY=$(cat ~/.ssh/id_rsa)`) from the log.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;

/// Nesting beyond this is masked without being read.
const MAX_DEPTH: usize = 32;

/// Start of a value. `key` is where the name in front of it starts: when that
/// is the first thing in a quoted word, the whole word belongs to the value
/// (`"Authorization: Bearer a b"`).
#[derive(Clone, Copy, Debug)]
pub(super) struct Lead {
    pub(super) key: usize,
    pub(super) value: usize,
}

impl Lead {
    pub(super) const fn at(value: usize) -> Self {
        Self { key: value, value }
    }
}

/// Byte ranges of `text` the values cover, without the quotes that stay
/// around them. `leads` must be in text order.
pub(super) fn value_ranges(text: &str, leads: &[Lead]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    if !leads.is_empty() {
        View::new(text.as_bytes()).walk(leads, 0, &mut out);
    }
    out
}

/// Replace every range with `mask`. Overlapping and touching ranges share one.
pub(super) fn mask_ranges(text: &str, mut ranges: Vec<Range<usize>>, mask: &str) -> String {
    ranges.sort_unstable_by_key(|r| r.start);
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    let mut open = false;
    for range in ranges {
        if !open || range.start > done {
            out.push_str(&text[done..range.start]);
            out.push_str(mask);
            open = true;
        }
        done = done.max(range.end);
    }
    out.push_str(&text[done..]);
    out
}

/// The words of the command that go on from `start`, up to a redirection or the
/// end of the command: the operands of an `echo`.
pub(super) fn operand_ranges(text: &str, start: usize) -> Vec<Range<usize>> {
    let view = View::new(text.as_bytes());
    let mut out = Vec::new();
    let mut i = start;
    while let Some(c) = view.bytes.get(i) {
        if matches!(c, b' ' | b'\t') {
            i += 1;
            continue;
        }
        let word = word(&view.bytes, i, true);
        if word.end == i {
            break;
        }
        view.push(i..word.end, &word.commands, &mut out);
        i = word.end;
    }
    out
}

/// What takes a quoted `NAME=a b` as data. Anywhere else it may be a script
/// that starts with an assignment (`bash -c "TOKEN=a rm -rf /"`), and masking
/// all of it would hide the command.
static TAKES_ASSIGNMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?-u)(?:\b(?:export|declare|typeset|local|readonly|echo|printf)\s[^;|&\n]*|\b(?:docker|podman)\s[^;|&\n]*\s-e\s*|\bcurl\b[^;|&\n]*\s-[dF]\s*|\s--(?:env|build-arg|data[a-z-]*|form[a-z-]*|from-literal|set[a-z-]*)[\s=]*)$",
    )
    .ok()
});

/// Whether the quoted `NAME=` between `before` and `after` may start a script.
/// An option (`"--token=a b"`) and a query string (`"h/?key=a b"`) do not.
fn may_be_script(before: &[u8], name: &[u8], after: &[u8]) -> bool {
    if !name.ends_with(b"=") || name[0] == b'-' || name.iter().any(|c| matches!(c, b'?' | b'&')) {
        return false;
    }
    let tail = &before[before.len().saturating_sub(256)..];
    after.trim_ascii_start().starts_with(b"|")
        || !TAKES_ASSIGNMENT
            .as_ref()
            .is_some_and(|re| re.is_match(tail))
}

/// Shell text and where each byte sits in the original. Inside double quotes
/// the escapes are already removed, so positions are not contiguous there.
struct View<'a> {
    bytes: Cow<'a, [u8]>,
    /// One entry per byte plus the end; empty when `base` is enough.
    map: Vec<usize>,
    base: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// One byte, an escape or `${…}`.
    Plain,
    /// `'…'` and `$'…'`.
    Single,
    Double,
    /// `$(…)` and backticks.
    Command,
}

/// One unit of a shell word. `inner` is the text between its delimiters.
struct Piece {
    kind: Kind,
    inner: Range<usize>,
    end: usize,
}

struct Word {
    end: usize,
    /// Commands inside the word.
    commands: Vec<Range<usize>>,
}

impl<'a> View<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes: Cow::Borrowed(bytes),
            map: Vec::new(),
            base: 0,
        }
    }

    fn at(&self, i: usize) -> usize {
        self.map.get(i).copied().unwrap_or(self.base + i)
    }

    fn slice(&self, range: Range<usize>) -> View<'_> {
        View {
            map: self
                .map
                .get(range.start..=range.end)
                .map(<[usize]>::to_vec)
                .unwrap_or_default(),
            base: self.base + range.start,
            bytes: Cow::Borrowed(&self.bytes[range]),
        }
    }

    /// The contents of `"…"` with the escapes of that level removed.
    fn unescape(&self, range: Range<usize>) -> View<'_> {
        let mut bytes = Vec::with_capacity(range.len());
        let mut map = Vec::with_capacity(range.len() + 1);
        let mut i = range.start;
        while i < range.end {
            let escaped = self.bytes[i] == b'\\'
                && i + 1 < range.end
                && matches!(self.bytes[i + 1], b'"' | b'\\' | b'$' | b'`');
            bytes.push(self.bytes[i + usize::from(escaped)]);
            map.push(self.at(i));
            i += 1 + usize::from(escaped);
        }
        map.push(self.at(range.end));
        View {
            bytes: Cow::Owned(bytes),
            map,
            base: 0,
        }
    }

    /// Position in this view of the original offset `at`.
    fn find(&self, at: usize) -> usize {
        if self.map.is_empty() {
            at.saturating_sub(self.base)
        } else {
            self.map.partition_point(|&m| m < at)
        }
    }

    /// Mask `range` except for `commands`.
    fn push(&self, range: Range<usize>, commands: &[Range<usize>], out: &mut Vec<Range<usize>>) {
        let mut from = range.start;
        for command in commands.iter().filter(|c| c.end > range.start) {
            let gap = from..command.start.max(from);
            // Quotes around a command are not a secret.
            if self.bytes[gap.clone()].iter().any(|b| *b != b'"') {
                out.push(self.at(gap.start)..self.at(gap.end));
            }
            from = command.end;
        }
        let quotes_only =
            !commands.is_empty() && self.bytes[from..range.end].iter().all(|b| *b == b'"');
        if from < range.end && !quotes_only {
            out.push(self.at(from)..self.at(range.end));
        }
    }

    /// Mask the value of every lead. `leads` hold original offsets inside this
    /// view. Returns whether the last value runs to the end of the view.
    fn walk(&self, leads: &[Lead], depth: usize, out: &mut Vec<Range<usize>>) -> bool {
        let b = &*self.bytes;
        if depth > MAX_DEPTH {
            if let Some(lead) = leads.first() {
                self.push(self.find(lead.value)..b.len(), &[], out);
            }
            return true;
        }
        let mut leads = leads;
        let mut heredocs: Vec<Heredoc> = Vec::new();
        // End of the word that was masked last.
        let mut word_end = 0;
        let mut i = 0;
        while let Some(lead) = leads.first() {
            if i >= b.len() {
                break;
            }
            if b[i] == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace() || b[i - 1] == b';') {
                let end = line_end(b, i);
                leads = self.walk_lines(i..end, leads, depth, out);
                i = end;
                continue;
            }
            if b[i] == b'<' && b[i..].starts_with(b"<<") {
                if let Some((heredoc, end)) = Heredoc::parse(b, i)
                    && self.find(lead.value) >= end
                {
                    heredocs.push(heredoc);
                    i = end;
                    continue;
                }
                // Step over `<<<` as a whole.
                if b[i..].starts_with(b"<<<") && self.find(lead.value) >= i + 3 {
                    i += 3;
                    continue;
                }
            }
            if b[i] == b'\n' && !heredocs.is_empty() {
                // A value that would start at the newline is empty.
                leads = &leads[leads.partition_point(|l| self.find(l.value) <= i)..];
                i += 1;
                for heredoc in std::mem::take(&mut heredocs) {
                    let body = heredoc.body(b, i);
                    leads = self.walk_lines(body.clone(), leads, depth, out);
                    i = body.end;
                }
                continue;
            }

            let piece = piece(b, i, 0);
            let count = leads.partition_point(|l| self.find(l.value) < piece.end);
            let (here, rest) = leads.split_at(count);
            leads = rest;
            let (outside, inside) = if piece.kind == Kind::Plain {
                (here, &here[..0])
            } else {
                here.split_at(here.partition_point(|l| self.find(l.value) < piece.inner.start))
            };
            for lead in outside {
                let start = self.find(lead.value);
                self.push_word(start, &mut word_end, out);
            }
            if let (Some(first), Some(last)) = (inside.first(), inside.last()) {
                let inner = &piece.inner;
                // `don't set KEY='a b'`: the apostrophe pairs with the quote
                // that opens the value.
                if piece.kind == Kind::Single
                    && self.find(last.value) == inner.end
                    && i > 0
                    && b[i - 1].is_ascii_alphabetic()
                {
                    self.push_word(inner.end, &mut word_end, out);
                }
                let view = if piece.kind == Kind::Double {
                    self.unescape(inner.clone())
                } else {
                    self.slice(inner.clone())
                };
                let mut open = view.walk(inside, depth + 1, out);
                if piece.kind != Kind::Command {
                    let (key, value) = (self.find(first.key), self.find(first.value));
                    let first_word = key >= inner.start
                        && !b[inner.start..key]
                            .iter()
                            .any(|c| c.is_ascii_whitespace() || matches!(c, b';' | b'|'));
                    if first_word
                        && !may_be_script(&b[..i], &b[inner.start..value], &b[piece.end..])
                    {
                        let commands = if piece.kind == Kind::Double {
                            commands_in(b, inner.clone())
                        } else {
                            Vec::new()
                        };
                        self.push(value..inner.end, &commands, out);
                        open = true;
                    }
                    // `"TOKEN=a"b`
                    if open && piece.end < b.len() {
                        self.push_word(piece.end, &mut word_end, out);
                    }
                }
            }
            i = piece.end;
        }
        b.len() <= word_end || !leads.is_empty()
    }

    /// Mask the word that runs from `start`, unless that was already done.
    fn push_word(&self, start: usize, word_end: &mut usize, out: &mut Vec<Range<usize>>) {
        if start >= *word_end {
            let word = word(&self.bytes, start, false);
            self.push(start..word.end, &word.commands, out);
            *word_end = word.end;
        }
    }

    /// Heredoc bodies and comments: quotes need not pair up, so every line
    /// starts unquoted. A value may still span lines. Returns the leads behind
    /// `range`.
    fn walk_lines<'l>(
        &self,
        range: Range<usize>,
        leads: &'l [Lead],
        depth: usize,
        out: &mut Vec<Range<usize>>,
    ) -> &'l [Lead] {
        let (mut here, rest) =
            leads.split_at(leads.partition_point(|l| self.find(l.value) < range.end));
        // Reading every line to the end of a long body would be quadratic, so
        // at some point values stop at their own line.
        let mut budget = range.len().saturating_mul(32);
        while let Some(lead) = here.first() {
            let value = self.find(lead.value);
            let start = self.bytes[range.start..value]
                .iter()
                .rposition(|c| *c == b'\n')
                .map_or(range.start, |n| range.start + n + 1);
            let line = line_end(&self.bytes, value).min(range.end);
            let (on_line, next) =
                here.split_at(here.partition_point(|l| self.find(l.value) <= line));
            here = next;
            let end = if budget >= range.end - start {
                budget -= range.end - start;
                range.end
            } else {
                line
            };
            self.slice(start..end).walk(on_line, depth + 1, out);
        }
        rest
    }
}

fn line_end(b: &[u8], from: usize) -> usize {
    b[from..]
        .iter()
        .position(|c| *c == b'\n')
        .map_or(b.len(), |n| from + n)
}

struct Heredoc {
    delimiter: Vec<u8>,
    strip_tabs: bool,
}

impl Heredoc {
    /// `<<WORD`, `<<-WORD`, `<<'WORD'` at `i`, and where the operator ends.
    fn parse(b: &[u8], i: usize) -> Option<(Self, usize)> {
        let mut j = i + 2;
        let strip_tabs = b.get(j) == Some(&b'-');
        j += usize::from(strip_tabs);
        while matches!(b.get(j), Some(b' ' | b'\t')) {
            j += 1;
        }
        let start = j;
        while b
            .get(j)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'\'' | b'"' | b'\\'))
        {
            j += 1;
        }
        let delimiter: Vec<u8> = b[start..j]
            .iter()
            .copied()
            .filter(|c| !matches!(c, b'\'' | b'"' | b'\\'))
            .collect();
        (!delimiter.is_empty()).then_some((
            Self {
                delimiter,
                strip_tabs,
            },
            j,
        ))
    }

    /// From `start` to the delimiter line, or to the end without one.
    fn body(&self, b: &[u8], start: usize) -> Range<usize> {
        let mut line = start;
        while line < b.len() {
            let end = line_end(b, line);
            let mut text = &b[line..end];
            while self.strip_tabs && text.first() == Some(&b'\t') {
                text = &text[1..];
            }
            if text == self.delimiter {
                return start..line;
            }
            line = end + 1;
        }
        start..b.len().max(start)
    }
}

/// The shell word at `i`, or an array `(…)`. A `strict` word also ends at
/// brackets and redirections. Those are kept in a value, which may be from text
/// that is no shell code.
fn word(b: &[u8], i: usize, strict: bool) -> Word {
    let mut array = !strict && b.get(i) == Some(&b'(');
    let mut commands = Vec::new();
    let mut end = i + usize::from(array);
    while end < b.len() {
        if array && b[end] == b')' {
            array = false;
            end += 1;
            continue;
        }
        if !array && (b[end].is_ascii_whitespace() || matches!(b[end], b';' | b'|' | b'&')) {
            break;
        }
        if strict && matches!(b[end], b'(' | b')' | b'<' | b'>') {
            break;
        }
        let piece = piece(b, end, 0);
        match piece.kind {
            Kind::Command if is_command(b, &piece) => commands.push(end..piece.end),
            Kind::Double => commands.extend(commands_in(b, piece.inner)),
            Kind::Plain | Kind::Single | Kind::Command => {},
        }
        end = piece.end;
    }
    Word { end, commands }
}

/// Whether `piece` holds a command, which stays readable. An unclosed `$(` is
/// a part of the value, and backticks around a single word are a JavaScript
/// string (`` token = `VALUE` ``) more often than a command.
fn is_command(b: &[u8], piece: &Piece) -> bool {
    let inner = &piece.inner;
    piece.kind == Kind::Command
        && inner.end < piece.end
        && (b[inner.start - 1] == b'(' || b[inner.clone()].iter().any(u8::is_ascii_whitespace))
}

/// Commands directly inside the double-quoted `range`.
fn commands_in(b: &[u8], range: Range<usize>) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut i = range.start;
    while i < range.end {
        let piece = quoted_piece(b, i, 0);
        if is_command(b, &piece) {
            out.push(i..piece.end);
        }
        i = piece.end;
    }
    out
}

/// The unit at `i` inside double quotes, where `'` and `"` are not special.
fn quoted_piece(b: &[u8], i: usize, depth: usize) -> Piece {
    match b[i] {
        b'\\' | b'`' | b'$' => piece_at(b, i, depth, true),
        _ => plain(i + 1),
    }
}

const fn plain(end: usize) -> Piece {
    Piece {
        kind: Kind::Plain,
        inner: end..end,
        end,
    }
}

fn piece(b: &[u8], i: usize, depth: usize) -> Piece {
    piece_at(b, i, depth, false)
}

/// The unit at `i`. A delimiter that never closes takes the rest.
fn piece_at(b: &[u8], i: usize, depth: usize, quoted: bool) -> Piece {
    let len = b.len();
    let region = |kind, start: usize, close: Option<usize>| Piece {
        kind,
        inner: start..close.unwrap_or(len),
        end: close.map_or(len, |c| c + 1),
    };
    if depth > MAX_DEPTH {
        return plain(len);
    }
    match (b[i], b.get(i + 1)) {
        (b'\\', _) => plain((i + 2).min(len)),
        (b'\'', _) => region(Kind::Single, i + 1, unescaped(b, i + 1, b'\'', false)),
        (b'$', Some(b'\'')) if !quoted => {
            region(Kind::Single, i + 2, unescaped(b, i + 2, b'\'', true))
        },
        (b'`', _) => region(Kind::Command, i + 1, unescaped(b, i + 1, b'`', true)),
        (b'"', _) => {
            let mut j = i + 1;
            while j < len && b[j] != b'"' {
                j = quoted_piece(b, j, depth + 1).end;
            }
            region(Kind::Double, i + 1, (j < len).then_some(j))
        },
        (b'$', Some(b'(')) => region(Kind::Command, i + 2, closing(b, i + 2, b')', depth, false)),
        (b'$', Some(b'{')) => {
            plain(closing(b, i + 2, b'}', depth, quoted).map_or(len, |close| close + 1))
        },
        _ => plain(i + 1),
    }
}

fn unescaped(b: &[u8], from: usize, close: u8, escapes: bool) -> Option<usize> {
    let mut i = from;
    while i < b.len() {
        if b[i] == close {
            return Some(i);
        }
        i += if escapes && b[i] == b'\\' { 2 } else { 1 };
    }
    None
}

/// The `close` that pairs with a bracket opened before `from`.
fn closing(b: &[u8], from: usize, close: u8, depth: usize, quoted: bool) -> Option<usize> {
    let mut i = from;
    let mut parens = 0_usize;
    while i < b.len() {
        match b[i] {
            c if c == close && parens == 0 => return Some(i),
            b'(' if close == b')' => parens += 1,
            b')' if close == b')' => parens -= 1,
            _ => {},
        }
        i = if quoted && b[i] == b'\'' {
            i + 1
        } else {
            piece_at(b, i, depth + 1, quoted).end
        };
    }
    None
}
