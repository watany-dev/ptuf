//! `core.injection.invisible-chars` — asks the user before the agent
//! ingests a file whose bytes carry characters that are invisible or
//! misleading to a human reviewer.
//!
//! Every other rule judges the *tool input* (a path string, a command
//! string). This is the first rule that opens the target file and
//! inspects its **contents**. The threat it covers: a file that looks
//! benign in a normal editor or code review can hide instructions from
//! the reviewer while still feeding them into the agent's context —
//! zero-width spaces, bidirectional (BiDi) overrides (the "Trojan
//! Source" attack), Unicode Tag characters (ASCII smuggling),
//! variation selectors (data smuggling), or raw C0/C1 control bytes.
//! When the agent reads such a file the hidden payload becomes an
//! indirect prompt injection.
//!
//! Scope: `Read` / `Edit` / `Grep`, path-bearing MCP tool calls, and what
//! a Bash line reads (see [`super::injection_reads`]) — i.e. the surfaces
//! that pull file contents into the transcript. `Write` / `apply_patch`
//! are out of scope because that content originates from the agent itself.
//!
//! Default is `Ask`, not `Deny`: legitimate files occasionally contain
//! a soft hyphen or a stray control byte. `hard_deny` is `false` so a
//! project can suppress the rule for an audited file via
//! `overrides.allow` in `.ptuf.yaml`.
//!
//! I/O is best-effort and fails open: a missing file, a permission
//! error, a non-regular file (directory / FIFO / device), or a binary
//! payload all yield `None` rather than blocking the call. Invalid
//! UTF-8 and stray NUL bytes do not end the scan: the agent's `Read`
//! renders them lossily and the rest of the text still reaches it. A
//! search too wide to be checked within [`Budget`] asks instead.
//!
//! A file up to `FULL_SCAN_BYTES` is scanned whole. A larger file is
//! scanned in `MAX_SCAN_BYTES` windows: its head, its tail, and the
//! line a `Read` `offset` points at.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::decision::{Decision, DecisionKind, Severity};
use crate::facts::Facts;
use crate::hook_input::HookInput;
use crate::reason;

use super::ConfigRule;
use super::injection_reads::bash_reads;
use super::injection_sources::{
    Budget, Filter, PSEUDO_DIRS, Source, TooMuch, expand_glob, git_output, walk,
};

/// `core.injection.invisible-chars` rule — see module docs.
pub(crate) struct InvisibleChars;

const RULE_ID: &str = "core.injection.invisible-chars";

/// Size of one scan window for a file larger than `FULL_SCAN_BYTES`.
/// Windows keep the PreToolUse hook fast even for multi-gigabyte files.
const MAX_SCAN_BYTES: u64 = 1_048_576;

/// Files up to this size are scanned end to end.
pub(super) const FULL_SCAN_BYTES: u64 = 8 * 1024 * 1024;

/// The smallest first buffer of the `grep`s in use.
const GREP_BUFFER_BYTES: u64 = 32_768;

/// How far into a large file ptuf counts newlines to find the line a
/// `Read` `offset` points at. Past this the offset window is skipped
/// (the head and tail windows still run).
const OFFSET_SEARCH_BYTES: u64 = 256 * 1024 * 1024;

/// A window is binary when at least 1 / `BINARY_JUNK_RATIO` of its
/// bytes are NUL or invalid UTF-8. A ratio, rather than "any NUL", so a
/// single planted byte cannot switch the scan off.
const BINARY_JUNK_RATIO: usize = 10;

/// ...and at least this many bytes, so a short text file with one or
/// two stray bytes is still scanned.
const BINARY_JUNK_MIN: usize = 8;

/// Which family of suspicious character was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Category {
    ZeroWidth,
    BidiControl,
    UnicodeTag,
    VariationSelector,
    ControlChar,
    LineSeparator,
}

impl Category {
    fn label(self) -> &'static str {
        match self {
            Self::ZeroWidth => "zero-width / invisible Unicode character",
            Self::BidiControl => "bidirectional (BiDi) control character",
            Self::UnicodeTag => "Unicode Tag character (ASCII smuggling)",
            Self::VariationSelector => "Unicode variation selector (used to smuggle hidden data)",
            Self::ControlChar => "C0/C1 control character",
            Self::LineSeparator => {
                "Unicode line / paragraph separator (renders as a line break in some \
                 editors and not in others)"
            },
        }
    }
}

/// First suspicious character located in a scanned file.
#[derive(Debug, Clone, Copy)]
struct Finding {
    category: Category,
    codepoint: u32,
    /// 1-based line, or `None` for a tail window whose line is unknown.
    line: Option<usize>,
    /// Byte offset of the character in the file.
    byte: u64,
}

/// Where a scanned buffer sits in its file.
#[derive(Debug, Clone, Copy)]
struct Origin {
    byte: u64,
    line: Option<usize>,
}

impl Origin {
    const START: Self = Self {
        byte: 0,
        line: Some(1),
    };
}

impl ConfigRule for InvisibleChars {
    fn id(&self) -> &str {
        RULE_ID
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn default_decision(&self) -> DecisionKind {
        DecisionKind::Ask
    }

    fn evaluate(&self, facts: &Facts, input: &HookInput) -> Option<Decision> {
        let problem = if let Some(bash) = &facts.bash {
            let command = input.posix_command().unwrap_or_default();
            bash_problem(&bash_reads(bash, &command), &mut Budget::new())?
        } else {
            let offset = read_offset(input);
            let finding = tool_targets(facts, input)
                .iter()
                .find_map(|path| scan_file(path, offset, None))?;
            describe("The file ptuf is about to read", &finding)
        };
        Some(Decision::Ask {
            rule_id: RULE_ID.into(),
            reason: build_reason(&problem),
        })
    }
}

/// What is wrong with the sources a Bash line reads, if anything.
fn bash_problem(sources: &[Source], budget: &mut Budget) -> Option<String> {
    let mut unchecked = false;
    for source in sources {
        match scan_source(source, budget) {
            Ok(Some(problem)) => return Some(problem),
            Ok(None) => {},
            Err(TooMuch) => unchecked = true,
        }
    }
    unchecked.then(|| {
        "The command reads more files, or more git output, than ptuf can check for \
         invisible characters before it runs. Hidden text in there would enter the \
         agent's context unseen."
            .to_owned()
    })
}

fn scan_source(source: &Source, budget: &mut Budget) -> Result<Option<String>, TooMuch> {
    let in_file = |path: &Path, filter: &Filter| {
        let finding = scan_file(path, None, filter.lines.as_ref())?;
        if filter.text_only && binary_prefix(path).is_some() {
            return None;
        }
        if filter
            .contains
            .as_ref()
            .is_some_and(|c| !may_contain(path, c))
        {
            return None;
        }
        // `{:?}` escapes what may be hidden in the name itself.
        Some(describe(
            &format!("The file {:?}", path.to_string_lossy()),
            &finding,
        ))
    };
    match source {
        Source::File(path) => Ok(in_file(path, &Filter::default())),
        Source::Tree(tree, filter) => walk(tree, filter, budget, &mut |path| in_file(path, filter)),
        Source::Glob(base, pattern, filter) => {
            for path in expand_glob(base, pattern, budget)? {
                if budget.file(&path, filter)?
                    && let Some(problem) = in_file(&path, filter)
                {
                    return Ok(Some(problem));
                }
            }
            Ok(None)
        },
        Source::Git(args) => {
            let out = without_diff_boms(&git_output(args, budget)?);
            Ok(scan_bytes(&out, Origin::START, None)
                .map(|finding| describe("The output of the git command", &finding)))
        },
        Source::TooMany => Err(TooMuch),
    }
}

/// A byte-order mark is fine at the start of a file, which in a patch is
/// after the `+`, `-` or blank of a line.
fn without_diff_boms(out: &[u8]) -> Vec<u8> {
    regex::bytes::Regex::new(r"(?m)^([-+ ]+)\u{FEFF}").map_or_else(
        |_| out.to_vec(),
        |bom| bom.replace_all(out, b"$1".as_slice()).into_owned(),
    )
}

/// How far into a file its first NUL is, if it is in the first buffer of
/// `grep`, which then takes the file for binary. After a later one it has
/// already printed lines.
pub(super) fn binary_prefix(path: &Path) -> Option<u64> {
    let mut buf = Vec::new();
    BufReader::with_capacity(4096, File::open(path).ok()?.take(GREP_BUFFER_BYTES))
        .read_until(0, &mut buf)
        .ok()?;
    buf.ends_with(&[0]).then_some(buf.len() as u64)
}

/// Whether a file [`scan_file`] could read has a match. One too large to be
/// read whole may have.
fn may_contain(path: &Path, pattern: &Regex) -> bool {
    let mut buf = Vec::new();
    let read =
        File::open(path).and_then(|file| file.take(FULL_SCAN_BYTES + 1).read_to_end(&mut buf));
    read.is_ok()
        && (buf.len() as u64 > FULL_SCAN_BYTES || pattern.is_match(&String::from_utf8_lossy(&buf)))
}

/// Files a tool other than Bash is about to pull into the agent's context.
fn tool_targets(facts: &Facts, input: &HookInput) -> Vec<PathBuf> {
    if matches!(
        input.tool_name.as_str(),
        "Read" | "Edit" | "MultiEdit" | "NotebookEdit" | "Grep"
    ) || input.is_mcp_tool()
    {
        return facts
            .paths
            .iter()
            .map(|p| p.canonical_or_raw.clone())
            .collect();
    }
    Vec::new()
}

/// Line a path tool starts reading at (`Read`'s `offset`).
fn read_offset(input: &HookInput) -> Option<u64> {
    input.tool_input.get("offset")?.as_u64()
}

/// Open a file and return the first suspicious character, or `None`
/// when the file is absent / binary / non-regular / unreadable. With
/// `lines`, only lines that match count.
fn scan_file(path: &Path, offset: Option<u64>, lines: Option<&Regex>) -> Option<Finding> {
    // Some files there block a reader forever, `/proc/kmsg` for one.
    let real = std::fs::canonicalize(path).ok()?;
    if PSEUDO_DIRS.iter().any(|dir| real.starts_with(dir)) {
        return None;
    }
    // `is_file()` rejects directories, FIFOs, and devices: opening a
    // FIFO and calling `read_to_end` would otherwise block forever.
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let len = meta.len();
    if len <= FULL_SCAN_BYTES {
        return scan_window(&mut file, Origin::START, FULL_SCAN_BYTES, lines);
    }
    if let Some(finding) = scan_window(&mut file, Origin::START, MAX_SCAN_BYTES, lines) {
        return Some(finding);
    }
    if let Some(origin) = offset.and_then(|line| locate_line(&mut file, line))
        && let Some(finding) = scan_window(&mut file, origin, MAX_SCAN_BYTES, lines)
    {
        return Some(finding);
    }
    let tail = Origin {
        byte: len - MAX_SCAN_BYTES,
        line: None,
    };
    scan_window(&mut file, tail, MAX_SCAN_BYTES, lines)
}

/// Read up to `cap` bytes from `origin.byte` and scan them.
fn scan_window(
    file: &mut File,
    origin: Origin,
    cap: u64,
    lines: Option<&Regex>,
) -> Option<Finding> {
    file.seek(SeekFrom::Start(origin.byte)).ok()?;
    let mut buf = Vec::new();
    file.by_ref().take(cap).read_to_end(&mut buf).ok()?;
    // Whether the last CR is part of a CRLF shows only in the next byte.
    if buf.ends_with(b"\r") {
        file.take(1).read_to_end(&mut buf).ok()?;
    }
    scan_bytes(&buf, origin, lines)
}

/// Byte position of the line a `Read` `offset` names. Agents disagree
/// on whether `offset` is 0- or 1-based, so the window starts one line
/// early to cover both.
fn locate_line(file: &mut File, offset: u64) -> Option<Origin> {
    let target = usize::try_from(offset.saturating_sub(1).max(1)).ok()?;
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut reader = file.take(OFFSET_SEARCH_BYTES);
    let mut chunk = vec![0u8; 64 * 1024];
    let mut line = 1usize;
    let mut base = 0u64;
    loop {
        if line == target {
            return Some(Origin {
                byte: base,
                line: Some(line),
            });
        }
        let n = reader.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        for idx in memchr::memchr_iter(b'\n', &chunk[..n]) {
            line += 1;
            if line == target {
                return Some(Origin {
                    byte: base + idx as u64 + 1,
                    line: Some(line),
                });
            }
        }
        base += n as u64;
    }
}

/// Scan a byte buffer lossily: invalid UTF-8 is skipped (the agent
/// sees U+FFFD there) and NUL is ignored, but the text on either side
/// is still inspected. Only a buffer that is mostly junk counts as
/// binary and is skipped. With `lines`, only lines that match count.
fn scan_bytes(buf: &[u8], origin: Origin, lines: Option<&Regex>) -> Option<Finding> {
    if looks_binary(buf) {
        return None;
    }
    let mut line = origin.line;
    let mut pos = 0usize;
    // The rest of a line that `lines` does not match.
    let mut skip_to = 0usize;
    // Whether the character before is one a variation selector can apply
    // to. The tail window of a large file does not show what came before.
    let mut has_base = origin.line.is_none();
    for chunk in buf.utf8_chunks() {
        for (idx, ch) in chunk.valid().char_indices() {
            let on_base = std::mem::replace(&mut has_base, is_selector_base(ch));
            if ch == '\n' {
                line = line.map(|n| n + 1);
                continue;
            }
            let at = pos + idx;
            if at < skip_to {
                continue;
            }
            let category = match ch {
                '\r' if buf.get(at + 1) != Some(&b'\n') => Some(Category::ControlChar),
                _ if is_variation_selector(ch) && !on_base => Some(Category::VariationSelector),
                _ => classify(ch, origin.byte == 0 && at == 0),
            };
            if let Some(category) = category {
                if let Some(lines) = lines {
                    let start = memchr::memrchr(b'\n', &buf[..at]).map_or(0, |i| i + 1);
                    let end = memchr::memchr(b'\n', &buf[at..]).map_or(buf.len(), |i| at + i);
                    if !lines.is_match(&String::from_utf8_lossy(&buf[start..end])) {
                        skip_to = end;
                        continue;
                    }
                }
                return Some(Finding {
                    category,
                    codepoint: u32::from(ch),
                    line,
                    byte: origin.byte + at as u64,
                });
            }
        }
        pos += chunk.valid().len() + chunk.invalid().len();
        has_base &= chunk.invalid().is_empty();
    }
    None
}

/// True when NUL and invalid-UTF-8 bytes make up at least
/// 1 / `BINARY_JUNK_RATIO` of the buffer and number at least
/// `BINARY_JUNK_MIN`.
fn looks_binary(buf: &[u8]) -> bool {
    let junk: usize = buf
        .utf8_chunks()
        .map(|c| c.invalid().len() + memchr::memchr_iter(0, c.valid().as_bytes()).count())
        .sum();
    junk >= BINARY_JUNK_MIN && junk * BINARY_JUNK_RATIO >= buf.len()
}

/// The selectors that emoji and Mongolian text use, one after a visible
/// character. Runs of them, and ones with nothing to apply to, carry data.
const fn is_variation_selector(ch: char) -> bool {
    matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{180B}'..='\u{180D}' | '\u{180F}')
}

fn is_selector_base(ch: char) -> bool {
    !(is_variation_selector(ch) || ch.is_whitespace() || ch.is_control() || ch == '\u{FEFF}')
}

/// Classify a single character by itself. `is_first_char` exempts a leading
/// U+FEFF, which is a legitimate byte-order mark at file start.
fn classify(ch: char, is_first_char: bool) -> Option<Category> {
    if ch == '\u{FEFF}' && is_first_char {
        return None;
    }
    match ch {
        // Zero-width / invisible format characters, including the
        // invisible math operators U+2061-2064 (U+2060 is WORD JOINER)
        // and U+034F COMBINING GRAPHEME JOINER.
        // U+206A-206F are the deprecated format controls, U+FFF9-FFFB
        // the interlinear annotation marks, U+1D173-1D17A the musical
        // beam/tie/slur/phrase formats, U+1BCA0-1BCA3 the shorthand
        // format controls, and U+17B4-17B5 the Khmer inherent vowels.
        // Unassigned Default_Ignorable code points (U+2065, U+FFF0-FFF8,
        // U+E0080-E00FF, U+E01F0-E0FFF) are hidden by renderers too.
        '\u{200B}'
        | '\u{200C}'
        | '\u{200D}'
        | '\u{2060}'..='\u{2065}'
        | '\u{206A}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{00AD}'
        | '\u{034F}'
        | '\u{17B4}'
        | '\u{17B5}'
        | '\u{180E}'
        | '\u{115F}'
        | '\u{1160}'
        | '\u{3164}'
        | '\u{FFA0}'
        // BRAILLE PATTERN BLANK, which looks like a space and is not one.
        | '\u{2800}'
        | '\u{FFF0}'..='\u{FFFB}'
        | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0080}'..='\u{E00FF}'
        | '\u{E01F0}'..='\u{E0FFF}' => Some(Category::ZeroWidth),
        // Strong BiDi overrides and isolates plus the directional marks
        // LRM / RLM / ALM (Trojan Source).
        '\u{202A}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}'
        | '\u{200E}'
        | '\u{200F}'
        | '\u{061C}' => Some(Category::BidiControl),
        // Unicode Tag block.
        '\u{E0000}'..='\u{E007F}' => Some(Category::UnicodeTag),
        // Variation Selectors Supplement — a data-smuggling vector. For
        // the other selectors see `is_variation_selector`.
        '\u{E0100}'..='\u{E01EF}' => Some(Category::VariationSelector),
        // C0 controls (TAB / LF allowed; CR and NUL handled in `scan_bytes`) and C1 controls.
        '\u{0001}'..='\u{0008}'
        | '\u{000B}'
        | '\u{000C}'
        | '\u{000E}'..='\u{001F}'
        | '\u{007F}'..='\u{009F}' => Some(Category::ControlChar),
        '\u{2028}' | '\u{2029}' => Some(Category::LineSeparator),
        _ => None,
    }
}

/// True for a character the scan reports anywhere but at the start of a file.
pub(crate) fn is_hidden(ch: char) -> bool {
    classify(ch, false).is_some()
}

/// `subject` names what holds the character.
fn describe(subject: &str, finding: &Finding) -> String {
    let location = match finding.line {
        Some(line) => format!("on line {line}"),
        None => format!("at byte offset {}", finding.byte),
    };
    format!(
        "{subject} contains a {} (U+{:04X}) {location}. A character \
         like this is invisible or misleading to a human reviewer but still enters the \
         agent's context, so a file that looks benign in review can carry hidden \
         instructions (an indirect prompt-injection / Trojan Source attack).",
        finding.category.label(),
        finding.codepoint,
    )
}

fn build_reason(problem: &str) -> String {
    reason::build(
        RULE_ID,
        problem,
        &[
            "Ask the user to inspect the file with a hex viewer (e.g. `xxd`) before proceeding.",
            "Operate on a cleaned copy with the hidden characters stripped.",
            "If the characters are legitimate for this file, suppress this rule for it via \
             `overrides.allow` in `.ptuf.yaml`.",
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::injection_reads::HEX_DUMP_HEADS;
    use crate::testing::bash_path;
    use tempfile::TempDir;

    fn evaluate_for(input: &HookInput) -> Option<Decision> {
        let facts = crate::facts::extract(input);
        InvisibleChars.evaluate(&facts, input)
    }

    fn read_input(path: &Path) -> HookInput {
        HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({ "file_path": path.to_string_lossy() }),
        }
    }

    fn write_file(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).expect("write temp file");
        path
    }

    fn assert_ask(input: &HookInput) {
        let result = evaluate_for(input);
        assert!(
            matches!(&result, Some(Decision::Ask { rule_id, .. }) if rule_id == RULE_ID),
            "expected Ask, got {result:?}",
        );
    }

    fn assert_silent(input: &HookInput) {
        let result = evaluate_for(input);
        assert!(result.is_none(), "expected None, got {result:?}");
    }

    #[test]
    fn grep_over_a_file_with_hidden_chars_asks() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "notes.txt", "hello\u{200B}world\n".as_bytes());
        let input = HookInput {
            tool_name: "Grep".into(),
            tool_input: serde_json::json!({ "pattern": ".", "path": path.to_string_lossy() }),
        };
        assert_ask(&input);
    }

    #[test]
    fn a_line_is_matched_without_its_line_breaks() {
        let blank = Regex::new("(?m)^$").expect("regex");
        let scan = |text: &str| scan_bytes(text.as_bytes(), Origin::START, Some(&blank));
        assert!(scan("a\nx\u{200B}y\nb\n").is_none());
    }

    #[test]
    fn asks_for_every_tool_that_runs_a_command() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "a.txt", "x\u{200B}y\n".as_bytes());
        for (tool, command) in [
            ("Monitor", format!("grep -n x < '{}'", path.display())),
            ("PowerShell", format!("Get-Content '{}'", path.display())),
        ] {
            assert_ask(&HookInput {
                tool_name: tool.into(),
                tool_input: serde_json::json!({ "command": command }),
            });
        }
    }

    #[test]
    fn asks_for_unicode_category_representatives() {
        let dir = TempDir::new().expect("tempdir");
        let cases: &[(&str, &[u8])] = &[
            ("zwsp.txt", "hello\u{200B}world\n".as_bytes()),
            ("bidi.txt", "let admin = \u{202E}true;\n".as_bytes()),
            ("tag.txt", "ok\u{E0041}\n".as_bytes()),
            ("c0.txt", b"alpha\x07beta\n"),
            ("lrm.txt", "head\u{200E}tail\n".as_bytes()),
            ("rlm.txt", "head\u{200F}tail\n".as_bytes()),
            ("alm.txt", "head\u{061C}tail\n".as_bytes()),
            ("func.txt", "a\u{2061}b\n".as_bytes()),
            ("times.txt", "a\u{2062}b\n".as_bytes()),
            ("plus.txt", "a\u{2064}b\n".as_bytes()),
            ("cgj.txt", "a\u{034F}b\n".as_bytes()),
            ("vs-lo.txt", "x\u{E0100}y\n".as_bytes()),
            ("vs-hi.txt", "x\u{E01EF}y\n".as_bytes()),
        ];
        for (name, bytes) in cases {
            let path = write_file(&dir, name, bytes);
            assert_ask(&read_input(&path));
        }
    }

    #[test]
    fn allows_clean_file() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "clean.txt", b"plain text\twith tab\nand newline\n");
        assert_silent(&read_input(&path));
    }

    #[test]
    fn allows_leading_bom() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "bom.txt", "\u{FEFF}clean content\n".as_bytes());
        assert_silent(&read_input(&path));
    }

    #[test]
    fn asks_for_bom_not_at_start() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "mid.txt", "head\u{FEFF}tail\n".as_bytes());
        assert_ask(&read_input(&path));
    }

    #[test]
    fn silent_for_missing_file() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("does-not-exist.txt");
        assert_silent(&read_input(&path));
    }

    #[test]
    fn silent_for_directory() {
        let dir = TempDir::new().expect("tempdir");
        assert_silent(&read_input(dir.path()));
    }

    #[test]
    fn silent_for_binary_with_nul() {
        // Mostly NUL: a real binary blob, so its stray multibyte
        // sequences are not reported.
        let dir = TempDir::new().expect("tempdir");
        let mut bytes = vec![0u8; 64];
        bytes.extend_from_slice(b"head\xe2\x80\x8btail");
        let path = write_file(&dir, "blob.dat", &bytes);
        assert_silent(&read_input(&path));
    }

    #[test]
    fn asks_despite_single_nul() {
        // #326: one trailing NUL must not switch the scan off.
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "c.txt", b"hello\xe2\x80\x8bworld\n\x00");
        assert_ask(&read_input(&path));
    }

    #[test]
    fn asks_after_leading_invalid_utf8() {
        // #326: an invalid byte before the payload must not hide it.
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "b.txt", b"\xff\nhello\xe2\x80\x8bworld\n");
        assert_ask(&read_input(&path));
    }

    #[test]
    fn asks_for_invisible_between_invalid_bytes() {
        let dir = TempDir::new().expect("tempdir");
        let mut bytes = b"latin1 caf\xe9 text\n".to_vec();
        bytes.extend_from_slice("x\u{2062}y\n".as_bytes());
        bytes.push(0xFE);
        let path = write_file(&dir, "mixed2.txt", &bytes);
        assert_ask(&read_input(&path));
    }

    #[test]
    fn silent_for_invalid_utf8() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "raw.dat", &[0xFF, 0xFE, 0xFD]);
        assert_silent(&read_input(&path));
    }

    #[test]
    fn asks_for_invisible_before_invalid_utf8() {
        // Valid-UTF-8 prefix carries a ZWSP; the trailing invalid byte
        // is dropped but the finding in the prefix still surfaces.
        let dir = TempDir::new().expect("tempdir");
        let mut bytes = "x\u{200B}y".as_bytes().to_vec();
        bytes.push(0xFF);
        let path = write_file(&dir, "mixed.dat", &bytes);
        assert_ask(&read_input(&path));
    }

    #[test]
    fn a_file_name_does_not_make_a_file_binary() {
        // #550.
        let dir = TempDir::new().expect("tempdir");
        for name in ["z.bin", "z.BIN", "z.a", "z.lib", "z.node", "z.png"] {
            let path = write_file(&dir, name, "x\u{200B}y".as_bytes());
            assert_ask(&read_input(&path));
            assert_ask(&bash(&format!("cat {}", bash_path(&path))));
        }
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01".to_vec();
        png.extend_from_slice(b"\x08\x02\0\0\0\x90\x77\x53\xde");
        assert_silent(&read_input(&write_file(&dir, "real.png", &png)));
    }

    #[test]
    fn asks_for_edit_tool() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "edit.txt", "data\u{200D}more\n".as_bytes());
        let input = HookInput {
            tool_name: "Edit".into(),
            tool_input: serde_json::json!({ "file_path": path.to_string_lossy() }),
        };
        assert_ask(&input);
    }

    #[test]
    fn asks_for_mcp_tool() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "mcp.txt", "value\u{2066}end\n".as_bytes());
        let input = HookInput {
            tool_name: "mcp__filesystem__read_file".into(),
            tool_input: serde_json::json!({ "path": path.to_string_lossy() }),
        };
        assert_ask(&input);
    }

    #[test]
    fn silent_for_write_tool() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "out.txt", "hidden\u{200B}payload\n".as_bytes());
        let input = HookInput {
            tool_name: "Write".into(),
            tool_input: serde_json::json!({ "file_path": path.to_string_lossy() }),
        };
        assert_silent(&input);
    }

    #[test]
    fn silent_for_non_path_tool() {
        let input = HookInput {
            tool_name: "Glob".into(),
            tool_input: serde_json::json!({ "pattern": "**/*.rs" }),
        };
        assert_silent(&input);
    }

    fn bash(cmd: &str) -> HookInput {
        HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({ "command": cmd }),
        }
    }

    #[test]
    fn asks_for_bash_cat() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "feed.txt", "before\u{200B}after\n".as_bytes());
        assert_ask(&bash(&format!("cat {}", bash_path(&path))));
    }

    #[test]
    fn silent_for_bash_clean_cat() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "ok.txt", b"nothing hidden here\n");
        assert_silent(&bash(&format!("cat {}", bash_path(&path))));
    }

    #[test]
    fn silent_for_bash_non_reader_head() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "rm.txt", "hidden\u{200B}\n".as_bytes());
        assert_silent(&bash(&format!("rm {}", bash_path(&path))));
    }

    #[test]
    fn asks_for_bash_wrapper() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "wrap.txt", "wrapped\u{202E}payload\n".as_bytes());
        assert_ask(&bash(&format!("bash -c 'cat {}'", bash_path(&path))));
    }

    #[test]
    fn asks_for_bash_sudo_cat() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "sudo.txt", "x\u{2060}y\n".as_bytes());
        assert_ask(&bash(&format!("sudo cat {}", bash_path(&path))));
    }

    #[test]
    fn silent_for_bash_without_command() {
        let input = HookInput {
            tool_name: "Bash".into(),
            tool_input: serde_json::json!({}),
        };
        assert_silent(&input);
    }

    #[test]
    fn asks_for_invisible_past_first_mib() {
        // #328: files up to FULL_SCAN_BYTES are scanned whole.
        let dir = TempDir::new().expect("tempdir");
        let mut bytes = vec![b'a'; 1024 * 1024 + 512 * 1024];
        bytes.extend_from_slice("\u{200B}".as_bytes());
        let path = write_file(&dir, "huge.txt", &bytes);
        assert_ask(&read_input(&path));
    }

    fn large_file_with_payload_at(dir: &TempDir, name: &str, payload_line: usize) -> PathBuf {
        // Lines of 16 bytes; the file is well past FULL_SCAN_BYTES.
        let lines = usize::try_from(FULL_SCAN_BYTES / 16).expect("fits") + 200_000;
        let mut bytes = Vec::with_capacity(lines * 16 + 32);
        for n in 1..=lines {
            if n == payload_line {
                bytes.extend_from_slice("payload\u{200B}hidden\n".as_bytes());
            } else {
                bytes.extend_from_slice(b"aaaaaaaaaaaaaaa\n");
            }
        }
        write_file(dir, name, &bytes)
    }

    #[test]
    fn asks_for_invisible_at_read_offset_in_large_file() {
        // #328: the payload sits in the middle of a large file, outside
        // the head and tail windows; `Read` with `offset` still finds it.
        let dir = TempDir::new().expect("tempdir");
        let line = 300_000;
        let path = large_file_with_payload_at(&dir, "mid.txt", line);
        assert_silent(&read_input(&path));
        assert_ask(&HookInput {
            tool_name: "Read".into(),
            tool_input: serde_json::json!({
                "file_path": path.to_string_lossy(),
                "offset": line,
                "limit": 10,
            }),
        });
    }

    #[test]
    fn asks_for_invisible_in_tail_of_large_file() {
        let dir = TempDir::new().expect("tempdir");
        let lines = usize::try_from(FULL_SCAN_BYTES / 16).expect("fits") + 200_000;
        let path = large_file_with_payload_at(&dir, "tail.txt", lines - 3);
        let finding = scan_file(&path, None, None).expect("tail window finding");
        assert_eq!(finding.line, None);
        assert!(build_reason(&describe("The file", &finding)).contains("byte offset"));
    }

    #[test]
    fn asks_for_invisible_within_scan_cap() {
        let dir = TempDir::new().expect("tempdir");
        let mut bytes = "\u{200B}".as_bytes().to_vec();
        bytes.extend(std::iter::repeat_n(b'a', 2 * 1024 * 1024));
        let path = write_file(&dir, "huge2.txt", &bytes);
        assert_ask(&read_input(&path));
    }

    #[test]
    fn metadata_matches_design() {
        assert_eq!(InvisibleChars.id(), RULE_ID);
        assert_eq!(InvisibleChars.severity(), Severity::High);
        assert_eq!(InvisibleChars.default_decision(), DecisionKind::Ask);
        assert!(InvisibleChars.overridable());
        assert!(!InvisibleChars.hard_deny());
    }

    #[test]
    fn reason_names_category_and_line() {
        let finding = Finding {
            category: Category::BidiControl,
            codepoint: 0x202E,
            line: Some(7),
            byte: 99,
        };
        let text = build_reason(&describe("The file", &finding));
        assert!(text.contains("core.injection.invisible-chars"));
        assert!(text.contains("U+202E"));
        assert!(text.contains("line 7"));
        assert!(text.contains("BiDi"));
    }

    #[test]
    fn only_lines_that_match_count() {
        let a = Regex::new("a+").expect("regex");
        let scan = |text: &str| scan_bytes(text.as_bytes(), Origin::START, Some(&a));
        for text in [
            "x\u{200B}\nba\n",
            "a\nx\u{200B}\u{200B}y",
            "xyz\u{200B}\naa",
            "",
            "a",
        ] {
            assert!(scan(text).is_none(), "{text:?}");
        }
        let finding = scan("a\n\u{200B}x\u{200B}\nx\u{200B}a\n").expect("finding");
        assert_eq!((finding.line, finding.byte), (Some(3), 11));
        assert!(scan("\u{200B}x a").is_some());
    }

    #[test]
    fn a_file_too_large_to_read_whole_may_contain_anything() {
        let dir = TempDir::new().expect("tempdir");
        let len = usize::try_from(FULL_SCAN_BYTES).expect("fits");
        let b = Regex::new("b+").expect("regex");
        for (len, want) in [(1, false), (len, false), (len + 1, true)] {
            let path = write_file(&dir, "f", &vec![b'a'; len]);
            assert_eq!(may_contain(&path, &b), want, "{len}");
        }
        assert!(may_contain(&write_file(&dir, "f", b"ab"), &b));
        assert!(!may_contain(&dir.path().join("missing"), &b));
    }

    #[test]
    fn a_nul_in_the_first_buffer_makes_a_file_binary() {
        let dir = TempDir::new().expect("tempdir");
        let first = usize::try_from(GREP_BUFFER_BYTES).expect("fits");
        for (at, want) in [(0, Some(1)), (first - 1, Some(first as u64)), (first, None)] {
            let mut bytes = vec![b'a'; first + 1];
            bytes[at] = 0;
            assert_eq!(binary_prefix(&write_file(&dir, "f", &bytes)), want, "{at}");
        }
        assert_eq!(binary_prefix(&dir.path().join("missing")), None);
    }

    #[test]
    fn byte_order_marks_in_a_patch_are_fine() {
        let scan = |text: &str| {
            let text = without_diff_boms(text.as_bytes());
            scan_bytes(&text, Origin::START, None)
        };
        for text in ["@@\n+\u{FEFF}using", "\n-\u{FEFF}a", "x\n \u{FEFF}a"] {
            assert!(scan(text).is_none(), "{text:?}");
        }
        for text in ["\n+a\u{FEFF}", "a\n\u{FEFF}", "\n+\u{200B}"] {
            assert!(scan(text).is_some(), "{text:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_files_are_not_opened() {
        // Regular files that hold control characters or block.
        assert!(scan_file(Path::new("/proc/self/cmdline"), None, None).is_none());
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "z", "\u{200B}".as_bytes());
        let roundabout = format!("/proc/self/root{}", path.display());
        assert!(scan_file(Path::new(&roundabout), None, None).is_some());
    }

    #[test]
    fn asks_when_not_everything_can_be_checked() {
        let dir = TempDir::new().expect("tempdir");
        for name in ["a", "b"] {
            write_file(&dir, name, b"clean");
        }
        let hidden = write_file(&dir, "hidden", "a\u{200B}b".as_bytes());
        let sources = |cmd: &str| {
            let cmd = format!("cd {} && {cmd}", bash_path(dir.path()));
            bash_reads(&crate::facts::shell::parse(&cmd), &cmd)
        };
        let problem = |cmd: &str, files| {
            bash_problem(
                &sources(cmd),
                &mut Budget {
                    files,
                    ..Budget::new()
                },
            )
        };
        assert_eq!(problem("cat [ab]", 2), None);
        for cmd in ["cat [ab]", "grep -r clean ."] {
            let text = problem(cmd, 1).expect("asks");
            assert!(text.contains("more files"), "{text}");
        }
        // What was found is worth more than what was not checked.
        let cmd = format!("cat [ab] {}", bash_path(&hidden));
        let text = problem(&cmd, 1).expect("asks");
        assert!(text.contains("U+200B"), "{text}");
    }

    #[test]
    fn silent_for_bash_hex_dump_heads() {
        let dir = TempDir::new().expect("tempdir");
        for head in ["xxd", "od", "hexdump"] {
            let path = write_file(&dir, &format!("{head}.txt"), "x\u{200B}y\n".as_bytes());
            assert_silent(&bash(&format!("{head} {}", bash_path(&path))));
        }
    }

    #[test]
    fn asks_for_bash_absolute_path_reader_head() {
        // Reader heads must match on basename: /bin/cat is still cat.
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "abs.txt", "x\u{200B}y\n".as_bytes());
        assert_ask(&bash(&format!("/bin/cat {}", bash_path(&path))));
    }

    #[test]
    fn silent_for_bash_absolute_path_hex_dump_head() {
        // The hex-dump exclusion must survive basename matching too.
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "abs-xxd.txt", "x\u{200B}y\n".as_bytes());
        assert_silent(&bash(&format!("/usr/bin/xxd {}", bash_path(&path))));
    }

    #[test]
    fn silent_for_bash_sudo_xxd() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "sudo-xxd.txt", "a\u{200B}b\n".as_bytes());
        assert_silent(&bash(&format!("sudo xxd {}", bash_path(&path))));
    }

    #[test]
    fn asks_for_bash_head_still_fires() {
        // `head` is a reader head but not a hex dumper, so the exclusion
        // must not over-reach.
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "head.txt", "x\u{200B}y\n".as_bytes());
        assert_ask(&bash(&format!("head {}", bash_path(&path))));
    }

    #[test]
    fn asks_for_directional_marks() {
        let dir = TempDir::new().expect("tempdir");
        for (name, ch) in [
            ("lrm.txt", '\u{200E}'),
            ("rlm.txt", '\u{200F}'),
            ("alm.txt", '\u{061C}'),
        ] {
            let path = write_file(&dir, name, format!("head{ch}tail\n").as_bytes());
            assert_ask(&read_input(&path));
        }
    }

    #[test]
    fn asks_for_invisible_math_operators() {
        let dir = TempDir::new().expect("tempdir");
        for (name, ch) in [
            ("func.txt", '\u{2061}'),
            ("times.txt", '\u{2062}'),
            ("plus.txt", '\u{2064}'),
        ] {
            let path = write_file(&dir, name, format!("a{ch}b\n").as_bytes());
            assert_ask(&read_input(&path));
        }
    }

    #[test]
    fn asks_for_variation_selector_supplement() {
        let dir = TempDir::new().expect("tempdir");
        for (name, ch) in [("vs-lo.txt", '\u{E0100}'), ("vs-hi.txt", '\u{E01EF}')] {
            let path = write_file(&dir, name, format!("x{ch}y\n").as_bytes());
            assert_ask(&read_input(&path));
        }
    }

    #[test]
    fn asks_for_new_categories_via_bash_and_mcp() {
        // A new category must fire on every ingestion surface, not just
        // the `Read` path.
        let dir = TempDir::new().expect("tempdir");
        let bash_file = write_file(&dir, "bash-new.txt", "x\u{200E}y\n".as_bytes());
        assert_ask(&bash(&format!("cat {}", bash_path(&bash_file))));

        let mcp_path = write_file(&dir, "mcp-new.txt", "x\u{E0100}y\n".as_bytes());
        assert_ask(&HookInput {
            tool_name: "mcp__filesystem__read_file".into(),
            tool_input: serde_json::json!({ "path": mcp_path.to_string_lossy() }),
        });
    }

    #[test]
    fn allows_standard_variation_selectors() {
        // One U+FE00-FE0F after a character is an emoji sequence.
        let dir = TempDir::new().expect("tempdir");
        for (name, ch) in [("vs00.txt", '\u{FE00}'), ("vs0f.txt", '\u{FE0F}')] {
            let path = write_file(&dir, name, format!("emoji\u{2764}{ch}\n").as_bytes());
            assert_silent(&read_input(&path));
        }
    }

    #[test]
    fn a_variation_selector_is_fine_once_on_a_character() {
        // #556.
        let scan = |text: &str| scan_bytes(text.as_bytes(), Origin::START, None);
        for text in [
            "\u{2764}\u{FE0F} a\u{FE00}b\u{FE0F}",
            "1\u{FE0F}\u{20E3}",
            "\u{1820}\u{180B}\u{1820}\u{180C}\u{1820}\u{180D}\u{1820}\u{180F}",
        ] {
            assert!(scan(text).is_none(), "{text:?}");
        }
        for (text, byte) in [
            ("a\u{FE0F}\u{FE00}", 4),
            ("\u{1820}\u{180B}\u{180F}", 6),
            ("\u{1820}\u{180D}\u{FE0F}", 6),
            ("\u{FE0F}a", 0),
            ("\u{180B}a", 0),
            ("a\n\u{FE00}", 2),
            ("a \u{FE00}", 2),
            ("a\0\u{FE00}", 2),
            ("\u{FEFF}\u{FE00}", 3),
        ] {
            let finding = scan(text).expect("finding");
            assert_eq!(finding.category, Category::VariationSelector);
            assert_eq!(finding.byte, byte, "{text:?}");
        }
        assert!(scan_bytes(b"a\xff\xef\xb8\x8f", Origin::START, None).is_some());
        // The tail window does not show what came before it.
        let tail = Origin {
            byte: 10,
            line: None,
        };
        assert!(scan_bytes("\u{FE0F}a".as_bytes(), tail, None).is_none());
        assert!(scan_bytes("\u{FE0F}\u{FE0F}".as_bytes(), tail, None).is_some());
    }

    #[test]
    fn a_carriage_return_is_fine_before_a_line_feed() {
        let scan = |text: &str| scan_bytes(text.as_bytes(), Origin::START, None);
        assert!(scan("a\r\n\r\nb\r\n").is_none());
        for (text, byte) in [("safe\rHIDDEN", 4), ("a\r\r\n", 1), ("a\r\nb\r", 4)] {
            let finding = scan(text).expect("finding");
            assert_eq!(finding.category, Category::ControlChar);
            assert_eq!((finding.codepoint, finding.byte), (0x0D, byte), "{text:?}");
        }
    }

    #[test]
    fn a_line_break_may_span_the_end_of_a_window() {
        let dir = TempDir::new().expect("tempdir");
        for (rest, want) in [("\r\nb", None), ("\rb", Some(3)), ("\r", Some(3))] {
            let path = write_file(&dir, "f", format!("aaa{rest}").as_bytes());
            let mut file = File::open(&path).expect("open");
            let finding = scan_window(&mut file, Origin::START, 4, None);
            assert_eq!(finding.map(|f| f.byte), want, "{rest:?}");
        }
    }

    #[test]
    fn braille_blank_is_invisible() {
        let scan = |text: &str| scan_bytes(text.as_bytes(), Origin::START, None);
        let finding = scan("a\u{2800}b").expect("finding");
        assert_eq!(finding.category, Category::ZeroWidth);
        assert!(scan("\u{2801}\u{27FF}\u{3000}\u{00A0}").is_none());
    }

    #[test]
    fn allows_codepoints_adjacent_to_new_ranges() {
        // Visible neighbours of the flagged ranges must not fire.
        let dir = TempDir::new().expect("tempdir");
        for (name, ch) in [
            ("past-format.txt", '\u{2070}'),
            ("before-anchor.txt", '\u{FFEE}'),
            ("past-anchor.txt", '\u{FFFC}'),
            ("before-music.txt", '\u{1D172}'),
            ("past-music.txt", '\u{1D17B}'),
            ("khmer.txt", '\u{17B6}'),
            ("past-tags.txt", '\u{E1000}'),
        ] {
            let path = write_file(&dir, name, format!("x{ch}y\n").as_bytes());
            assert_silent(&read_input(&path));
        }
    }

    #[test]
    fn asks_for_default_ignorable_catalog_additions() {
        // #327.
        let dir = TempDir::new().expect("tempdir");
        for ch in [
            '\u{2065}',
            '\u{206A}',
            '\u{206F}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{E0090}',
            '\u{E01F0}',
            '\u{E0FFF}',
        ] {
            let name = format!("di-{:X}.txt", u32::from(ch));
            let path = write_file(&dir, &name, format!("x{ch}y\n").as_bytes());
            assert_ask(&read_input(&path));
        }
    }

    #[test]
    fn bom_after_leading_invalid_byte_is_not_exempt() {
        // Only a BOM at byte 0 of the file is a byte-order mark.
        let finding = scan_bytes(b"\xff\xef\xbb\xbfx", Origin::START, None).expect("finding");
        assert_eq!(finding.codepoint, 0xFEFF);
        assert_eq!(finding.byte, 1);
        let mid = Origin {
            byte: 10,
            line: None,
        };
        assert!(scan_bytes("\u{FEFF}x".as_bytes(), mid, None).is_some());
    }

    #[test]
    fn finding_byte_counts_valid_and_invalid_bytes() {
        let finding = scan_bytes("ab\u{fffd}".as_bytes(), Origin::START, None);
        assert!(finding.is_none());
        let mut bytes = b"ab\xffc".to_vec();
        bytes.extend_from_slice("\u{200B}".as_bytes());
        let finding = scan_bytes(&bytes, Origin::START, None).expect("finding");
        assert_eq!(finding.byte, 4);
        let origin = Origin {
            byte: 100,
            line: Some(7),
        };
        let finding = scan_bytes(&bytes, origin, None).expect("finding");
        assert_eq!(finding.byte, 104);
        assert_eq!(finding.line, Some(7));
    }

    #[test]
    fn finding_line_counts_newlines_before_it() {
        let finding =
            scan_bytes("a\nb\nc\u{200B}".as_bytes(), Origin::START, None).expect("finding");
        assert_eq!(finding.line, Some(3));
        assert_eq!(finding.byte, 5);
    }

    #[test]
    fn locate_line_finds_byte_of_line_past_first_chunk() {
        // 10-byte lines; line 6601 starts at byte 66000, beyond the
        // 64 KiB read chunk. `offset` 6602 targets line 6601.
        let dir = TempDir::new().expect("tempdir");
        let path = write_file(&dir, "lines.txt", &b"123456789\n".repeat(7000));
        let mut file = File::open(&path).expect("open");
        let origin = locate_line(&mut file, 6602).expect("found");
        assert_eq!(origin.byte, 66_000);
        assert_eq!(origin.line, Some(6601));
        let origin = locate_line(&mut file, 3).expect("found");
        assert_eq!(origin.byte, 10);
        assert!(locate_line(&mut file, 9000).is_none());
    }

    #[test]
    fn line_separators_are_their_own_category() {
        for ch in ['\u{2028}', '\u{2029}'] {
            let text = format!("a{ch}b");
            let finding = scan_bytes(text.as_bytes(), Origin::START, None).expect("finding");
            assert_eq!(finding.category, Category::LineSeparator);
        }
    }

    #[test]
    fn reason_names_variation_selector_category() {
        let finding = Finding {
            category: Category::VariationSelector,
            codepoint: 0xE0100,
            line: Some(3),
            byte: 42,
        };
        let text = build_reason(&describe("The file", &finding));
        assert!(text.contains("core.injection.invisible-chars"));
        assert!(text.contains("U+E0100"));
        assert!(text.contains("line 3"));
        assert!(text.contains("variation selector"));
    }

    use crate::testing::proptest::richer_hook_input;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_evaluate_never_panics(input in richer_hook_input()) {
            let facts = crate::facts::extract(&input);
            let _ = InvisibleChars.evaluate(&facts, &input);
        }

        #[test]
        fn pbt_only_emits_ask_with_correct_id(input in richer_hook_input()) {
            let facts = crate::facts::extract(&input);
            if let Some(decision) = InvisibleChars.evaluate(&facts, &input) {
                match decision {
                    Decision::Ask { rule_id, .. } => prop_assert_eq!(rule_id, RULE_ID),
                    other => prop_assert!(false, "expected Ask, got {other:?}"),
                }
            }
        }

        // Printable ASCII plus TAB / LF / CRLF never trips the scanner.
        #[test]
        fn pbt_clean_ascii_never_flagged(text in "([ -~\n\t]|\r\n){0,256}") {
            prop_assert!(scan_bytes(text.as_bytes(), Origin::START, None).is_none());
        }

        // #326: one NUL or invalid byte anywhere in a text buffer never
        // hides a ZWSP elsewhere in it.
        #[test]
        fn pbt_single_junk_byte_never_hides_payload(
            text in "[ -~\n]{16,256}",
            junk in prop_oneof![Just(0u8), 0x80u8..=0xFF],
            junk_at in any::<prop::sample::Index>(),
            payload_at in any::<prop::sample::Index>(),
        ) {
            // Junk first, so it can never land inside the payload.
            let mut bytes = text.into_bytes();
            let at = junk_at.index(bytes.len() + 1);
            bytes.insert(at, junk);
            let at = payload_at.index(bytes.len() + 1);
            bytes.splice(at..at, "\u{200B}".bytes());
            prop_assert!(scan_bytes(&bytes, Origin::START, None).is_some());
        }

        // The scanner never panics for arbitrary byte buffers.
        #[test]
        fn pbt_scan_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = scan_bytes(&bytes, Origin::START, None);
        }

        // A hex-dump head yields no scan candidates regardless of its
        // arguments, so the rule can never fire on `xxd` / `od` /
        // `hexdump`.
        #[test]
        fn pbt_hex_dump_heads_yield_no_candidates(
            idx in 0usize..HEX_DUMP_HEADS.len(),
            args in proptest::collection::vec("[a-zA-Z0-9_./-]{1,12}", 0..4),
        ) {
            let cmd = format!("{} {}", HEX_DUMP_HEADS[idx], args.join(" "));
            let input = bash(&cmd);
            let facts = crate::facts::extract(&input);
            prop_assert!(bash_reads(facts.bash.as_ref().expect("bash facts"), &cmd).is_empty());
        }

        // One standard variation selector per visible character never trips
        // the scanner — emoji variation sequences must not be flagged.
        #[test]
        fn pbt_standard_variation_selectors_never_flagged(
            text in "([!-~][\u{FE00}-\u{FE0F}]?| ){0,256}",
        ) {
            prop_assert!(scan_bytes(text.as_bytes(), Origin::START, None).is_none());
        }

        // Of two selectors in a row, one is always reported.
        #[test]
        fn pbt_selector_runs_are_flagged(
            before in "[ -~\n]{0,64}",
            run in "[\u{FE00}-\u{FE0F}\u{180B}-\u{180D}\u{180F}]{2,8}",
            after in "[ -~\n]{0,64}",
        ) {
            let text = format!("{before}{run}{after}");
            prop_assert!(scan_bytes(text.as_bytes(), Origin::START, None).is_some());
        }
    }
}
