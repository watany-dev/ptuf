//! Arguments of a tool whose schema ptuf does not know: an MCP tool, or a
//! built-in one that no adapter maps.
//!
//! The only hint is how the arguments are named, so a key counts by its
//! words (`old_path`, `oldPath` and `path` all end in `path`), at any depth.

use serde_json::Value;

use crate::facts::parallel::quote;
use crate::facts::url::percent_decode;

/// Last words of a key that holds a path.
const PATH_WORDS: &[&str] = &[
    "path",
    "paths",
    "filepath",
    "filepaths",
    "file",
    "files",
    "filename",
    "filenames",
    "dir",
    "dirs",
    "directory",
    "directories",
    "folder",
    "folders",
    "notebook",
    "cwd",
    "workdir",
    "uri",
    "uris",
];

/// Keys that often hold a path, but only as the whole name: `redirect_to`
/// and `valid_from` do not.
const PATH_KEYS: &[&str] = &[
    "target",
    "targets",
    "dest",
    "destination",
    "destinations",
    "src",
    "source",
    "sources",
    "from",
    "to",
    "location",
    "locations",
    "items",
];

/// Words of a key that says where the tool works or puts things, rather than
/// what it takes away.
const PLACE_WORDS: &[&str] = &[
    "cwd",
    "workdir",
    "work",
    "working",
    "workspace",
    "dest",
    "destination",
    "destinations",
    "to",
    "new",
    "repo",
    "repository",
    "project",
    "root",
    "base",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Path,
    /// A glob of files (`glob`, `include`).
    Glob,
    /// A glob of files or a regular expression.
    Pattern,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    pub(crate) raw: String,
    pub(crate) kind: Kind,
    /// Not a string right under a top-level key.
    pub(crate) nested: bool,
    /// The key has one of the [`PLACE_WORDS`].
    pub(crate) place: bool,
    /// The key is a `dir`, a `directory`, a `folder` or a `cwd`.
    pub(crate) holds_others: bool,
}

/// Every value of `tool_input` whose key names a file, the top-level `path`
/// first.
pub(crate) fn paths(tool_input: &Value) -> Vec<Named> {
    let mut out = Vec::new();
    if let Some(path) = tool_input.get("path") {
        Key::read("path").take(path, false, &mut out);
    }
    walk(tool_input, false, &mut out);
    out
}

fn walk(value: &Value, nested: bool, out: &mut Vec<Named>) {
    match value {
        Value::Object(map) => {
            // `paths` has read the top-level `path`.
            for (key, value) in map.iter().filter(|(key, _)| nested || *key != "path") {
                Key::read(key).take(value, nested, out);
            }
        },
        Value::Array(items) => {
            for item in items {
                walk(item, true, out);
            }
        },
        _ => {},
    }
}

#[derive(Debug, Clone, Copy)]
struct Key {
    kind: Option<Kind>,
    place: bool,
    holds_others: bool,
    /// `url`: a path only as `file:///…`.
    url: bool,
}

impl Key {
    fn read(key: &str) -> Self {
        let mut words = words(key);
        // `path1`, `file_2`, `file_a`
        if words.len() > 1 && words.last().is_some_and(|word| word.chars().count() == 1) {
            words.pop();
        }
        if let Some(word) = words.last_mut() {
            word.truncate(word.trim_end_matches(char::is_numeric).len());
        }
        let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
        let last = words.last().map_or("", String::as_str);
        // `fileName`, `work_dir`
        let last_two = words
            .last_chunk::<2>()
            .map(|pair| pair.concat())
            .unwrap_or_default();
        let url = matches!(last, "url" | "urls");
        let kind = if has(&["exclude", "ignore"]) {
            None
        } else if url
            || PATH_WORDS.contains(&last)
            || PATH_WORDS.contains(&last_two.as_str())
            || (words.len() == 1 && PATH_KEYS.contains(&last))
        {
            Some(Kind::Path)
        } else {
            match last {
                "glob" | "globs" | "include" | "includes" => Some(Kind::Glob),
                "pattern" | "patterns" => Some(Kind::Pattern),
                _ => None,
            }
        };
        let holds_others = matches!(last, "dir" | "directory" | "folder" | "cwd" | "workdir");
        Self {
            kind,
            place: has(PLACE_WORDS),
            holds_others,
            url,
        }
    }

    fn take(self, value: &Value, nested: bool, out: &mut Vec<Named>) {
        match (value, self.kind) {
            (Value::String(raw), Some(kind)) => {
                let from_uri = file_uri_paths(raw);
                if self.url && from_uri.is_empty() {
                    return;
                }
                let raws = if from_uri.is_empty() {
                    vec![raw.clone()]
                } else {
                    from_uri
                };
                // An empty value names no file.
                out.extend(
                    raws.into_iter()
                        .filter(|raw| !raw.is_empty())
                        .map(|raw| Named {
                            raw,
                            kind,
                            nested,
                            place: self.place,
                            holds_others: self.holds_others,
                        }),
                );
            },
            (Value::Array(items), Some(_)) => {
                for item in items {
                    self.take(item, true, out);
                }
            },
            _ => walk(value, true, out),
        }
    }
}

/// The paths servers may read a `file:` URI as, empty for any other text.
///
/// A URL parser drops what follows `?` and `#`, and takes the first part of
/// `file://a/b` for a host; a server that only strips `file://` does neither.
fn file_uri_paths(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    let Some(rest) = raw
        .get(..5)
        .filter(|scheme| scheme.eq_ignore_ascii_case("file:"))
        .map(|_| &raw[5..])
    else {
        return Vec::new();
    };
    let mut spelled = Vec::new();
    if let Some(after) = rest.strip_prefix("//") {
        let (host, path) = after.split_at(after.find('/').unwrap_or(after.len()));
        spelled.push(path);
        if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
            spelled.push(after);
        }
    } else {
        spelled.push(rest);
    }
    let mut out: Vec<String> = Vec::new();
    for path in spelled {
        let parsed = path.split(['?', '#']).next().unwrap_or(path);
        for path in [parsed, path] {
            // A part that is not UTF-8 must not keep the others encoded.
            let parts = path
                .split('/')
                .map(|part| percent_decode(part).unwrap_or_else(|| part.to_owned()));
            let path = without_slash_before_drive(parts.collect::<Vec<_>>().join("/"));
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// `file:///C:/x` is `C:/x` on Windows.
fn without_slash_before_drive(path: String) -> String {
    let drive = path
        .strip_prefix('/')
        .filter(|rest| cfg!(windows) && rest.as_bytes().get(1) == Some(&b':'));
    drive.map(str::to_owned).unwrap_or(path)
}

/// The lower-case words of `oldPath`, `old_path` or `old-path`.
fn words(name: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut after_lower = false;
    for c in name.chars() {
        let starts_word = !c.is_alphanumeric() || (c.is_uppercase() && after_lower);
        if starts_word {
            out.push(String::new());
        }
        if c.is_alphanumeric()
            && let Some(word) = out.last_mut()
        {
            word.extend(c.to_lowercase());
        }
        after_lower = c.is_lowercase() || c.is_numeric();
    }
    out.retain(|word| !word.is_empty());
    out
}

/// What a call of `tool` deletes or moves with all it holds. `delete_branch`
/// and `remove_label` take no files.
pub(crate) fn removed_trees(tool: &str, tool_input: &Value) -> Vec<String> {
    let words = words(tool);
    let has = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
    let moves = has(&["mv", "move", "rename"]);
    let deletes = has(&[
        "rm", "rmdir", "rmtree", "unlink", "delete", "remove", "trash", "erase", "purge",
    ]);
    let about_files =
        words.len() == 1 || has(&["rm", "rmdir", "rmtree", "mv", "unlink"]) || has(FILE_NOUNS);
    if !(moves || deletes) || !about_files {
        return Vec::new();
    }
    let mut named = paths(tool_input);
    if moves
        && let Some(map) = tool_input
            .as_object()
            .filter(|map| map.contains_key("target"))
    {
        // `{source, target}` moves to `target`.
        let mut map = map.clone();
        map.remove("target");
        named = paths(&Value::Object(map));
    }
    named.retain(|named| !named.place);
    // `{directory, file}` removes the file.
    if named.iter().any(|named| !named.holds_others) {
        named.retain(|named| !named.holds_others);
    }
    named.into_iter().map(|named| named.raw).collect()
}

/// What a tool that deletes or moves files says it works on.
const FILE_NOUNS: &[&str] = &[
    "file",
    "files",
    "dir",
    "dirs",
    "directory",
    "directories",
    "folder",
    "folders",
    "path",
    "paths",
    "item",
    "items",
    "entry",
    "entries",
    "tree",
    "recursive",
    "recursively",
];

/// The directories a call may resolve its relative paths from.
pub(crate) fn base_dirs(tool_input: &Value) -> Vec<&str> {
    let Some(map) = tool_input.as_object() else {
        return Vec::new();
    };
    map.iter()
        .filter(|(key, _)| Key::read(key).holds_others)
        .filter_map(|(_, dir)| dir.as_str())
        .filter(|dir| !dir.is_empty())
        .collect()
}

/// The command lines of a call, at any depth.
pub(crate) fn command_lines(tool_input: &Value) -> Vec<String> {
    let mut out = Vec::new();
    push_command_lines(tool_input, &mut out);
    let mut seen = std::collections::HashSet::new();
    out.retain(|line| !line.trim().is_empty() && seen.insert(line.clone()));
    out
}

fn push_command_lines(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match key.as_str() {
                    "command" | "cmd" | "commands" => {
                        command(value, map.get("args"), key == "commands", out);
                    },
                    _ => push_command_lines(value, out),
                }
            }
        },
        Value::Array(items) => {
            for item in items {
                push_command_lines(item, out);
            }
        },
        _ => {},
    }
}

/// Reads a shell line, an argv (`["rm", "x"]`), or a list of lines. Any other
/// shape is not a command: an MCP tool may use the key for anything.
fn command(value: &Value, args: Option<&Value>, listed: bool, out: &mut Vec<String>) {
    let Value::Array(items) = value else {
        match value.as_str() {
            Some(line) => out.push(with_args(line.to_owned(), args)),
            None => push_command_lines(value, out),
        }
        return;
    };
    let words: Vec<String> = items.iter().filter_map(scalar).collect();
    let has_space = |word: &String| word.trim().contains(char::is_whitespace);
    let are_lines = if listed {
        words.iter().any(has_space)
    } else {
        words.first().is_some_and(has_space)
    };
    if are_lines {
        out.extend(words);
    } else if let Some((head, rest)) = words.split_first() {
        out.push(with_args(join_argv(head.clone(), rest), args));
    }
    push_command_lines(value, out);
}

fn with_args(line: String, args: Option<&Value>) -> String {
    match args {
        Some(Value::String(args)) => format!("{line} {args}"),
        Some(Value::Array(args)) => {
            let args: Vec<String> = args.iter().filter_map(scalar).collect();
            join_argv(line, &args)
        },
        _ => line,
    }
}

fn join_argv(mut line: String, args: &[String]) -> String {
    for arg in args {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    line
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

/// One script that runs every line, first each in a shell of its own, then all
/// in one: whether a `cd` reaches the next line depends on the server. A line
/// that the shell finds unfinished (`echo it's`) comes last, where it cannot
/// swallow another.
pub(crate) fn script(lines: &[String]) -> Option<String> {
    if let [] | [_] = lines {
        return lines.first().cloned();
    }
    let (whole, unfinished): (Vec<&String>, Vec<&String>) =
        lines.iter().partition(|line| is_finished(line));
    let mut script = String::new();
    for line in &whole {
        script.push_str(&format!("(\n{line}\n)\n"));
    }
    for line in whole.iter().chain(&unfinished) {
        script.push_str(&format!("{line}\n"));
    }
    Some(script)
}

/// Whether the shell reads what follows `line` as a command of its own.
fn is_finished(line: &str) -> bool {
    let bash = crate::facts::shell::parse(&format!("(\n{line}\n)\n:"));
    bash.segments
        .last()
        .and_then(|pipeline| pipeline.commands.last())
        .is_some_and(|command| command.head == ":" && command.args.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn raws(tool_input: &Value) -> Vec<String> {
        paths(tool_input)
            .into_iter()
            .map(|named| named.raw)
            .collect()
    }

    #[test]
    fn keys_count_by_their_words() {
        for key in [
            "path",
            "filePath",
            "file_path",
            "absolutePath",
            "relativePath",
            "notebook_path",
            "targetFile",
            "fileName",
            "directory",
            "dir",
            "cwd",
            "workDir",
            "working_directory",
            "old_path",
            "new_path",
            "repo-path",
            "documentUri",
            "target_notebook",
            "source",
            "to",
        ] {
            let want = Kind::Path;
            assert_eq!(Key::read(key).kind, Some(want), "{key}");
        }
        for key in ["glob", "include", "globs"] {
            assert_eq!(Key::read(key).kind, Some(Kind::Glob), "{key}");
        }
        for key in ["pattern", "includePattern"] {
            assert_eq!(Key::read(key).kind, Some(Kind::Pattern), "{key}");
        }
        for key in [
            "",
            "text",
            "query",
            "xpath",
            "profile",
            "redirect_to",
            "valid_from",
            "data_source",
            "excludePattern",
            "ignore_paths",
            "name",
            "content",
            "pathology",
        ] {
            assert_eq!(Key::read(key).kind, None, "{key}");
        }
    }

    #[test]
    fn paths_are_found_in_every_shape() {
        for input in [
            json!({ "path": ["/x"] }),
            json!({ "files": ["/x"] }),
            json!({ "items": ["/x"] }),
            json!({ "files": [{ "path": "/x" }] }),
            json!({ "edits": [{ "path": "/x", "newText": "/y" }] }),
            json!({ "args": { "path": "/x" } }),
            json!({ "args": [{ "deep": [[{ "old_path": "/x" }]] }] }),
            json!({ "source": { "path": "/x", "text": "/y" } }),
            json!([{ "path": "/x" }]),
        ] {
            assert!(paths(&input).iter().all(|named| named.nested), "{input}");
            assert_eq!(raws(&input), ["/x"], "{input}");
        }
        let top = json!({ "file": "/x" });
        assert!(paths(&top).iter().all(|named| !named.nested));
        assert_eq!(raws(&top), ["/x"]);
        for nothing in [
            json!({ "path": "" }),
            json!({ "path": 1 }),
            json!(null),
            json!("/x"),
        ] {
            assert!(raws(&nothing).is_empty(), "{nothing}");
        }
    }

    #[test]
    fn file_uris_become_the_paths_they_may_mean() {
        for (uri, want) in [
            ("file:///etc/passwd", &["/etc/passwd"][..]),
            ("FILE:///%65tc/passwd", &["/etc/passwd"]),
            (" file:///a", &["/a"]),
            ("file://localhost/a", &["/a"]),
            ("file:/a", &["/a"]),
            ("file:a", &["a"]),
            ("file://.ptuf.yaml", &["", ".ptuf.yaml"]),
            ("file://src/a", &["/a", "src/a"]),
            ("file:///a?b", &["/a", "/a?b"]),
            ("file:///a/#/../../b", &["/a/", "/a/#/../../b"]),
            ("file:///%ff/../%2eenv", &["/%ff/../.env"]),
            ("https://example.com/a", &[]),
            ("file", &[]),
            ("files:/a", &[]),
            ("ファイル:/a", &[]),
        ] {
            assert_eq!(file_uri_paths(uri), want, "{uri}");
        }
        assert_eq!(raws(&json!({ "url": "file:///a" })), ["/a"]);
        assert_eq!(raws(&json!({ "uri": "file:///a" })), ["/a"]);
        let web = raws(&json!({ "url": "https://example.com/a" }));
        assert!(web.is_empty(), "{web:?}");
    }

    #[test]
    fn only_what_goes_away_is_a_removed_tree() {
        for (tool, input, want) in [
            ("delete_directory", json!({ "path": "a" }), &["a"][..]),
            ("deleteDirectory", json!({ "directory": "a" }), &["a"]),
            ("delete", json!({ "paths": ["a", "b"] }), &["a", "b"]),
            ("delete_files", json!({ "glob": "a/*" }), &["a/*"]),
            ("rm", json!({ "target": "a" }), &["a"]),
            ("fs_rmdir", json!({ "path": "a", "cwd": "b" }), &["a"]),
            ("mv_it", json!({ "from": "a", "to": "b" }), &["a"]),
            ("move_file", json!({ "source": "a", "target": "b" }), &["a"]),
            (
                "rename-path",
                json!({ "old_path": "a", "new_path": "b" }),
                &["a"],
            ),
            (
                "delete_file",
                json!({ "directory": "a", "file": "b" }),
                &["b"],
            ),
            (
                "delete_file",
                json!({ "repo_path": "a", "file": "b" }),
                &["b"],
            ),
            ("delete_branch", json!({ "path": "a" }), &[]),
            ("remove_label", json!({ "path": "a" }), &[]),
            ("read_file", json!({ "path": "a" }), &[]),
            ("list_directory", json!({ "path": "a" }), &[]),
            ("removed", json!({ "path": "a" }), &[]),
        ] {
            assert_eq!(removed_trees(tool, &input), want, "{tool} {input}");
        }
    }

    #[test]
    fn base_dirs_are_the_directories_of_a_call() {
        for key in [
            "cwd",
            "workdir",
            "working_dir",
            "workingDirectory",
            "dir",
            "folder",
        ] {
            assert_eq!(base_dirs(&json!({ key: "a" })), ["a"], "{key}");
        }
        for input in [
            json!({ "path": "a", "dirs": "b" }),
            json!({ "cwd": "" }),
            json!({ "cwd": 1 }),
            json!("a"),
        ] {
            assert!(base_dirs(&input).is_empty(), "{input}");
        }
    }

    #[test]
    fn command_lines_read_every_shape() {
        for (input, want) in [
            (json!({ "command": "rm x" }), &["rm x"][..]),
            (json!({ "cmd": "rm x" }), &["rm x"]),
            (json!({ "command": ["rm", "a b"] }), &["rm 'a b'"]),
            (json!({ "command": ["ls -l", "rm x"] }), &["ls -l", "rm x"]),
            (json!({ "commands": ["pwd", "rm x"] }), &["pwd", "rm x"]),
            (json!({ "commands": ["rm", "x"] }), &["rm 'x'"]),
            (json!({ "commands": "rm x" }), &["rm x"]),
            (
                json!({ "commands": [{ "command": "rm", "args": ["x"] }] }),
                &["rm 'x'"],
            ),
            (json!({ "args": { "command": "rm x" } }), &["rm x"]),
            (json!([{ "cmd": "rm x" }]), &["rm x"]),
            (json!({ "command": { "cmd": "rm x" } }), &["rm x"]),
            (json!({ "command": ["rm"], "args": ["x"] }), &["rm 'x'"]),
            (
                json!({ "command": "rm", "args": ["x", 1, true, null] }),
                &["rm 'x' '1' 'true'"],
            ),
            (json!({ "command": "rm", "args": "-r x" }), &["rm -r x"]),
            (json!({ "command": "ls", "args": { "a": 1 } }), &["ls"]),
            (json!({ "command": "ls", "cmd": "ls" }), &["ls"]),
            (json!({ "cmd": "rm x", "command": "ls" }), &["rm x", "ls"]),
            (json!({ "command": " " }), &[]),
            (json!({ "command": [] }), &[]),
            (json!({ "command": {} }), &[]),
            (json!({ "text": "rm x" }), &[]),
        ] {
            assert_eq!(command_lines(&input), want, "{input}");
        }
    }

    #[test]
    fn a_script_runs_lines_apart_and_together() {
        let lines = |lines: &[&str]| lines.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(script(&[]), None);
        assert_eq!(script(&lines(&["it's"])).as_deref(), Some("it's"));
        assert_eq!(
            script(&lines(&["it's", "a", "b"])).as_deref(),
            Some("(\na\n)\n(\nb\n)\na\nb\nit's\n")
        );
        for (line, want) in [
            ("a", true),
            ("echo 'a' # b'c", true),
            ("cat <<E\na\nE", true),
            ("if a; then b; fi", true),
            ("echo \"a", false),
            ("cat <<E", false),
        ] {
            assert_eq!(is_finished(line), want, "{line}");
        }
    }
}
