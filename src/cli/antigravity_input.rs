//! Google Antigravity adapter — input normaliser.
//!
//! Antigravity runs a `PreToolUse` command hook with this payload
//! (`docs/design/antigravity.md`):
//!
//! ```json
//! {
//!   "hookEventName": "PreToolUse",
//!   "toolCall": { "name": "run_command", "args": { "CommandLine": "…" } },
//!   "cwd": "/work/repo",
//!   "workspacePaths": ["/work/repo"]
//! }
//! ```
//!
//! The hook process itself starts in the directory of `hooks.json`, so the
//! adapter also reports which directory the call has to be judged from.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::input_helpers::{
    InputError, decode_args, hook_input, parse_object, sanitize_mcp_segment, sanitize_tool_name,
    take_first_string,
};
use crate::facts::parallel::quote;
use crate::facts::path::percent_decode;
use crate::hook_input::HookInput;

/// Normalise an Antigravity stdin body. The directory is `None` when the
/// conversation has no workspace.
pub(super) fn parse(body: &str) -> Result<(HookInput, Option<PathBuf>), InputError> {
    let mut map = parse_object(body)?;
    // CLI versions before 1.5.4 send no event name.
    if let Some(event) = map.get("hookEventName")
        && event.as_str() != Some("PreToolUse")
    {
        return Err(InputError::UnsupportedEvent {
            field: "hookEventName",
            name: Some(event.as_str().unwrap_or("(not a string)").to_string()),
            expected: "PreToolUse",
        });
    }
    let work_dir = work_dir(&map)?;
    let Some(Value::Object(mut call)) = map.remove("toolCall") else {
        return Err(InputError::Malformed(
            "hook payload toolCall must be an object",
        ));
    };
    let name = take_first_string(&mut call, &["name"]).ok_or(InputError::MissingToolName)?;
    if name.trim().is_empty() {
        return Err(InputError::EmptyToolName);
    }
    let args = match call.remove("args") {
        Some(Value::Object(args)) => args,
        None | Some(Value::Null) => Map::new(),
        Some(_) => return Err(InputError::ToolInputNotObject),
    };
    // CLI 1.2 can leave the workspace out and name the directory only here.
    let work_dir = work_dir.or_else(|| {
        let dir = args.get("Cwd").and_then(Value::as_str).map(PathBuf::from)?;
        dir.is_absolute().then_some(dir)
    });
    let (tool_name, tool_input) = normalize(&name, args, work_dir.as_deref())?;
    Ok((hook_input(tool_name, Value::Object(tool_input)), work_dir))
}

/// `cwd`, or the first workspace for the CLI versions that do not send it.
fn work_dir(root: &Map<String, Value>) -> Result<Option<PathBuf>, InputError> {
    const PROBLEM: InputError =
        InputError::Malformed("hook payload cwd / workspacePaths must hold absolute paths");
    let named = |value: Option<&Value>| match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(dir)) => Ok(Some(dir.clone()).filter(|dir| !dir.is_empty())),
        Some(_) => Err(PROBLEM),
    };
    let dir = match named(root.get("cwd"))? {
        Some(dir) => Some(dir),
        None => named(root.get("workspacePaths").and_then(|paths| paths.get(0)))?,
    };
    let Some(dir) = dir.map(PathBuf::from) else {
        return Ok(None);
    };
    if dir.is_absolute() {
        Ok(Some(dir))
    } else {
        Err(PROBLEM)
    }
}

/// Argument names of a path, in this version and in CLI 1.2.
const PATH_KEYS: &[&str] = &[
    "Path",
    "AbsolutePath",
    "TargetFile",
    "SearchPath",
    "SearchDirectory",
    "DirectoryPath",
];

fn normalize(
    name: &str,
    mut args: Map<String, Value>,
    work_dir: Option<&Path>,
) -> Result<(String, Map<String, Value>), InputError> {
    let canonical = match name {
        "run_command" => {
            promote(&mut args, "CommandLine", "command")?;
            // CLI 1.2 could start the command in a directory of its own.
            if let Some(dir) = args.get("Cwd").filter(|v| !v.is_null()) {
                let dir = local_path(string(dir)?)?;
                if !dir.is_empty() && work_dir != Some(Path::new(&dir)) {
                    let command = string(&args["command"])?;
                    let command = format!("cd {}\n{command}", quote(&dir));
                    args.insert("command".into(), command.into());
                }
            }
            "Bash"
        },
        // Typing into a running shell executes commands just as
        // `run_command` does.
        "manage_task" if args.get("Action").and_then(Value::as_str) == Some("send_input") => {
            promote(&mut args, "Input", "command")?;
            "Bash"
        },
        // The script can start any process, and what it starts never
        // reaches a hook. As `python3 -c` it is judged like the same script
        // typed into a shell.
        "run_workflow" => {
            let command = if let Some(script) = args.get("Script").filter(|v| !v.is_null()) {
                format!("python3 -c {}", quote(string(script)?))
            } else {
                let path = args.get("ScriptPath").unwrap_or(&Value::Null);
                format!("python3 {}", quote(&local_path(string(path)?)?))
            };
            args.insert("command".into(), command.into());
            "Bash"
        },
        // The second name of each pair is the one CLI 1.2 used.
        "read_file" | "view_file" => {
            promote_path(&mut args)?;
            "Read"
        },
        "write_file" | "write_to_file" => {
            promote_path(&mut args)?;
            let key = if name == "write_file" {
                "Content"
            } else {
                "CodeContent"
            };
            promote(&mut args, key, "content")?;
            "Write"
        },
        "edit_file" | "replace_file_content" => {
            promote_path(&mut args)?;
            let replacement = replacements(&args)?;
            args.insert("new_string".into(), replacement.into());
            "Edit"
        },
        "call_mcp_tool" => {
            let tool = mcp_name(&args, string(args.get("ToolName").unwrap_or(&Value::Null))?)?;
            let arguments = args.remove("Arguments").unwrap_or(Value::Null);
            return Ok((tool, decode_args(arguments, "text")));
        },
        "read_resource" => {
            let tool = mcp_name(&args, name)?;
            promote(&mut args, "Uri", "uri")?;
            return Ok((tool, args));
        },
        // Search and listing tools of CLI 1.2; this version uses the shell.
        "grep_search" | "find_by_name" | "list_dir" => {
            promote_any_path(&mut args)?;
            let (from, to, canonical) = match name {
                "grep_search" => ("Includes", "globs", "Grep"),
                "find_by_name" => ("Pattern", "pattern", "Glob"),
                _ => return Ok(("LS".into(), args)),
            };
            if let Some(globs) = args.get(from).cloned() {
                args.insert(to.into(), globs);
            }
            canonical
        },
        other => {
            promote_any_path(&mut args)?;
            return Ok((
                format!("mcp__antigravity__{}", sanitize_tool_name(other)),
                args,
            ));
        },
    };
    Ok((canonical.to_string(), args))
}

fn string(value: &Value) -> Result<&str, InputError> {
    value.as_str().ok_or(InputError::Malformed(
        "hook payload toolCall.args lacks a string the rules have to judge",
    ))
}

/// Copy the string under `from` to the canonical key `to`.
fn promote(args: &mut Map<String, Value>, from: &str, to: &str) -> Result<(), InputError> {
    let value = string(args.get(from).unwrap_or(&Value::Null))?.to_string();
    args.insert(to.into(), value.into());
    Ok(())
}

fn promote_path(args: &mut Map<String, Value>) -> Result<(), InputError> {
    let raw = PATH_KEYS
        .iter()
        .find_map(|key| args.get(*key))
        .unwrap_or(&Value::Null);
    let path = local_path(string(raw)?)?;
    args.insert("file_path".into(), path.into());
    Ok(())
}

/// [`promote_path`] for a tool that need not name a path.
fn promote_any_path(args: &mut Map<String, Value>) -> Result<(), InputError> {
    if PATH_KEYS.iter().any(|key| args.contains_key(*key)) {
        promote_path(args)?;
    }
    Ok(())
}

/// Every text the edit puts into the file, one per line.
fn replacements(args: &Map<String, Value>) -> Result<String, InputError> {
    let mut texts = Vec::new();
    match args.get("Edits") {
        None | Some(Value::Null) => {},
        Some(Value::Array(edits)) => {
            for edit in edits {
                texts.push(string(edit.get("Replacement").unwrap_or(&Value::Null))?);
            }
        },
        Some(_) => {
            return Err(InputError::Malformed(
                "hook payload edit_file Edits must be an array",
            ));
        },
    }
    for key in ["Replacement", "ReplacementContent"] {
        if let Some(text) = args.get(key).filter(|v| !v.is_null()) {
            texts.push(string(text)?);
        }
    }
    if texts.is_empty() {
        return Err(InputError::Malformed(
            "hook payload edit_file has no replacement text",
        ));
    }
    Ok(texts.join("\n"))
}

fn mcp_name(args: &Map<String, Value>, tool: &str) -> Result<String, InputError> {
    let server = string(args.get("ServerName").unwrap_or(&Value::Null))?;
    if server.is_empty() || tool.is_empty() {
        return Err(InputError::MissingToolName);
    }
    Ok(format!(
        "mcp__{}__{}",
        sanitize_mcp_segment(server),
        sanitize_mcp_segment(tool)
    ))
}

/// Antigravity opens a `file://` URI as the path it names, decoding `%xx`.
/// A plain path is not decoded, and a URI it would refuse is refused here.
fn local_path(raw: &str) -> Result<String, InputError> {
    const PROBLEM: InputError =
        InputError::Malformed("hook payload has a file URI that names no readable local path");
    let Some(rest) = raw.strip_prefix("file://") else {
        return Ok(raw.to_string());
    };
    let path_start = rest.find(['/', '%']).ok_or(PROBLEM)?;
    let (host, path) = rest.split_at(path_start);
    if !(host.is_empty() || host.eq_ignore_ascii_case("localhost")) || path.contains(['?', '#']) {
        return Err(PROBLEM);
    }
    percent_decode(path)
        .filter(|path| path.starts_with('/') && !path.contains('\0'))
        .ok_or(PROBLEM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(name: &str, args: &Value) -> Result<HookInput, InputError> {
        let body = json!({
            "hookEventName": "PreToolUse",
            "toolCall": { "id": "1", "name": name, "args": args },
        });
        parse(&body.to_string()).map(|(input, _)| input)
    }

    fn ok(name: &str, args: &Value) -> HookInput {
        call(name, args).unwrap_or_else(|err| panic!("{name} {args}: {err}"))
    }

    #[test]
    fn commands_become_bash() {
        for (name, args, command) in [
            ("run_command", json!({"CommandLine": "ls"}), "ls"),
            (
                "run_command",
                json!({"CommandLine": "ls", "Cwd": "a b"}),
                "cd 'a b'\nls",
            ),
            ("run_command", json!({"CommandLine": "ls", "Cwd": ""}), "ls"),
            (
                "manage_task",
                json!({"Action": "send_input", "TaskId": "t", "Input": "rm -rf /\n"}),
                "rm -rf /\n",
            ),
            (
                "run_workflow",
                json!({"Script": "print('x')"}),
                r"python3 -c 'print('\''x'\'')'",
            ),
            (
                "run_workflow",
                json!({"Script": null, "ScriptPath": "file:///w/a%20b.py"}),
                "python3 '/w/a b.py'",
            ),
        ] {
            let input = ok(name, &args);
            assert_eq!(input.tool_name, "Bash", "{name}");
            assert_eq!(input.bash_command(), Some(command), "{name}");
        }
    }

    #[test]
    fn a_command_started_where_the_session_works_is_kept_as_written() {
        let here = std::env::temp_dir();
        let body = json!({
            "cwd": here,
            "toolCall": {"name": "run_command", "args": {"CommandLine": "ls", "Cwd": here}},
        });
        let (input, _) = parse(&body.to_string()).expect("parse");
        assert_eq!(input.bash_command(), Some("ls"));

        let args = json!({"CommandLine": "ls", "Cwd": here});
        let body = json!({
            "workspacePaths": [],
            "toolCall": {"name": "run_command", "args": args},
        });
        let (input, work_dir) = parse(&body.to_string()).expect("parse");
        assert_eq!(input.bash_command(), Some("ls"));
        assert_eq!(work_dir, Some(here));

        let body = r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls","Cwd":"a"}}}"#;
        let (input, work_dir) = parse(body).expect("parse");
        assert_eq!(input.bash_command(), Some("cd 'a'\nls"));
        assert_eq!(work_dir, None);
    }

    #[test]
    fn file_tools_become_read_write_edit() {
        for (name, args, tool, payload) in [
            ("read_file", json!({"Path": "/w/a"}), "Read", None),
            ("view_file", json!({"AbsolutePath": "/w/a"}), "Read", None),
            (
                "write_file",
                json!({"Path": "/w/a", "Content": "x"}),
                "Write",
                Some("x"),
            ),
            (
                "write_to_file",
                json!({"TargetFile": "/w/a", "CodeContent": "x"}),
                "Write",
                Some("x"),
            ),
            (
                "edit_file",
                json!({"Path": "/w/a", "Target": "t", "Replacement": "x"}),
                "Edit",
                Some("x"),
            ),
            (
                "edit_file",
                json!({"Path": "/w/a", "Edits": [
                    {"Target": "t", "Replacement": "x"},
                    {"Target": "u", "Replacement": "y"},
                ]}),
                "Edit",
                Some("x\ny"),
            ),
            (
                "replace_file_content",
                json!({"TargetFile": "/w/a", "TargetContent": "t", "ReplacementContent": "x"}),
                "Edit",
                Some("x"),
            ),
        ] {
            let input = ok(name, &args);
            assert_eq!(input.tool_name, tool, "{name}");
            assert_eq!(input.file_path(), Some("/w/a"), "{name}");
            assert_eq!(input.write_payload(), payload, "{name}");
        }
    }

    #[test]
    fn mcp_calls_keep_server_and_tool() {
        let input = ok(
            "call_mcp_tool",
            &json!({"ServerName": "my-srv", "ToolName": "do.it", "Arguments": {"path": "/x"}}),
        );
        assert_eq!(input.tool_name, "mcp__my-srv__do_it");
        assert_eq!(input.file_path(), Some("/x"));

        let input = ok(
            "read_resource",
            &json!({"ServerName": "fs", "Uri": "file:///w/%2eenv"}),
        );
        assert_eq!(input.tool_name, "mcp__fs__read_resource");
        assert_eq!(input.tool_input["uri"], "file:///w/%2eenv");

        let input = ok("open_browser", &json!({"Path": "/w/.env"}));
        assert_eq!(input.tool_name, "mcp__antigravity__open_browser");
        assert_eq!(input.tool_input["file_path"], "/w/.env");
        let input = ok(
            "read_resource",
            &json!({"ServerName": "db", "Uri": "db://t"}),
        );
        assert_eq!(input.tool_input["uri"], "db://t");

        for (name, args) in [
            ("search_web", json!({"query": "x"})),
            ("manage_task", json!({"Action": "list"})),
        ] {
            let input = ok(name, &args);
            assert_eq!(input.tool_name, format!("mcp__antigravity__{name}"));
            assert_eq!(input.tool_input, args);
        }
    }

    #[test]
    fn search_tools_keep_their_path_and_globs() {
        let input = ok(
            "grep_search",
            &json!({"SearchPath": "file:///w/a", "Query": "x", "Includes": [".env"]}),
        );
        assert_eq!(input.tool_name, "Grep");
        assert_eq!(input.tool_input["file_path"], "/w/a");
        assert_eq!(input.tool_input["globs"], json!([".env"]));

        let input = ok(
            "find_by_name",
            &json!({"SearchDirectory": "/w", "Pattern": "a/*"}),
        );
        assert_eq!(input.tool_name, "Glob");
        assert_eq!(input.tool_input["file_path"], "/w");
        assert_eq!(input.tool_input["pattern"], "a/*");

        let input = ok("list_dir", &json!({"DirectoryPath": "/w"}));
        assert_eq!(input.tool_name, "LS");
        assert_eq!(input.tool_input["file_path"], "/w");
    }

    #[test]
    fn calls_without_a_judgeable_target_are_rejected() {
        for (name, args) in [
            ("run_command", json!({})),
            ("run_command", json!({"CommandLine": ["ls"]})),
            ("run_command", json!({"CommandLine": "ls", "Cwd": 1})),
            ("manage_task", json!({"Action": "send_input"})),
            ("run_workflow", json!({})),
            ("run_workflow", json!({"Script": 1, "ScriptPath": "/a"})),
            ("read_file", json!({})),
            ("read_file", json!({"Path": 1})),
            ("write_file", json!({"Path": "/a"})),
            ("edit_file", json!({"Path": "/a"})),
            ("edit_file", json!({"Path": "/a", "Edits": []})),
            ("edit_file", json!({"Path": "/a", "Edits": "x"})),
            (
                "edit_file",
                json!({"Path": "/a", "Edits": [{"Target": "x"}]}),
            ),
            (
                "edit_file",
                json!({"Path": "/a", "Edits": [{"Replacement": "x"}], "Replacement": 1}),
            ),
            ("call_mcp_tool", json!({"ServerName": "s"})),
            ("call_mcp_tool", json!({"ServerName": "", "ToolName": "t"})),
            ("call_mcp_tool", json!({"ServerName": "s", "ToolName": ""})),
            ("read_resource", json!({"ServerName": "s"})),
            ("grep_search", json!({"SearchPath": ["/w"]})),
            ("run_command", json!("ls")),
            (" ", json!({})),
        ] {
            assert!(call(name, &args).is_err(), "{name} {args}");
        }
    }

    /// The accepted and refused spellings are the ones `agy` 1.6.7 accepted
    /// and refused.
    #[test]
    fn file_uris_decode_the_way_antigravity_opens_them() {
        for (raw, want) in [
            ("file:///w/%2eenv", "/w/.env"),
            ("file:///w/%2Eenv", "/w/.env"),
            ("file://LOCALHOST/w/.env", "/w/.env"),
            ("file:////w/.env", "//w/.env"),
            ("file:///w%2F.env", "/w/.env"),
            ("file:///w/%252eenv", "/w/%2eenv"),
            ("file:///w/+.env", "/w/+.env"),
            ("/w/%2eenv", "/w/%2eenv"),
            ("FILE:///w/a", "FILE:///w/a"),
        ] {
            assert_eq!(local_path(raw).ok().as_deref(), Some(want), "{raw}");
        }
        for raw in [
            "file://",
            "file://localhost",
            "file://other/w/a",
            "file://u@localhost/w/a",
            "file:///w/a?x",
            "file:///w/a#x",
            "file:///w/%zz",
            "file:///w/%2",
            "file:///w/a%00",
            "file:///w/%ff",
            "file://%61/w",
        ] {
            assert!(local_path(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn envelope_problems_are_rejected() {
        for body in [
            "",
            "[]",
            "not json",
            "{}",
            r#"{"toolCall":"run_command"}"#,
            r#"{"toolCall":{"args":{}}}"#,
            r#"{"hookEventName":"PostToolUse","toolCall":{"name":"x"}}"#,
            r#"{"hookEventName":1,"toolCall":{"name":"x"}}"#,
            r#"{"cwd":1,"toolCall":{"name":"x"}}"#,
            r#"{"cwd":"rel","toolCall":{"name":"x"}}"#,
            r#"{"workspacePaths":[1],"toolCall":{"name":"x"}}"#,
        ] {
            assert!(parse(body).is_err(), "{body}");
        }
    }

    #[test]
    fn work_dir_prefers_cwd_over_the_first_workspace() {
        let here = std::env::temp_dir();
        let other = here.join("other");
        for (root, want) in [
            (json!({"cwd": here, "workspacePaths": [other]}), Some(&here)),
            (json!({"workspacePaths": [here, other]}), Some(&here)),
            (json!({"cwd": "", "workspacePaths": [here]}), Some(&here)),
            (json!({"cwd": "", "workspacePaths": []}), None),
            (json!({}), None),
        ] {
            let mut body = root.clone();
            body["toolCall"] = json!({"name": "x"});
            let (_, dir) = parse(&body.to_string()).unwrap();
            assert_eq!(dir.as_ref(), want, "{root}");
        }
    }

    use crate::testing::proptest::arbitrary_utf8_bytes;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_parse_is_total_on_arbitrary_utf8(bytes in arbitrary_utf8_bytes()) {
            let _ = parse(&String::from_utf8_lossy(&bytes));
        }

        #[test]
        fn pbt_file_uri_round_trips(path in "/[a-zA-Z0-9 ._/é-]{0,40}") {
            let mut uri = String::from("file://");
            for byte in path.bytes() {
                uri.push_str(&format!("%{byte:02x}"));
            }
            let decoded = local_path(&uri).ok();
            prop_assert_eq!(decoded, Some(path));
        }
    }
}
