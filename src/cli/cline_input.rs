//! Cline adapter — input normaliser.
//!
//! Cline's `PreToolUse` file hook delivers a payload wrapped in a
//! `hookName` envelope. Two payload shapes are accepted:
//!
//! - SDK / CLI file-hook form: `hookName: "tool_call"` plus a
//!   `tool_call` object (`{ id, name, input }`).
//! - legacy extension form: `hookName: "PreToolUse"` plus a
//!   `preToolUse` object (`{ toolName, parameters }`).
//!
//! When both `tool_call` and `preToolUse` are present, `tool_call` is
//! always preferred. The tool name and the relevant input keys are
//! rewritten so the engine sees a single canonical shape regardless of
//! the agent (`Bash`, `Read`, `Edit`, `Write`, `WebFetch`, `apply_patch`,
//! `mcp__server__tool`). Unknown / unmapped tools fall through with their
//! raw name; the engine's MCP / generic-key extractors then handle them
//! best-effort.

use serde::Deserialize;
use serde_json::{Map, Value};

use super::input_helpers::{InputError, decode_args, first_string, hook_input};
use crate::facts::parallel::quote;
use crate::hook_input::HookInput;

/// Hook envelopes this adapter understands, quoted verbatim in
/// [`InputError::UnsupportedEvent`].
const CLINE_HOOKS: &str = "tool_call or PreToolUse";

/// The `hookName` envelope was not one this adapter handles.
fn unsupported_hook(name: Option<String>) -> InputError {
    InputError::UnsupportedEvent {
        field: "hookName",
        name,
        expected: CLINE_HOOKS,
    }
}

#[derive(Debug, Deserialize)]
struct ClinePayload {
    #[serde(rename = "hookName")]
    hook_name: Option<String>,

    #[serde(default)]
    tool_call: Option<ClineToolCall>,

    #[serde(rename = "preToolUse")]
    pre_tool_use: Option<ClinePreToolUse>,
}

#[derive(Debug, Deserialize)]
struct ClineToolCall {
    name: String,
    #[serde(default)]
    input: Value,
}

#[derive(Debug, Deserialize)]
struct ClinePreToolUse {
    #[serde(rename = "toolName")]
    tool_name: String,
    #[serde(default)]
    parameters: Value,
}

/// Normalise a Cline stdin body into a [`HookInput`].
///
/// `tool_call` is preferred whenever present; the legacy `preToolUse`
/// object is only consulted when `tool_call` is absent.
pub(super) fn parse(body: &str) -> Result<HookInput, InputError> {
    if body.trim().is_empty() {
        return Err(InputError::Empty);
    }
    let payload: ClinePayload = serde_json::from_str(body).map_err(InputError::Json)?;

    if let Some(call) = payload.tool_call {
        if payload.hook_name.as_deref() != Some("tool_call") {
            return Err(unsupported_hook(payload.hook_name));
        }
        return build(&call.name, call.input);
    }

    if let Some(pre) = payload.pre_tool_use {
        if !matches!(
            payload.hook_name.as_deref(),
            Some("PreToolUse" | "tool_call")
        ) {
            return Err(unsupported_hook(payload.hook_name));
        }
        return build(&pre.tool_name, pre.parameters);
    }

    Err(InputError::Malformed(
        "hook payload has neither tool_call nor preToolUse",
    ))
}

fn build(raw_name: &str, raw_input: Value) -> Result<HookInput, InputError> {
    if raw_name.trim().is_empty() {
        return Err(InputError::EmptyToolName);
    }
    normalize_call(raw_name, raw_input)
}

/// Build a canonical [`HookInput`] from a raw Cline tool name + input.
fn normalize_call(raw_name: &str, raw_input: Value) -> Result<HookInput, InputError> {
    let mut args = decode_args(raw_input, "raw");

    let tool_name = match raw_name {
        "use_mcp_tool" => normalize_mcp_tool(&mut args),
        "access_mcp_resource" => normalize_mcp_resource(&mut args),
        "execute_command" | "run_command" | "run_commands" | "bash" => {
            append_argv(&mut args);
            normalize_command(&mut args)?;
            "Bash".to_string()
        },
        // `search_files` returns matching file contents.
        "read_file" | "read_files" | "search_files" => {
            normalize_path(&mut args);
            "Read".to_string()
        },
        // Both return names found under `path`, not file contents.
        "list_files" | "list_code_definition_names" => "LS".to_string(),
        "editor" | "replace_in_file" | "edit_file" => {
            normalize_path(&mut args);
            "Edit".to_string()
        },
        "write_file" | "write_to_file" => {
            normalize_path(&mut args);
            "Write".to_string()
        },
        "apply_patch" => {
            normalize_patch(&mut args);
            "apply_patch".to_string()
        },
        "fetch_web" | "fetch_web_content" | "web_fetch" => {
            normalize_url(&mut args);
            "WebFetch".to_string()
        },
        other => normalize_by_fields(other, &mut args)?,
    };

    Ok(hook_input(tool_name, Value::Object(args)))
}

/// Classify an unknown tool by its input fields (`§5.1` fallbacks):
/// a command-shaped payload is `Bash`, a URL-shaped one is `WebFetch`,
/// and a content+path payload is `Write`. Otherwise the raw name stands.
fn normalize_by_fields(
    raw_name: &str,
    args: &mut Map<String, Value>,
) -> Result<String, InputError> {
    if has_command(args) {
        normalize_command(args)?;
        return Ok("Bash".to_string());
    }
    if has_url(args) {
        normalize_url(args);
        return Ok("WebFetch".to_string());
    }
    if has_content_and_path(args) {
        normalize_path(args);
        return Ok("Write".to_string());
    }
    Ok(raw_name.to_string())
}

/// `use_mcp_tool` → `mcp__<server>__<tool>`. The MCP `arguments` payload
/// is merged up into the tool input; `server_name` / `tool_name` are
/// kept. When the server or tool name is missing the raw name stands.
fn normalize_mcp_tool(args: &mut Map<String, Value>) -> String {
    let server = string_field(args, "server_name");
    let tool = string_field(args, "tool_name");
    merge_arguments(args);
    match (server, tool) {
        (Some(server), Some(tool)) if !server.is_empty() && !tool.is_empty() => {
            format!("mcp__{server}__{tool}")
        },
        _ => "use_mcp_tool".to_string(),
    }
}

/// `access_mcp_resource` → `mcp__<server>__access_resource`. As with
/// `use_mcp_tool`, the `arguments` payload is merged up. When the server
/// name is missing the raw name stands.
fn normalize_mcp_resource(args: &mut Map<String, Value>) -> String {
    let server = string_field(args, "server_name");
    merge_arguments(args);
    match server {
        Some(server) if !server.is_empty() => format!("mcp__{server}__access_resource"),
        _ => "access_mcp_resource".to_string(),
    }
}

/// Merge an MCP `arguments` payload up into the tool input. An object is
/// flattened (existing keys win); a JSON-encoded string is decoded and
/// flattened when it parses to an object, and otherwise left untouched.
fn merge_arguments(args: &mut Map<String, Value>) {
    let inner = match args.remove("arguments") {
        Some(Value::Object(obj)) => Some(obj),
        Some(Value::String(s)) => {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&s) {
                Some(obj)
            } else {
                args.insert("arguments".into(), Value::String(s));
                None
            }
        },
        Some(other) => {
            args.insert("arguments".into(), other);
            None
        },
        None => None,
    };
    if let Some(inner) = inner {
        for (key, value) in inner {
            args.entry(key).or_insert(value);
        }
    }
}

/// Promote a Cline command alias (`command` / `cmd` / `shellCommand`, or
/// newline-joined `commands[]`) into the canonical `command` key. Original
/// keys are preserved.
///
/// Keys that disagree are refused. Which one Cline runs cannot be told, and
/// judging them as one joined script would let an unclosed quote in the
/// ignored key swallow the command that runs. A `commands` that cannot be
/// read disagrees with any other key.
fn normalize_command(args: &mut Map<String, Value>) -> Result<(), InputError> {
    let listed = join_commands(args);
    let unread = listed.is_none()
        && args
            .get("commands")
            .is_some_and(|c| !c.is_null() && c.as_array().is_none_or(|a| !a.is_empty()));
    let mut found: Vec<String> = ["command", "cmd", "shellCommand"]
        .iter()
        .filter_map(|key| args.get(*key).and_then(Value::as_str))
        .map(str::to_owned)
        .chain(listed)
        .filter(|s| !s.is_empty())
        .collect();
    found.dedup();
    if found.len() + usize::from(unread && !found.is_empty()) > 1 {
        return Err(InputError::Malformed(
            "tool_call carries more than one command; send only one",
        ));
    }
    if let Some(command) = found.pop() {
        args.insert("command".into(), Value::String(command));
    }
    Ok(())
}

/// `{command, args}` runs `command` with an argv: judge the whole line.
fn append_argv(args: &mut Map<String, Value>) {
    if !args.get("args").is_none_or(Value::is_null) {
        // An unreadable argv drops `command`, which the hook then rejects.
        match command_line(&Value::Object(args.clone())) {
            Some(line) => args.insert("command".into(), Value::String(line)),
            None => args.remove("command"),
        };
    }
}

/// One command: a shell string, or `{command, args}`. `None` when any part
/// is unreadable.
fn command_line(entry: &Value) -> Option<String> {
    if let Some(line) = entry.as_str() {
        return Some(line.to_owned());
    }
    let mut line = entry.get("command")?.as_str()?.to_owned();
    if let Some(argv) = entry.get("args").filter(|argv| !argv.is_null()) {
        for arg in argv.as_array()? {
            line.push(' ');
            line.push_str(&quote(arg.as_str()?));
        }
    }
    Some(line)
}

/// Every entry must be readable, or the unread ones would run unjudged.
fn join_commands(args: &Map<String, Value>) -> Option<String> {
    let lines = match args.get("commands").or_else(|| args.get("raw"))? {
        Value::Array(entries) => entries
            .iter()
            .map(command_line)
            .collect::<Option<Vec<_>>>()?,
        entry => vec![command_line(entry)?],
    };
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// Promote a Cline path alias into the canonical `file_path` key.
/// Priority: `file_path` → `filePath` → `path` → `absolutePath` →
/// `relativePath`. Original keys are preserved.
fn normalize_path(args: &mut Map<String, Value>) {
    if let Some(path) = first_string(
        args,
        &[
            "file_path",
            "filePath",
            "path",
            "absolutePath",
            "relativePath",
        ],
    ) {
        args.insert("file_path".into(), Value::String(path));
    }
}

/// Promote a Cline URL alias into the canonical `url` key.
/// Priority: `url` → `uri` → `href`. Original keys are preserved.
fn normalize_url(args: &mut Map<String, Value>) {
    if let Some(url) = first_string(args, &["url", "uri", "href"]) {
        args.insert("url".into(), Value::String(url));
    }
}

fn normalize_patch(args: &mut Map<String, Value>) {
    // An unreadable `command` stays in place so the hook can reject it.
    if let Some(body) = first_string(args, &["command", "patchText", "patch", "content"]) {
        args.entry("command").or_insert(Value::String(body));
    }
}

fn has_command(args: &Map<String, Value>) -> bool {
    ["command", "cmd", "shellCommand", "commands"]
        .iter()
        .any(|key| args.contains_key(*key))
}

fn has_url(args: &Map<String, Value>) -> bool {
    ["url", "uri", "href"]
        .iter()
        .any(|key| args.contains_key(*key))
}

fn has_content_and_path(args: &Map<String, Value>) -> bool {
    args.contains_key("content")
        && [
            "file_path",
            "filePath",
            "path",
            "absolutePath",
            "relativePath",
        ]
        .iter()
        .any(|key| args.contains_key(*key))
}

fn string_field(args: &Map<String, Value>, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cline_sdk_tool_call_command_normalizes_to_bash() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "id": "c1",
                "name": "run_commands",
                "input": { "command": "rm -rf /" }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.tool_input["command"], "rm -rf /");
        assert!(input.tool_input.get("_cline_tool_name").is_none());
        assert!(input.tool_input.get("_cline_tool_call_id").is_none());
    }

    #[test]
    fn disagreeing_command_keys_are_refused() {
        for input in [
            serde_json::json!({"commands": ["rm .ptuf.yaml"], "command": "true"}),
            serde_json::json!({"command": "true", "cmd": "rm .ptuf.yaml"}),
            serde_json::json!({"command": "true", "commands": [{"run": "rm .ptuf.yaml"}]}),
            serde_json::json!({"command": "ls", "cmd": "pwd", "shellCommand": "ls"}),
        ] {
            for name in ["run_commands", "execute_command", "unknown_tool"] {
                assert!(
                    normalize_call(name, input.clone()).is_err(),
                    "{name} {input}"
                );
            }
        }
        for (input, want) in [
            (
                serde_json::json!({"commands": ["ls"], "command": "ls"}),
                "ls",
            ),
            (
                serde_json::json!({"commands": [], "command": "ls", "cmd": ""}),
                "ls",
            ),
            (
                serde_json::json!({"commands": ["cd a", "cd ..", "cd a"]}),
                "cd a\ncd ..\ncd a",
            ),
        ] {
            let got = normalize_call("run_commands", input).unwrap();
            assert_eq!(got.bash_command(), Some(want));
        }
    }

    #[test]
    fn write_to_file_stays_a_write_beside_a_stray_command() {
        let input = normalize_call(
            "write_to_file",
            serde_json::json!({"path": ".env", "content": "x", "command": "true"}),
        )
        .unwrap();
        assert_eq!(input.tool_name, "Write");
        assert_eq!(input.file_path(), Some(".env"));
    }

    #[test]
    fn cline_legacy_pretooluse_normalizes_to_bash() {
        let body = r#"{
            "hookName": "PreToolUse",
            "preToolUse": {
                "toolName": "execute_command",
                "parameters": { "command": "rm -rf /" }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.tool_input["command"], "rm -rf /");
        assert!(input.tool_input.get("_cline_tool_name").is_none());
        assert!(input.tool_input.get("_cline_tool_call_id").is_none());
    }

    #[test]
    fn cline_tool_call_is_preferred_over_pretooluse() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "id": "c1", "name": "run_commands", "input": { "command": "a" } },
            "preToolUse": { "toolName": "execute_command", "parameters": { "command": "b" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.bash_command(), Some("a"));
    }

    #[test]
    fn cline_read_files_file_path_normalizes_to_read() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "id": "c1", "name": "read_files", "input": { "filePath": ".env" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Read");
        assert_eq!(input.tool_input["file_path"], ".env");
        assert_eq!(input.tool_input["filePath"], ".env");
    }

    #[test]
    fn cline_mcp_tool_normalizes_to_mcp_name() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "use_mcp_tool",
                "input": {
                    "server_name": "github",
                    "tool_name": "create_or_update_file",
                    "arguments": { "path": ".env", "content": "SECRET=..." }
                }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "mcp__github__create_or_update_file");
        assert_eq!(input.tool_input["path"], ".env");
        assert_eq!(input.tool_input["content"], "SECRET=...");
        assert!(input.tool_input.get("arguments").is_none());
    }

    #[test]
    fn cline_mcp_arguments_json_string_is_decoded() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "use_mcp_tool",
                "input": {
                    "server_name": "github",
                    "tool_name": "push_files",
                    "arguments": "{\"path\":\"/tmp/x\"}"
                }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "mcp__github__push_files");
        assert_eq!(input.tool_input["path"], "/tmp/x");
    }

    #[test]
    fn cline_mcp_arguments_non_json_string_is_kept() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "use_mcp_tool",
                "input": { "server_name": "s", "tool_name": "t", "arguments": "not-json" }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "mcp__s__t");
        assert_eq!(input.tool_input["arguments"], "not-json");
    }

    #[test]
    fn cline_access_mcp_resource_normalizes_to_access_resource() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "access_mcp_resource",
                "input": { "server_name": "files", "uri": "file:///etc/passwd" }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "mcp__files__access_resource");
    }

    #[test]
    fn cline_commands_array_is_newline_joined() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "run_commands",
                "input": { "commands": ["npm install", "npm test"] }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.bash_command(), Some("npm install\nnpm test"));
    }

    #[test]
    fn cline_structured_commands_are_judged_whole() {
        for (input, want) in [
            (
                serde_json::json!({"commands": ["ls", {"command": "rm", "args": ["-rf", "a b"]}]}),
                Some("ls\nrm '-rf' 'a b'"),
            ),
            (
                serde_json::json!({"commands": {"command": "rm", "args": ["x"]}}),
                Some("rm 'x'"),
            ),
            (serde_json::json!({"commands": "pwd"}), Some("pwd")),
            (
                serde_json::json!({"command": "rm", "args": ["-rf", "/"]}),
                Some("rm '-rf' '/'"),
            ),
            (
                serde_json::json!({"command": "ls", "args": null}),
                Some("ls"),
            ),
            (serde_json::json!(["ls", "pwd"]), Some("ls\npwd")),
            (serde_json::json!("ls"), Some("ls")),
            (serde_json::json!({"commands": ["ls", {"cmd": "rm"}]}), None),
            (
                serde_json::json!({"command": "rm", "args": ["-rf", 1]}),
                None,
            ),
            (serde_json::json!({"command": "rm", "args": "-rf /"}), None),
        ] {
            let body = serde_json::json!({
                "hookName": "tool_call",
                "tool_call": { "name": "run_commands", "input": input }
            });
            let got = parse(&body.to_string()).unwrap();
            assert_eq!(got.bash_command(), want, "{body}");
        }
    }

    #[test]
    fn cline_search_files_normalizes_to_read() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "search_files",
                "input": { "path": ".env", "regex": "." }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Read");
        assert_eq!(input.file_path(), Some(".env"));
    }

    #[test]
    fn cline_write_file_normalizes_to_write() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "write_file",
                "input": { "path": "/tmp/x", "content": "AKIA..." }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Write");
        assert_eq!(input.file_path(), Some("/tmp/x"));
        assert_eq!(input.write_payload(), Some("AKIA..."));
    }

    #[test]
    fn cline_apply_patch_normalizes_patch_body_to_command() {
        let patch = "*** Begin Patch\n*** Add File: src/x\n+hello\n*** End Patch\n";
        let body = format!(
            r#"{{
            "hookName": "tool_call",
            "tool_call": {{ "name": "apply_patch", "input": {{ "patch": {patch_json} }} }}
        }}"#,
            patch_json = serde_json::to_string(patch).unwrap(),
        );
        let input = parse(&body).unwrap();
        assert_eq!(input.tool_name, "apply_patch");
        assert_eq!(input.tool_input["command"], patch);
        assert_eq!(input.tool_input["patch"], patch);
    }

    #[test]
    fn cline_web_fetch_normalizes_to_webfetch() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "fetch_web", "input": { "uri": "https://x" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "WebFetch");
        assert_eq!(input.web_fetch_url(), Some("https://x"));
    }

    #[test]
    fn cline_unknown_tool_with_command_field_falls_back_to_bash() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "mystery_runner", "input": { "command": "rm -rf /" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.bash_command(), Some("rm -rf /"));
    }

    #[test]
    fn cline_unknown_tool_without_signals_keeps_raw_name() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "focus_chain", "input": { "depth": 2 } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "focus_chain");
        assert!(input.tool_input.get("_cline_tool_name").is_none());
    }

    #[test]
    fn cline_non_object_input_falls_back_to_raw() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "weird", "input": 42 }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "weird");
        assert_eq!(input.tool_input["raw"], 42);
    }

    #[test]
    fn cline_missing_input_is_accepted() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "run_commands" }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert!(input.tool_input.is_object());
    }

    #[test]
    fn cline_empty_body_is_rejected() {
        assert!(matches!(parse(""), Err(InputError::Empty)));
        assert!(matches!(parse("   \n"), Err(InputError::Empty)));
    }

    #[test]
    fn cline_invalid_json_is_rejected() {
        assert!(matches!(parse("not-json"), Err(InputError::Json(_))));
    }

    #[test]
    fn cline_missing_tool_call_is_rejected() {
        let body = r#"{"hookName":"tool_call"}"#;
        assert!(matches!(parse(body), Err(InputError::Malformed(_))));
    }

    #[test]
    fn cline_unsupported_hook_name_is_rejected() {
        let body = r#"{"hookName":"sessionStart","tool_call":{"name":"bash","input":{}}}"#;
        assert!(matches!(
            parse(body),
            Err(InputError::UnsupportedEvent { name: Some(_), .. })
        ));
    }

    #[test]
    fn cline_missing_hook_name_with_tool_call_is_rejected() {
        let body = r#"{"tool_call":{"name":"bash","input":{}}}"#;
        assert!(matches!(
            parse(body),
            Err(InputError::UnsupportedEvent { name: None, .. })
        ));
    }

    #[test]
    fn cline_legacy_pretooluse_rejects_wrong_hook_name() {
        let body =
            r#"{"hookName":"sessionStart","preToolUse":{"toolName":"bash","parameters":{}}}"#;
        assert!(matches!(
            parse(body),
            Err(InputError::UnsupportedEvent { .. })
        ));
    }

    #[test]
    fn cline_empty_tool_name_is_rejected() {
        let body = r#"{"hookName":"tool_call","tool_call":{"name":"   ","input":{}}}"#;
        assert!(matches!(parse(body), Err(InputError::EmptyToolName)));
    }

    #[test]
    fn cline_array_payload_is_rejected() {
        assert!(matches!(parse("[]"), Err(InputError::Json(_))));
    }

    #[test]
    fn cline_command_alias_cmd_is_promoted() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "run_commands", "input": { "cmd": "ls -la" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.bash_command(), Some("ls -la"));
    }

    #[test]
    fn cline_command_alias_shell_command_is_promoted() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "bash", "input": { "shellCommand": "whoami" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.bash_command(), Some("whoami"));
    }

    #[test]
    fn cline_empty_commands_array_leaves_command_unset() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "run_commands", "input": { "commands": [] } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Bash");
        assert!(input.tool_input.get("command").is_none());
    }

    #[test]
    fn cline_mcp_tool_without_server_keeps_raw_name() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "use_mcp_tool",
                "input": { "tool_name": "t", "arguments": { "path": ".env" } }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "use_mcp_tool");
        // arguments are still merged up even when the MCP name cannot be built.
        assert_eq!(input.tool_input["path"], ".env");
    }

    #[test]
    fn cline_mcp_resource_without_server_keeps_raw_name() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "access_mcp_resource", "input": { "uri": "x" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "access_mcp_resource");
    }

    #[test]
    fn cline_mcp_arguments_non_object_value_is_kept() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "use_mcp_tool",
                "input": { "server_name": "s", "tool_name": "t", "arguments": [1, 2] }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "mcp__s__t");
        assert_eq!(input.tool_input["arguments"], serde_json::json!([1, 2]));
    }

    #[test]
    fn cline_unknown_tool_with_url_field_falls_back_to_webfetch() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": { "name": "mystery_fetcher", "input": { "href": "https://x" } }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "WebFetch");
        assert_eq!(input.web_fetch_url(), Some("https://x"));
    }

    #[test]
    fn cline_unknown_tool_with_content_and_path_falls_back_to_write() {
        let body = r#"{
            "hookName": "tool_call",
            "tool_call": {
                "name": "mystery_writer",
                "input": { "absolutePath": "/tmp/x", "content": "data" }
            }
        }"#;
        let input = parse(body).unwrap();
        assert_eq!(input.tool_name, "Write");
        assert_eq!(input.file_path(), Some("/tmp/x"));
        assert_eq!(input.write_payload(), Some("data"));
    }

    use crate::testing::proptest::arbitrary_utf8_bytes;
    use proptest::prelude::*;

    proptest! {
        // parse() is total over arbitrary input strings: it returns
        // Ok(HookInput) or one of the structured InputError variants
        // and never panics. Drives the fail-closed contract at the
        // adapter boundary.
        #[test]
        fn pbt_parse_is_total_on_arbitrary_utf8(bytes in arbitrary_utf8_bytes()) {
            let body = String::from_utf8_lossy(&bytes);
            let _ = parse(&body);
        }

        // Envelope shapes outside the documented `{ hookName, tool_call |
        // preToolUse }` contract must produce a structured error, never a
        // half-populated HookInput.
        #[test]
        fn pbt_invalid_envelope_returns_err(
            body in prop_oneof![
                Just("null".to_string()),
                Just("true".to_string()),
                Just("0".to_string()),
                Just("\"x\"".to_string()),
                Just("[]".to_string()),
                Just("{}".to_string()),
                Just(r#"{"hookName":"tool_call"}"#.to_string()),
                Just(r#"{"tool_call":{"name":"bash","input":{}}}"#.to_string()),
                Just(r#"{"hookName":"weird","tool_call":{"name":"bash","input":{}}}"#.to_string()),
                Just(r#"{"hookName":"tool_call","tool_call":{"name":"","input":{}}}"#.to_string()),
            ],
        ) {
            match parse(&body) {
                Err(
                    InputError::Empty
                    | InputError::Json(_)
                    | InputError::UnsupportedEvent { .. }
                    | InputError::Malformed(_)
                    | InputError::EmptyToolName,
                ) => {},
                other => prop_assert!(
                    false,
                    "expected a structured error for body {body:?}, got {other:?}",
                ),
            }
        }
    }
}
