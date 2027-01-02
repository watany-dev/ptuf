# Wiring ptuf into a coding agent

ptuf ships first-class adapters for **Claude Code**, **Codex**, **GitHub
Copilot**, **Kiro CLI**, **Cline**, **Cursor**, **Pi Coding Agent**, **OpenCode**, and **Google Antigravity CLI**. The same policy engine
and YAML plugins back every host; only the hook-protocol envelope differs.

This page is the user-facing how-to. For the underlying hook protocol, exit
codes per agent, and the full payload contract, see the design notes:

- `docs/design/cli-and-hooks.md` — CLI surface and per-host adapter contracts
- `docs/design/kiro-cli.md` — Kiro tool-name / payload normalization
- `docs/design/antigravity.md` — Antigravity hook contract, as observed on the
  real CLI
- `docs/design/decision-model.md` — `Allow` / `Monitor` / `Ask` / `Deny`
  semantics

## Auto-detect

`ptuf init` with no agent argument scans cwd / `$HOME` and installs the
`PreToolUse` hook into every reachable host:

| Agent       | Detection condition                              | Install target                            |
|-------------|--------------------------------------------------|-------------------------------------------|
| ClaudeCode  | `$HOME/.claude/`                                 | `$HOME/.claude/settings.json`             |
| Codex       | `<repo>/.codex/` or `$HOME/.codex/`              | `<repo>/.codex/{hooks.json,config.toml}`  |
| Copilot     | `<repo>/.github/`                                | `<repo>/.github/hooks/ptuf.json`          |
| Kiro (v3)   | `<repo>/.kiro/` or `$HOME/.kiro/`                | `$HOME/.kiro/hooks/ptuf.json` (default global) or `<repo>/.kiro/hooks/ptuf.json`; `ptuf init kiro-v2` instead patches `<repo>/.kiro/agents/*.json` and `$HOME/.kiro/agents/*.json` |
| Cline       | `<repo>/.clinerules/`, `<repo>/.cline/`, `$HOME/Documents/Cline/`, or `$HOME/.cline/` | `<repo>/.clinerules/hooks/PreToolUse` |
| Cursor      | `<repo>/.cursor/` or `$HOME/.cursor/`            | `<repo>/.cursor/hooks.json` (`--scope global` → `$HOME/.cursor/hooks.json`) |
| Pi          | `<repo>/.pi/` or `$HOME/.pi/agent/`              | `$HOME/.pi/agent/extensions/ptuf.ts` (default global) or `<repo>/.pi/extensions/ptuf.ts` |
| OpenCode    | `<repo>/.opencode/` or `<repo>/opencode.json`     | `$XDG_CONFIG_HOME/opencode/plugins/ptuf.ts` (default global) or `<repo>/.opencode/plugins/ptuf.ts` |
| Antigravity | `$HOME/.gemini/config/` or `$HOME/.gemini/antigravity{,-cli,-ide}/` | `$HOME/.gemini/config/hooks.json` (`--scope local` → `<repo>/.agents/hooks.json`) |

Pin to a single adapter with `ptuf init <agent>` (`claude-code` / `codex`
/ `copilot` / `kiro` / `kiro-v2` / `kiro-v3` / `cline` / `cursor` / `pi` / `opencode`
/ `opencode-v1` / `opencode-v2` / `antigravity`).

## Common flags

Every `ptuf init` invocation accepts:

| Flag | Effect |
| --- | --- |
| `--dry-run` | Print what would be written without touching files (verify is automatically off) |
| `--no-verify` | Skip the post-install synthetic deny + policy-load failure check (verify is on by default) |

`--json` is a global, top-level flag that emits a machine-readable
verify report: `ptuf --json init [<agent>]`.

## Removing the hooks

`ptuf uninstall [<agent>]` takes out what `ptuf init` registered: every agent
when none is named, in `$HOME` and the current repository. Run it before you
delete the binary; see [Uninstalling](install.md#uninstalling).

## Claude Code

```bash
ptuf init claude-code            # writes ~/.claude/settings.json
ptuf init claude-code --dry-run
ptuf init claude-code --no-verify
```

The installer adds (or updates, idempotently) a `PreToolUse` hook entry
matching `Bash|PowerShell|Monitor|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*` and pointing at the
absolute path of `ptuf hook claude-code`. It detects an existing ptuf entry
by the `name: "ptuf"` marker and also recognises the legacy
`hook claude-code` command tail.

Installed with an earlier version? Run `ptuf init claude-code` again: an entry
that still has an old default matcher gains `PowerShell`, `Monitor`, `Grep` and
`Glob`. A matcher you edited yourself, or an entry shared with another hook, is
left as it is; add `PowerShell|Monitor|Grep|Glob` to it by hand. `PowerShell`
calls are judged by the `Bash` rules, and syntax ptuf does not read (variables
other than `$env:NAME`, `( )`, `{ }`) asks for confirmation.

## Codex

```bash
ptuf init codex                  # writes <repo>/.codex/{hooks.json,config.toml}
ptuf init codex --dry-run
ptuf init codex --no-verify
```

Hook matcher is `Bash|apply_patch|view_image|mcp__.*`, command is `<absolute>/ptuf hook
codex`, and `features.hooks = true` is set. Running `ptuf init codex` again adds
`view_image` to an entry that still has the old default matcher; Codex then asks
you to approve the changed hook. Because Codex `PreToolUse`
cannot prompt interactively, the adapter converts `Ask` decisions to `Deny`.

**Approve the hook before you rely on it.** Codex skips a hook it has not
been told to trust, and the command then runs unchecked:

1. Trust the project in Codex. `<repo>/.codex/` is ignored in an untrusted
   project.
2. Start Codex, run `/hooks`, and trust the `ptuf hook codex` entry. In the
   desktop app, open Settings > Hooks.

Codex asks again whenever the hook definition changes, for example when the
path of the `ptuf` binary in `hooks.json` changes. `ptuf init codex` does not
check the approval, so it prints this reminder on every run, including when
the hook is already approved. It never writes the approval itself, because
that would bypass Codex's review.

## GitHub Copilot

```bash
ptuf init copilot                # writes <repo>/.github/hooks/ptuf.json
ptuf init copilot --dry-run
ptuf init copilot --no-verify
```

The written `preToolUse` entry contains both `bash` and `powershell` command
strings. The Copilot `preToolUse` protocol treats non-zero exit as a hook
**failure** and may let the tool call proceed — to stay fail-closed, the
adapter always exits `0` and emits a bare JSON envelope (no
`hookSpecificOutput` wrapper). `Ask` decisions become `Deny` for the same
non-interactive reason as Codex. That includes `powershell` lines ptuf cannot
read in full (variables other than `$env:NAME`, `( )`, `{ }`).

## Kiro CLI (v3, default)

```bash
ptuf init kiro                      # writes $HOME/.kiro/hooks/ptuf.json
ptuf init kiro --scope local        # writes <repo>/.kiro/hooks/ptuf.json (alias: --workspace-only)
ptuf init kiro --scope local --root <dir>
ptuf init kiro-v3                   # pinned spelling of the same adapter
```

Kiro CLI V3 loads standalone hook documents from `.kiro/hooks/*.json` in
the workspace and from `~/.kiro/hooks/*.json` globally, alongside each
other, for every agent profile. The installer owns one document,
`ptuf.json`, holding a single `PreToolUse` command hook:

```json
{
  "version": "v1",
  "hooks": [
    {
      "name": "ptuf",
      "trigger": "PreToolUse",
      "matcher": "*",
      "action": { "type": "command", "command": "<ptuf> hook kiro-v3" },
      "timeout": 30,
      "enabled": true
    }
  ]
}
```

Re-running is idempotent; a ptuf entry that was disabled or retargeted is
restored in place, and other hooks in the same file are preserved. Agent
profiles are never touched. Every `*.json` under `.kiro/hooks/` (and the
managed `ptuf.json`, even before it exists) is protected by
`core.self_protection.kiro-settings`, together with the executables those
hooks run.

The V3 engine sends PascalCase `hook_event_name: "PreToolUse"` and V3 tool
IDs: `execute_bash` → `Bash`, `execute_pwsh` → `PowerShell`, `read_file` → `Read`,
`fs_write` / `fs_append` → `Write`, `str_replace` → `Edit`, `delete_file` →
`Write` (target path only), `web_fetch` → `WebFetch`,
`list_directory` / `file_search` / `grep_search` → `mcp__kiro__*`, and
`mcp_<server>_<tool>` → `mcp__<server>__<tool>`. Deny is exit `2` with the
reason on stderr. Unlike v2, **Ask is preserved**: ptuf exits `0` and
prints `{"hookSpecificOutput":{"permissionDecision":"ask",…}}`, and Kiro
asks the user before running the tool (or denies it when no prompt is
available, e.g. headless runs).

Two Kiro behaviours to keep in mind: hooks only run in workspaces Kiro
trusts, and a hook that crashes or times out (any exit other than `2`)
does not block the tool. ptuf itself always exits `2` on its own internal
failures.

## Kiro CLI (v2)

```bash
ptuf init kiro-v2                   # patches every <repo>/.kiro/agents/*.json and $HOME/.kiro/agents/*.json
ptuf init kiro-v2 --dry-run
ptuf init kiro-v2 --no-verify
ptuf init kiro-v2 --workspace-only  # patch only <repo>/.kiro/agents/*.json
ptuf init kiro-v2 --global          # patch only $HOME/.kiro/agents/*.json
ptuf init kiro-v2 --new-agent       # legacy: create a single ptuf-guarded.json
```

Kiro CLI changed its hook contract in V3, so each Kiro adapter carries its
own versioned token. The bare `kiro` token is a **floating alias for the
newest Kiro adapter in this build** (currently v3); pass `kiro-v2` for the
CLI 2.x V2 / Classic engines, which do not read `.kiro/hooks/`. Kiro CLI
2.x keeps starting the V2 engine until you opt in to V3, and both installs
can coexist.

The audit name stays `kiro` across generations so audit records remain
comparable. The `command` written into agent JSON, by contrast, is always
the versioned `ptuf hook kiro-v2` — writing the alias would let an
existing install silently change generation on a ptuf upgrade.

The default mode reads every `*.json` directly under both
`<repo>/.kiro/agents/` and `$HOME/.kiro/agents/`, appends a
`hooks.preToolUse` entry that invokes `<ptuf> hook kiro-v2`, and is
idempotent (re-running detects existing entries by the `hook kiro-v2`
command tail). Entries left by earlier ptuf releases in the unversioned
`hook kiro` form are recognized too and rewritten in place to the
versioned form rather than duplicated. `.md` agents are skipped and
reported under `skipped_non_json_agents` in the verify report.

When neither scope contains any agent JSON, the installer falls back to
creating `agents/default.json` (not `ptuf-guarded.json`) in the highest-
priority scope so the hook still gets wired up. Each scope's
`settings/cli.json` `chat.defaultAgent` is consulted to verify the
referenced agent JSON exists; a dangling reference fails closed with
`InitError::Schema`. The patched JSON files are added to
`core.self_protection.kiro-settings`, so a guarded session cannot rewrite
them to remove the hook.

CLI 2.x `preToolUse` payloads use a different vocabulary than Claude Code,
so the adapter normalises tool names and `tool_input` keys before the
engine sees them (`shell` / `execute_bash` → `Bash`, `fs_read` → `Read`,
`fs_write` → `Write`, `web_fetch` → `WebFetch`, `@server/tool` →
`mcp__server__tool`, etc.). See `docs/design/kiro-cli.md` for the full
normalization table. As with Codex and Copilot, `Ask` decisions become
`Deny` because the CLI 2.x `preToolUse` hook does not define an interactive
prompt channel.

The V3 engine keeps running legacy agent-profile hooks (it accepts the
camelCase trigger as an alias) but sends them V3 payloads. Both Kiro
adapters pick the vocabulary from the payload's `hook_event_name`
spelling, so a `kiro-v2` install keeps guarding after the engine switch.

## Cline

```bash
ptuf init cline                  # writes <repo>/.clinerules/hooks/PreToolUse
ptuf init cline --dry-run
ptuf init cline --no-verify
```

The installer writes a Cline `PreToolUse` file hook:

- Unix / macOS: `<repo>/.clinerules/hooks/PreToolUse`
- Windows: `<repo>/.clinerules/hooks/PreToolUse.ps1`
- Global fallback (no repo root): `~/Documents/Cline/Hooks/PreToolUse[.ps1]`

Unlike the other hosts, the Cline hook is an *executable wrapper script*
(installed mode `0700` on Unix) rather than a config-file command entry.
The wrapper `exec`s `<absolute>/ptuf hook cline`. Re-running the installer
is idempotent — it recognises a ptuf-managed wrapper by the
`ptuf-managed: cline PreToolUse` marker and refuses to overwrite an
unmanaged `PreToolUse` hook.

Both wrapper locations (repo-local and global, with and without `.ps1`)
are covered by `core.self_protection.cline-settings`, so a guarded session
cannot delete or rewrite the wrapper to remove the hook.

Cline delivers its payload inside a `hookName` envelope, in either the SDK
`tool_call` form or the legacy `preToolUse` form; the adapter accepts both
and normalises tool names / input keys before the engine sees them
(`run_commands` / `execute_command` → `Bash`, `read_files` → `Read`,
`write_file` → `Write`, `use_mcp_tool` → `mcp__server__tool`, etc.). Cline
file hooks are fail-open on process failures in some paths, so the adapter
always exits `0` and expresses blocks with `{"cancel":true,…}` JSON. `Ask`
decisions become `Deny` because Cline `PreToolUse` file hooks have no
uniformly reliable interactive review channel.

> Cline hooks are not a sandbox. If Cline is run with hooks disabled or in
> a mode that bypasses hooks, ptuf cannot inspect or block tool calls.

## Cursor

```bash
ptuf init cursor                 # writes <repo>/.cursor/hooks.json
ptuf init cursor --scope global  # writes $HOME/.cursor/hooks.json
ptuf init cursor --root <path>   # start repo discovery from <path>
ptuf init cursor --hooks <path>  # patch this exact hooks.json file
ptuf init cursor --dry-run
ptuf init cursor --no-verify
```

The installer adds (or updates, idempotently) a `version: 1`
`hooks.preToolUse` entry pointing at `<absolute>/ptuf hook cursor`, with a
`matcher` of `Shell|Bash|Read|ReadFile|Grep|Glob|LS|Write|Edit|Delete|ApplyPatch|MCP|WebFetch|Fetch|mcp__.*`,
a `timeout` of `10`, and `failClosed: true`. Existing ptuf entries are
detected by the `hook cursor` command tail; other hooks in the file are
preserved.

`<repo>/.cursor/hooks.json` and `$HOME/.cursor/hooks.json` are covered by
`core.self_protection.cursor-settings`, and executables referenced by their
`preToolUse` commands by `core.self_protection.hook-script`. A file patched
via `--hooks <path>` outside those two locations is not protected.

Cursor dispatches several hook events; the adapter enforces
`preToolUse`, `beforeShellExecution` (→`Bash`), `beforeReadFile` (→`Read`),
and `beforeMCPExecution` (→`mcp__server__tool`). Any other event
(`postToolUse`, `afterFileEdit`, `sessionStart`, …) fails closed with
`core.engine.invalid-payload`. Tool names and `tool_input` keys are
normalised before the engine sees them (`Shell` → `Bash`, `ReadFile` →
`Read`, `Fetch` → `WebFetch`, `mcp__*` → `mcp__server__tool`, etc.), with
camelCase (`hookEventName` / `toolName` / `toolInput`) accepted as aliases.

Unlike Codex / Copilot / Kiro / Cline, Cursor has its own interactive
`Ask` channel, so `Ask` decisions are **preserved** (`{"permission":"ask",…}`,
exit `0`) rather than demoted to a hard deny. Only hook-driven agent tool
execution is guarded; Tab completion, manual edits, and commands typed
directly into the terminal never reach a hook and are out of scope.

## Pi Coding Agent

```bash
ptuf init pi                     # writes $HOME/.pi/agent/extensions/ptuf.ts
ptuf init pi --scope local       # writes <repo>/.pi/extensions/ptuf.ts
ptuf init pi --root <path>       # start repo discovery from <path>
ptuf init pi --extension <path>  # write this exact extension file
ptuf init pi --dry-run
ptuf init pi --no-verify
```

The installer writes a managed TypeScript extension that registers a
`tool_call` handler spawning `ptuf hook pi` with Pi's raw event payload.
Normalisation (`bash`→`Bash`, `grep`→`mcp__pi__grep`, unknown tools→
`mcp__pi__*`) happens in Rust, not in the extension.

Environment variables read by the extension:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PTUF_PI_ASK_MODE` | `confirm-if-ui-else-deny` | How to handle `ask` decisions |
| `PTUF_PI_TIMEOUT_MS` | `10000` | Hook subprocess timeout; abort then SIGKILL |

Patched extension paths are covered by
`core.self_protection.pi-settings`, so a guarded session cannot rewrite
the extension to remove the hook.

Limitations: project-local installs trust the repo; **global scope is
recommended**. Each tool call spawns a fresh `ptuf` process. Non-interactive
`ask` decisions deny by default.

## Behavior summary

| Host | Allow / Monitor | Ask | Deny | Failure mode |
| --- | --- | --- | --- | --- |
| Claude Code | exit `0`, no JSON | exit `0`, `permissionDecision: "ask"` | exit `2`, `permissionDecision: "deny"` + reason on stderr | `core.engine.invalid-payload` deny at exit `2` |
| Codex | exit `0`, no JSON | converted to **deny** | exit `2`, `permissionDecision: "deny"` + reason on stderr | `core.engine.invalid-payload` deny at exit `2` |
| GitHub Copilot | exit `0`, empty stdout | converted to **deny** | exit `0`, bare `{"permissionDecision":"deny",…}` JSON + reason on stderr | bare deny JSON at exit `0` |
| Kiro CLI v3 | exit `0`, empty stdout | **preserved**, exit `0`, `{"hookSpecificOutput":{"permissionDecision":"ask",…}}` JSON | exit `2`, reason on stderr only (no envelope) | `core.engine.invalid-payload` deny at exit `2` |
| Kiro CLI v2 | exit `0`, empty stdout | converted to **deny** | exit `2`, reason on stderr only (no envelope) | `core.engine.invalid-payload` deny at exit `2` |
| Cline | exit `0`, stdout `{}` | converted to **deny**, exit `0`, cancel JSON | exit `0`, `{"cancel":true,…}` JSON + reason on stderr | `core.engine.invalid-payload` cancel JSON at exit `0` |
| Cursor | exit `0`, `{"permission":"allow"}` JSON | **preserved**, exit `0`, `{"permission":"ask",…}` JSON | exit `2`, `{"permission":"deny",…}` JSON + reason on stderr | `core.engine.invalid-payload` deny JSON at exit `2` |
| Pi | exit `0`, `{"decision":"allow"}` JSON | **preserved**, exit `0`, `{"decision":"ask",…}` JSON | exit `2`, `{"decision":"deny",…}` JSON + reason on stderr | `core.engine.invalid-payload` deny JSON at exit `2` |
| Antigravity | exit `0`, `{"decision":"allow"}` JSON | exit `0`, `{"decision":"force_ask",…}` JSON | exit `0`, `{"decision":"deny",…}` JSON + reason on stderr | deny JSON at exit `0`; if ptuf itself cannot run, the registered command prints the deny |

Hook stdin payloads are capped at 8 MiB across every host. Unreadable,
oversized, or invalid-JSON stdin is rejected with the reserved
`core.engine.invalid-payload` rule so the host blocks the tool — `exit 1`
would only surface a non-blocking warning and let the call through.

## Google Antigravity CLI

```bash
ptuf init antigravity                # writes $HOME/.gemini/config/hooks.json
ptuf init antigravity --scope local  # writes <repo>/.agents/hooks.json
ptuf init antigravity --root <path>  # with --scope local: start repo discovery here
ptuf init antigravity --hooks <path> # patch this exact hooks.json file
ptuf init antigravity --dry-run
ptuf init antigravity --no-verify
```

**Supported:** Antigravity CLI (`agy`) 1.5.30 or later. Blocking is confirmed
with 1.6.7 on Linux. The Antigravity app, the IDE, macOS, and Windows are
untested; check that a denied command is really blocked before relying on
ptuf there.

The installer adds one entry named `ptuf-<random>` that matches every tool.
Keep the random name: a repository can switch off a hook in your home
directory by naming it in its own `.agents/hooks.json`. Rerunning init keeps
the name, replaces ptuf entries that are disabled, narrowed, or outdated, and
leaves other hooks alone.

**Failures block the call.** Antigravity runs the tool when a hook crashes,
times out, or prints nothing, so the registered command prints a deny when
ptuf cannot run, and ptuf denies by itself after 20 seconds
(`core.engine.deadline-exceeded`). If you delete the ptuf binary, every tool
call is blocked until you remove the entry from `hooks.json`. Rerun
`ptuf init antigravity` after `brew upgrade ptuf`, which can move the binary.

**`ask` needs an interactive session.** ptuf answers `force_ask`, which
prompts even when the command is on the always-allow list. In `agy -p` with
`--dangerously-skip-permissions` or the always-proceed setting, Antigravity
runs the tool **without asking**. `deny` works in every mode, so use it for
what must never run unattended.

Besides `run_command`, ptuf judges `run_workflow` scripts and text sent to a
running task as shell commands, and decodes the `file://` paths Antigravity
accepts. `/btw` questions do not call hooks.

`core.self_protection.antigravity-settings` covers the `hooks.json` in
`$HOME/.gemini/config/`, in `.agents/`, `.agent/`, `_agents/`, and `_agent/`
from the working directory up to the repository root, and in their
`plugins/<name>/` directories.

## OpenCode

OpenCode broke its plugin API between v1 and v2: a v1 plugin
(`@opencode-ai/plugin` + `tool.execute.before`) does not load under
OpenCode v2, which expects `@opencode/plugin` + `Plugin.define({ id, setup })`
+ `ctx.tool.hook("execute.before", …)`. ptuf ships both generations, so
each ptuf build stays compatible with whichever OpenCode the user runs.

```bash
ptuf init opencode      # floating alias: newest adapter (currently v2)
ptuf init opencode-v2   # pin the v2 plugin API
ptuf init opencode-v1   # pin the v1 plugin API (legacy OpenCode)
ptuf init opencode --scope local --root /path/to/repo
```

Either generation installs to the **same** managed plugin path
(`$XDG_CONFIG_HOME/opencode/plugins/ptuf.ts` by default, or
`<repo>/.opencode/plugins/ptuf.ts` with `--scope local`); only the file
*content* carries the generation, so a host only ever loads one ptuf
plugin. The bare `opencode` token is a **floating alias for the newest
adapter in this build** — it will follow ptuf forward when the next API
lands, so pass `opencode-v1` / `opencode-v2` explicitly to pin a
generation. An unknown `opencode-v3` token is rejected until that adapter
exists. The generated plugin spawns the *versioned* token (`ptuf hook
opencode-v2`), never the alias, so an install made today keeps its
generation across ptuf upgrades.

With no agent argument, `ptuf init` reads the managed plugin marker at the
actual install target and preserves that generation, including legacy
`plugin/ptuf.ts` installs. New installs and unknown or conflicting markers
require an explicit `ptuf init opencode-v1` or `ptuf init opencode-v2`;
auto-detection does not guess the host API from directory names.

The plugin builds a minimal JSON payload (`tool_name`, `tool_input`,
optional `opencode` metadata) and spawns `ptuf hook opencode-v1` /
`opencode-v2` with an absolute binary path embedded at init time. Older
ptuf releases wrote `plugin/ptuf.ts`; rerunning init migrates the managed
file to `plugins/ptuf.ts`, while self-protection still guards both paths.
The audit name stays `opencode` across both generations so audit records
remain comparable.

OpenCode native tool names (`bash` in v1 / `shell` in v2, `read`, `apply_patch` / legacy `patch`, `grep`, …) are
normalised in Rust (`src/cli/opencode_input.rs`) to the same canonical
vocabulary as the other adapters. Unknown tools map to
`mcp__opencode__<sanitized>` so existing MCP path extraction and
self-protection rules apply without a new subsystem.

**Ask demotion:** OpenCode has a `permission.ask` plugin hook, but it is
known to fail silently in some builds and `tool.execute.before` cannot
start interactive confirmation. ptuf therefore demotes Ask to Deny
(exit `2`, bare `{"decision":"deny",…}` JSON) — same posture as Codex /
Copilot / Kiro / Cline. Both generations share this contract.

Edits to `opencode.json` / `opencode.jsonc` hit
`core.self_protection.opencode-config` (ask, so Deny here), because a
`"-ptuf"` entry in `plugins` switches the guardrail off. Reading the file
is not affected.

**Environment:** `PTUF_OPENCODE_TIMEOUT_MS` (default 10000).

**Limitations (MVP):** MCP / custom tools use generic `mcp__opencode__*`
identity; `opencode.json` permissions are not modified; audit metadata
(`sessionId`, `callId`, …) is not yet copied into audit records.
