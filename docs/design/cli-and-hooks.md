# CLI と Hook 統合

ptuf は CLI バイナリとして配布され、同時に Claude Code / Codex / GitHub
Copilot / Kiro CLI / Cline / Cursor / Pi Coding Agent / OpenCode / Google Antigravity CLI の hook adapter を提供する。
Kiro 固有の正規化や fail-closed 経路の詳細は [`kiro-cli.md`](kiro-cli.md)、Antigravity の契約・正規化・登録は
[`antigravity.md`](antigravity.md) を参照。

## 実装済みサブコマンド

```bash
ptuf hook claude-code
ptuf hook codex
ptuf hook copilot
ptuf hook kiro           # kiro = その build の最新 Kiro adapter への floating alias
ptuf hook kiro-v3
ptuf hook kiro-v2
ptuf hook cline
ptuf hook cursor
ptuf hook pi
ptuf hook opencode       # opencode = その build の最新 OpenCode adapter への floating alias
ptuf hook opencode-v2
ptuf hook opencode-v1
ptuf hook antigravity
ptuf [--json] check --tool Bash 'git reset --hard HEAD~1'
ptuf [--json] plugin check ./ptuf-plugin.yaml
ptuf [--json] init                       # auto-detect every agent
ptuf [--json] init claude-code           # pin to one adapter
ptuf [--json] init claude-code --no-verify
ptuf [--json] init claude-code --dry-run
ptuf [--json] uninstall                  # every agent
ptuf [--json] uninstall cursor --scope local --dry-run
ptuf update [--check] [--version <TAG>] [--force]
ptuf [--json] audit [--path <FILE>] [--decision <deny|ask|monitor|allow>]
                    [--rule <ID>] [--tool <NAME>]
                    [--since <CANONICAL_RFC3339|<N>m|<N>h|<N>d>]
                    [--limit <N>] [--stats]
```

| サブコマンド | 用途 |
| --- | --- |
| `ptuf hook <agent>` | hook 本体。stdin JSON を評価する |
| `ptuf check --tool <name> <command>` | 単発評価 |
| `ptuf plugin check <path>` | plugin rule の `tests:` を実行 |
| `ptuf init [<agent>] [--no-verify] [--dry-run]` | agent 側の hook 設定を配線 (verify は既定 ON、`--dry-run` 時は自動 OFF) |
| `ptuf uninstall [<agent>] [--dry-run]` | `ptuf init` が書いた登録を外す ([登録の解除](#登録の解除)) |
| `ptuf update [--check] [--version <TAG>] [--force]` | GitHub Releases から最新 tag を取得し、`cargo install --force` または cargo-dist 製 installer を auto-detect で起動して binary を差し替える |
| `ptuf [--json] audit` | 監査 JSONL の閲覧。書き込み経路には触れない |
| `ptuf --help`, `ptuf --version` | 情報表示 |

`--json` はトップレベルの global flag で、サブコマンド **の前** にのみ
書ける (`ptuf --json init ...`)。`hook <agent>` は host 側の出力形が
固定なので `--json` を parse 段で reject する。

`ptuf init` は引数なしで auto-detect を行う:

| Agent | 検出条件 | install 先 |
|---|---|---|
| ClaudeCode | `$HOME/.claude/` | `$HOME/.claude/settings.json` |
| Codex | `<repo>/.codex/` または `$HOME/.codex/` | repo 配下の `.codex/` |
| Copilot | `<repo>/.github/` | `<repo>/.github/hooks/ptuf.json` |
| Kiro | `<repo>/.kiro/` または `$HOME/.kiro/` | v3 (既定): `$HOME/.kiro/hooks/ptuf.json` (`--workspace-only` / `--scope local` で `<repo>/.kiro/hooks/ptuf.json`)。v2 (`ptuf init kiro-v2`): 両 scope の `.kiro/agents/*.json` を一括 patch (空 scope は `agents/default.json` で fallback) |
| Cline | `<repo>/.clinerules/` `.cline/`、または `$HOME/Documents/Cline/` `.cline/` | repo 配下 `.clinerules/hooks/PreToolUse` または `$HOME/Documents/Cline/Hooks/PreToolUse` |
| Cursor | `<repo>/.cursor/` または `$HOME/.cursor/` | `<repo>/.cursor/hooks.json` (`--scope global` で `$HOME/.cursor/hooks.json`) |
| Pi | `<repo>/.pi/` または `$HOME/.pi/agent/` | `$HOME/.pi/agent/extensions/ptuf.ts` (default global) または `<repo>/.pi/extensions/ptuf.ts` (local) |
| OpenCode | `<repo>/.opencode/` または `<repo>/opencode.json` | `$XDG_CONFIG_HOME/opencode/plugins/ptuf.ts` (default global) または `<repo>/.opencode/plugins/ptuf.ts` (local)。世代は install 先ではなく**中身**が持つ |
| Antigravity | `$HOME/.gemini/config/` または `$HOME/.gemini/antigravity{,-cli,-ide}/` | `$HOME/.gemini/config/hooks.json` (`--scope local` で `<repo>/.agents/hooks.json`) |

検出 0 件 → exit `1` + `no agent detected` を stderr に出す。1 件以上
→ 全部 install + verify。verify がいずれかで失敗すれば exit `1`。
`--dry-run` は計画のみ (verify off)、`--no-verify` は書き込むが verify
を走らせない。`<agent>` を明示すれば auto-detect を bypass し単独
install になる。OpenCode は検出時に version を区別できないため、
auto-detect では実際の install 先にある managed plugin の marker で世代を維持する
(旧 `plugin/ptuf.ts` も対象)。新規・世代不明・marker の競合時は書き込まず、
`ptuf init opencode-v1` / `ptuf init opencode-v2` の明示指定を要求する。

## 終了コード

| 条件 | exit |
| --- | --- |
| `Allow` / `Monitor` / Claude Code・Cursor・Pi・Kiro v3 の `Ask` | `0` |
| `Deny` (Claude Code / Codex / Kiro / Cursor / Pi / OpenCode) | `2` |
| Copilot / Cline / Antigravity の **すべての Decision** | `0` |
| 内部エラー、引数不正、plugin check fail、init verify fail、update 失敗 (curl 不在 / updater 非ゼロ)、`audit` の I/O エラー / 引数不正 / default path 解決不能、`hook antigravity` が stdout に書けないとき | `1` |

Codex / Kiro v2 / OpenCode では `Ask` を `Deny` へ変換するため、実際には
exit `2` になる。Kiro v3 は native の `permissionDecision: "ask"` を exit `0` で返す。
Cursor は Claude Code と同じく `Ask` channel を持つため `Ask` を降格せず、
`{"permission":"ask",…}` を exit `0` で返す (下記「Cursor への登録」参照)。


Pi Coding Agent extension は TypeScript bridge 経由で `ptuf hook pi` を
spawn する。すべての Decision で bare JSON envelope
(`{"decision":"allow"|"monitor"|"ask"|"deny",…}`) を stdout に書き、
`Allow` / `Monitor` / `Ask` は exit `0`、`Deny` と reserved rule は exit `2`
とする。Cursor と同じく `Ask` を降格しない。extension 側は exit `0` と
`2` のみを有効とみなし、exit `1` や空 stdout は fail-closed deny として
扱う。stdout / stderr は 64 KiB で打ち切り、timeout 後は abort に続いて
SIGKILL する。stdout の `decision` と exit code の食い違い
(`deny` なのに exit `0`、あるいはその逆) も fail-closed deny。`Ask` は
exit `0` なので「exit `0` ⇒ permitted」ではない
(`permitted = decision !== "deny"`)。

Copilot は protocol 上 non-zero exit が hook failure として扱われ得るため、
**すべての Decision で exit `0`** に固定する。Deny は bare JSON envelope
(`hookSpecificOutput` で wrap しない) を stdout に書く。stdout serialize
失敗のみ exit `1`。詳細は下記「hook response」セクションを参照。

Kiro v2 hook は JSON envelope を持たず、`Ask` / `Deny` の reason は stderr のみで
通知する。stdout は常に空。Kiro v3 は `Deny` を stderr + exit `2`、`Ask` を
stdout の `hookSpecificOutput` envelope + exit `0` で通知する。

Cline file hook はプロセス失敗が経路によって fail-open になり得るため、
Copilot と同じく **すべての Decision で exit `0`** に固定し、block は stdout
の `{"cancel":true,…}` JSON で表現する。Allow / Monitor でも空 object `{}` を
stdout に書く。

`ptuf hook <agent>` の stdin payload は最大 8 MiB。上限を超えた場合は JSON parse
に進まず exit `1` とし、stderr に size limit error を出す (Copilot / Cline 経路
では exit `0` + `core.engine.invalid-payload` の deny JSON にフォールバック
する — fail-open を避けるため)。

## Claude Code への登録

`ptuf init claude-code` は `~/.claude/settings.json` に hook を追加する。

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*",
        "hooks": [
          {
            "name": "@watany-dev/ptuf",
            "type": "command",
            "command": "/usr/local/bin/ptuf hook claude-code"
          }
        ]
      }
    ]
  }
}
```

実装上の契約:

- 既存 JSON の未知キーは保持する
- 既存 entry の検出は hook payload の `name: "ptuf"` marker で行う
- 旧形式との互換性のため、command 末尾 `hook claude-code` も検出する
- 既存 entry の matcher が過去の既定値のままなら、現在の既定値に更新する。利用者が
  変えた matcher と、他の hook と共有する entry は変えない
- binary の絶対パス差異は無視する
- 書き込みは temp file + rename の原子的更新
- 対象 path は固定で `$HOME/.claude/settings.json` (HOME unset → `InitError::HomeNotSet`)

### シェルを実行する tool

`PowerShell` と `Monitor` の `command` は `Bash` と同じ rule で判定し、rule の
`tool: Bash` もこの 2 つに一致する。audit には元の tool 名と command を残す。
`Monitor` の `command` は `Bash` と同じ構文として読む。`command` の代わりに `ws` を持つ
`Monitor` はコマンドを実行しないので対象外。

Copilot の `powershell` と Kiro の `execute_pwsh` も `PowerShell` として同じく判定する。

`PowerShell` は `src/facts/powershell.rs` が POSIX のコマンド行に書き換えてから渡す。
読むのは、単語・引用符・`$env:NAME`・パイプ・リスト・リダイレクトからなる行と、削除・
読み書き・取得の標準 cmdlet (別名とパラメータの省略形を含む)。`Remove-Item -Recurse` は
`rm -rf`、`C:\` は `/` として判定する。それ以外の構文 (`$env:` 以外の変数、`( )`、`{ }`、
`[type]::…`、バッククォート) を含む行と、対象のパスをパイプから受け取る cmdlet は、読めた
部分を判定したうえで `core.engine.dynamic-eval` が `Ask` を返す (Copilot では `Deny` に
変わる)。知らない cmdlet は、`Bash` の
知らないコマンドと同じく allow になる。

## Codex への登録

`ptuf init codex` は既定で repo-local な `.codex/` を更新する。

`hooks.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|apply_patch|view_image|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "/usr/local/bin/ptuf hook codex"
          }
        ]
      }
    ]
  }
}
```

`config.toml`:

```toml
[features]
hooks = true
```

実装上の契約:

- repo root が見つからない場合は `InitError::RepoRootNotFound` を返す
  (auto-detect では `.codex/` 検出が repo root を要求しないため、`$HOME/.codex/`
  fallback でも install を試みる)
- `hooks.json` は JSON object、`config.toml` は valid TOML である必要がある
- 既存 entry の検出は command 末尾 `hook codex` で行う
- Codex は未承認の hook を黙って飛ばすため、`/hooks` での承認を促す警告を
  毎回出す (再実行・`--no-verify`・`--dry-run` も含む。rollback した時だけ
  出さない)。承認状態は判定しない: 承認は hook 定義の非公開形式の hash で記録
  され、`config.toml` に entry があっても今の定義が承認済みとは言えない。
  `trusted_hash` を ptuf が書くことは Codex の確認を迂回するため行わない

## GitHub Copilot への登録

`ptuf init copilot` は repo-local な
`<repo>/.github/hooks/ptuf.json` を更新する。

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "matcher": "*",
        "bash": "/usr/local/bin/ptuf hook copilot",
        "powershell": "/usr/local/bin/ptuf hook copilot",
        "timeoutSec": 10
      }
    ]
  }
}
```

実装上の契約:

- repo root が見つからない場合は `InitError::RepoRootNotFound` を返す
- ファイルは JSON object、`version` は `1` (欠落時は `1` で補完)
- 既存 entry の検出は `bash` / `powershell` field の command 末尾
  `hook copilot` で行う
- entry には `bash` と `powershell` の両方を書く (cross-platform)
- 書き込みは temp file + rename の原子的更新

## Kiro CLI への登録

### v3 (既定)

`ptuf init kiro` (= `kiro-v3`) は standalone hook 文書 `.kiro/hooks/ptuf.json` を
作成・更新する。既定は `$HOME/.kiro/hooks/ptuf.json`、`--workspace-only` /
`--scope local` で `<repo>/.kiro/hooks/ptuf.json`、`--root` で repo を明示する。
`--scope` と `--workspace-only` / `--global` の併用、`--new-agent` は parse error。
文書形式・冪等性・制約は [`kiro-cli.md`](kiro-cli.md#kiro-cli-adapter-v3) を参照。

### v2

`ptuf init kiro-v2` の default 動作は **既存 agent JSON への一括 patch**:
列挙対象の各 scope (workspace + home) にある `*.json` をすべて読み込み、
`hooks.preToolUse` 配列に ptuf entry を append する。

scope:

- repo-local: `<repo>/.kiro/agents/*.json`
- global: `$HOME/.kiro/agents/*.json`

```json
{
  "name": "<既存 agent 名>",
  "description": "<既存 description>",
  "tools": ["*"],
  "hooks": {
    "preToolUse": [
      {
        "matcher": "*",
        "command": "/usr/local/bin/ptuf hook kiro-v2",
        "timeout_ms": 10000,
        "cache_ttl_seconds": 0
      }
    ]
  }
}
```

CLI フラグ:

| フラグ | scope | 動作 |
| --- | --- | --- |
| (なし) | workspace + home | 全 agent JSON を patch |
| `--workspace-only` | repo-local のみ | `$HOME` は触らない |
| `--global` | `$HOME` のみ | repo-local は触らない |
| `--new-agent` | (組合せ可能) | legacy 動作: `<scope>/.kiro/agents/ptuf-guarded.json` を単一ファイルとして作成 |

`--workspace-only` + `--global` は parse error。`--new-agent` +
`--workspace-only` も parse error。`--new-agent` + `--global` は許可。
`--scope` / `--root` は v2 では parse error。
Kiro-only フラグを他 adapter / auto-detect に渡しても parse error。

実装上の契約:

- scope filter の解決:
  - `WorkspaceOnly`: repo root 未発見なら `InitError::RepoRootNotFound`
  - `GlobalOnly`: `$HOME` 未設定なら `InitError::HomeNotSet`
  - `Both`: repo / home 両方とも解決できない場合は `InitError::RepoRootNotFound`
- 各 scope について `settings/cli.json` を読み、flat dotted-key
  `"chat.defaultAgent"` を取得する。指定された名前に対応する
  `agents/<name>.json` が同じ scope に存在しない場合は
  **`InitError::Schema` で fail-closed** (新規 init は失敗、verify は出力
  しない)
- `.md` agent ファイル (`.kiro/agents/*.md`) は触らず、verify report の
  `skipped_non_json_agents` に列挙
- 両 scope 合わせて agent JSON が 1 つも見つからない場合のみ、最優先
  scope (workspace > home) に `agents/default.json` を新規作成し
  skeleton + hook を書く (legacy `ptuf-guarded.json` は使わない)
- `--new-agent` 経路では legacy 動作: scope filter が `WorkspaceOnly`
  なら repo 内、`GlobalOnly` なら HOME 内、`Both` なら repo 優先・HOME
  fallback の単一 path `agents/ptuf-guarded.json` を返す
- ファイルは JSON object、新規生成時は default skeleton (`name`,
  `description`, `tools`, `includeMcpJson`, `hooks.preToolUse`) を書く
- 既存 entry の検出は `hooks.preToolUse[].command` 末尾 `hook kiro-v2` で
  行う。旧 ptuf が書いた無印形 (`hook kiro`) はその場で versioned 形へ
  書き換える (`kiro-cli.md` 参照)
- 既存ファイル中の未知 key (`model` / `temperature` / `prompt` /
  `allowedTools` / `resources` 等) は `serde_json::Value` のまま保持される
- 書き込みは temp file + rename の原子的更新
- Unix では temp file を `OpenOptions::create_new(true).mode(0o600)` で
  生成し、rename 先のホスト設定ファイル (settings.json / hooks.json /
  config.toml / agent.json) も owner-only (`0o600`) になる。process
  umask に依存しないため、共有ホスト上で hook 設定が world-readable に
  なる経路を塞ぐ。Windows では NTFS ACL を親ディレクトリから継承する
  既存挙動をそのまま採用する
- 複数ファイル install で `--no-verify` 指定時は capture/restore が回らず、
  ループ途中で write が失敗すると先行ファイルだけ patch 済の状態が残る
  (個別 file の write は atomic だが、ファイル間整合性は保証なし)。
  default の verify 経路では snapshot capture が走り mid-loop crash でも
  自動巻き戻し

## Cline への登録

`ptuf init cline` は他の 4 adapter と異なり、設定ファイルへ command 文字列を
登録するのではなく **実行可能な wrapper script** を書く。Cline の file hook は
スクリプトそのものを実行する仕組みのため。

- repo root が見つかった場合: `<repo>/.clinerules/hooks/PreToolUse`
  (Windows は `PreToolUse.ps1`)
- repo root が無い場合: `$HOME/Documents/Cline/Hooks/PreToolUse[.ps1]` へ
  fallback する。`$HOME` も解決できない場合は `InitError::HomeNotSet`

Unix の wrapper:

```sh
#!/usr/bin/env sh
# ptuf-managed: cline PreToolUse
exec '/usr/local/bin/ptuf' hook cline
```

Windows の wrapper (`PreToolUse.ps1`):

```powershell
# ptuf-managed: cline PreToolUse
& '/usr/local/bin/ptuf' hook cline
exit $LASTEXITCODE
```

実装上の契約:

- Unix では wrapper をモード `0700` で書く (owner のみ実行可)。temp file +
  rename の原子的更新
- 既存 entry の検出は `ptuf-managed: cline PreToolUse` marker で行う。marker
  を持つ既存ファイルは binary path 差異があれば再生成、内容一致なら
  `AlreadyPresent`
- marker を持たない既存 `PreToolUse` は上書きせず `InitError::HookFileConflict`
  を返す
- binary path の quoting は sh では single-quote (`'` → `'\''`)、PowerShell
  では single-quote (`'` → `''`) で行う

## Cursor への登録

`ptuf init cursor` は `<repo>/.cursor/hooks.json` (`--scope global` で
`$HOME/.cursor/hooks.json`) に `version: 1` の `hooks.preToolUse` entry を
追加する。Copilot と同じ JSON-config 系 installer だが、scope/path 解決の
柔軟性が異なる。

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "command": "/usr/local/bin/ptuf hook cursor",
        "matcher": "Shell|Bash|Read|ReadFile|Grep|Glob|LS|Write|Edit|Delete|ApplyPatch|MCP|WebFetch|Fetch|mcp__.*",
        "timeout": 10,
        "failClosed": true
      }
    ]
  }
}
```

path 解決の優先順位 (`init::cursor::resolve_paths`):

- `--hooks <path>` が最優先。指定ファイルをそのまま対象にする (root は
  parent ディレクトリ、無ければ `.`)
- `--scope global`: `$HOME/.cursor/hooks.json`。`$HOME` 不在は
  `InitError::HomeNotSet`
- `--scope local` (default): `--root <path>` を起点 (無ければ cwd) に
  `config::repo::discover` で repo root を探し、`<repo>/.cursor/hooks.json`。
  repo root 不在は `InitError::RepoRootNotFound`

merge 契約 (Copilot と同型):

- `version` 欠如 → `1` を付与。`hooks` / `hooks.preToolUse` を object /
  array として補完
- idempotent 判定は command tail `["hook","cursor"]`。既存 ptuf entry が
  あれば推奨値へ揃え、無ければ追加。他の hook entry は保持
- temp file + rename の原子的更新、mode `0600`
- object であるべき箇所が他の型なら非破壊で `InitError`

`--scope` / `--root` は Cursor / Pi / OpenCode / Kiro v3 / Antigravity で、`--hooks` は
Cursor と Antigravity で共有する。`--extension` は Pi 専用。他 adapter や auto-detect へ渡すと parse error
(`ConflictingFlags`)。Kiro の `--global` との取り違えを避けるため Cursor /
Pi は `--scope global` を採用している。


## Pi Coding Agent への登録

`ptuf init pi` は managed TypeScript extension (`extensions/ptuf.ts`) を
書き込む。デフォルト scope は **global** (`$HOME/.pi/agent/extensions/ptuf.ts`)。

path 解決の優先順位 (`init::pi::resolve_paths`):

- `--extension <path>` が最優先。指定ファイルをそのまま対象にする
- `--scope global` (default): `$HOME/.pi/agent/extensions/ptuf.ts`。
  `$HOME` 不在は `InitError::HomeNotSet`
- `--scope local`: `--root <path>` を起点 (無ければ cwd) に
  `config::repo::discover` で repo root を探し、
  `<repo>/.pi/extensions/ptuf.ts`。repo root 不在は `InitError::RepoRootNotFound`

extension は `pi.on("tool_call", …)` で raw event を `ptuf hook pi` に渡す。
正規化 (`bash`→`Bash`, `grep`→`mcp__pi__grep`, unknown→`mcp__pi__*`) は
Rust (`src/cli/pi_input.rs`) で行う。managed marker (`Managed by ptuf…`,
`ptuf-agent: pi`) を持たない既存ファイルは `InitError::HookFileConflict`。
temp file + rename の原子的更新、Unix では mode `0600`。


## OpenCode への登録

`ptuf init opencode` は managed TypeScript plugin (`plugins/ptuf.ts`) を
書き込む。デフォルト scope は **global**
(`$XDG_CONFIG_HOME/opencode/plugins/ptuf.ts`、未設定時は
`~/.config/opencode/plugins/ptuf.ts`)。`--scope local` は `--root` (無ければ
cwd) 起点の `<repo>/.opencode/plugins/ptuf.ts`。

OpenCode は v1 と v2 で plugin API が破壊的に変わり、v1 plugin は v2 で
ロードされない。ptuf は両世代を同梱し、versioned token で選ぶ
(`src/init/opencode.rs`):

| token | 世代 | plugin entrypoint |
| --- | --- | --- |
| `opencode-v2` (および floating alias `opencode`) | v2 | `@opencode/plugin` + `Plugin.define({ id, setup })` + `ctx.tool.hook("execute.before", …)` |
| `opencode-v1` | v1 | `@opencode-ai/plugin` + `tool.execute.before` |

世代は install **先ではなく plugin の中身**が持つ。両世代とも managed path
`plugins/ptuf.ts` に書き込むため、host が同時にロードする ptuf plugin は常に
1 つ。marker は v1 が `ptuf-agent: opencode`、v2 が
`ptuf-agent: opencode-v2` で、前者は後者の prefix のため単一の
`is_ptuf_managed` 判定で両世代を回収でき、`opencode-v1` / `opencode-v2` は
互いの managed ファイルを上書き更新できる。書き込む spawn token は常に
versioned (`ptuf hook opencode-v1` / `opencode-v2`) なので、既存 install が
ptuf upgrade で勝手に世代を変えることはない。audit 名は両世代とも
`opencode`。

required marker (`Managed by ptuf…`, `ptuf-agent: opencode`) を持たない
既存ファイルは `InitError::HookFileConflict`。temp file + rename の原子的
更新、Unix では mode `0600`。旧 `plugin/ptuf.ts` に managed plugin が
残っていれば `plugins/ptuf.ts` への移行時に削除する (二重ロード防止)。

### OpenCode 入力正規化 (`src/cli/opencode_input.rs`)

| OpenCode tool | Canonical `tool_name` | 備考 |
| --- | --- | --- |
| bash (v1) / shell (v2) | Bash | 両世代とも `command` をシェル規則で評価 |
| read / write / edit | Read / Write / Edit | camelCase `filePath` → `file_path` |
| apply_patch / patch | apply_patch | patch 本文を `command` に複製。現行 OpenCode は `apply_patch` (GPT 系モデルでは `edit` / `write` の代替)、`patch` は旧 id |
| webfetch | WebFetch | |
| grep / glob / list | `mcp__opencode__grep` 等 | 既存 MCP 汎用 path 抽出 |
| todowrite / todoread / task | `mcp__opencode__<name>` | |
| 未知 | `mcp__opencode__<sanitized>` | |

OpenCode の stdout は Pi と同型の bare envelope (`decision` / `rule_id` /
`reason`)。**Ask は Rust 側で Deny に降格**（OpenCode の `permission.ask`
hook は既知の不発火があり、`tool.execute.before` から対話確認を開始できないため）。

### Pi 入力正規化 (`src/cli/pi_input.rs`)

| Pi tool | Canonical `tool_name` | 備考 |
| --- | --- | --- |
| `bash` | `Bash` | `tool_input.command` をそのまま渡す |
| `read` / `write` | `Read` / `Write` | `path` → `file_path` |
| `edit` | `Edit` | `path` → `file_path`; `edits[].newText` / `new_text` → `new_string` |
| `apply_patch` | `apply_patch` | 拡張が同名で登録した場合 |
| `grep` / `find` / `ls` | `mcp__pi__grep` / `mcp__pi__find` / `mcp__pi__ls` | args を object のまま渡す |
| `fetch` / `web_fetch` | `WebFetch` | |
| その他 | `mcp__pi__<sanitized>` | 非英数字 → `_` |

`tool_name` / `toolName` / `name`、`tool_input` / `toolInput` の alias を受け付ける。
`tool_input` は object / JSON 文字列 / scalar / null。空 payload / 非 object /
tool name 欠如は `core.engine.invalid-payload` で fail-closed。

## install verification

`ptuf init <agent>` は配線を書いたあと、内部 Engine を起動して
synthetic payload を 1 度だけ評価する。これは「設定ファイルが書けた」だけ
ではなく「ptuf 本体が deny 判定に到達できる」ことをインストール直後に確認
する目的で、CI gate や README の手動確認手順を不要にする。

verify は既定で実行される。`--no-verify` で skip、`--dry-run` 指定時は
書き込み自体を行わないため verify も自動的に off になる。

検査項目は 2 件:

| Check | 期待結果 |
| --- | --- |
| Synthetic deny | `rm -rf /` payload が `core.filesystem.destructive-rm` (hard_deny) で deny される |
| Fail-closed internal error | 不正な plugin path を含む config を builtin Engine に渡すと `core.engine.policy-load-failed` の fail-closed 経路に落ちる |

両 check は **builtin rules のみ** で評価する。ユーザ policy / plugin の
override は意図的に無視する — verify は ptuf 本体の guardrail が機能して
いるかを確かめるものであり、ユーザ環境の効果を再現するものではない。

`--json` は global flag のため `ptuf --json init ...` の形でのみ受け付ける。
`ptuf init --json` のように subcommand 後置の場合は `UnexpectedArgument` で
exit `1` を返す。

### 失敗時の挙動

- 直前のインストールが `Installed` ステータスだった場合、書き込んだ
  ファイルを **書き込み前のスナップショットに巻き戻す** (snapshot は
  install 前の `fs::read` を temp+rename で書き戻す)。書き込み前にファイル
  が存在しなかった場合は削除する。
- 既に hook が登録済み (`AlreadyPresent`) の状態で verify が落ちた場合は
  ファイルには触れず、stderr で「手動で見直すか古い設定の可能性を疑え」
  と通知する。
- いずれの経路でも exit code は `1`。

### 出力フォーマット

text 版:

```text
ptuf init claude-code: registered hook in settings=/home/alice/.claude/settings.json
  matcher: Bash|PowerShell|Monitor|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*
  command: /home/alice/.local/bin/ptuf hook claude-code
Verify:
  Synthetic deny test: passed (rule: core.filesystem.destructive-rm)
  Fail-closed internal error test: passed (rule: core.engine.policy-load-failed)
  Warnings: none
```

`--json` 版は `schemaVersion: 1` を持ち、以下の top-level key を出す。

```json
{
  "schemaVersion": 1,
  "agent": "claude-code",
  "installed": true,
  "alreadyPresent": false,
  "paths": [{"label": "settings", "path": "/home/alice/.claude/settings.json"}],
  "matcher": "Bash|PowerShell|Monitor|Read|Edit|Write|Grep|Glob|WebFetch|mcp__.*",
  "command": "/home/alice/.local/bin/ptuf hook claude-code",
  "verify": {
    "syntheticDeny": {"status": "passed", "ruleId": "core.filesystem.destructive-rm"},
    "failClosed":    {"status": "passed", "ruleId": "core.engine.policy-load-failed"},
    "warnings": []
  },
  "rolledBack": false
}
```

`status: "failed"` の場合は `ruleId` の代わりに `detail` フィールドが入る。
verify を走らせない `--no-verify` / `--dry-run` の JSON には `verify` がなく、
警告は top-level の `warnings` 配列に入る。

`syntheticDeny.ruleId` が `core.filesystem.destructive-rm` で固定であることは
`tests/contracts.rs` の contract test で保証される。`failClosed.ruleId` は
`hook` / `check` と同じ CLI fail-closed contract (`core.engine.policy-load-failed`)
を共有する。

## 登録の解除

`ptuf uninstall [<agent>]` (`src/init/uninstall.rs`) は `ptuf init` が書いた登録だけを外す。
binary・`.ptuf.yaml`・監査ログは残す。hook を起動できないと全 tool を止める host (Cursor / Copilot /
Pi / OpenCode / Antigravity) があるため、binary を消す前に実行する。

- **対象**: 引数なしは全エージェント、`kiro` は v2 と v3 の両方。既定で `$HOME` と今のリポジトリの
  両方を見る。`init` の既定 scope だけを外すと、もう片方の登録で止まったままになるためである。
  `--scope` / `--root` で絞れる (全エージェントで使える)。`--hooks` は `cursor` と `antigravity`、`--extension` は `pi` 専用。
  Claude Code は `init` が書かない `<repo>/.claude/settings.json` と `settings.local.json` も見る。Antigravity も、`init` が書く
  `.agents/` のほかに `.agent/`・`_agents/`・`_agent/` を見る。
- **見分け方**: command の末尾 (`… hook cursor`) と program 名。`audit.sh && ptuf hook codex` のように
  他のものも動かす command は消さず、警告する。Antigravity は ` || ` の後ろが deny を返すだけのとき、
  前の部分で見分ける。Claude Code は `name: "ptuf"` も見る。binary の path は
  見ないので、消えた binary や別の場所の ptuf を指す登録も外せる。
- **消す範囲**: entry と、それで空になった入れ物 (Antigravity では名前付きの hook ごと)。共有の設定ファイルは `{}` になっても残す。ptuf 専用の
  `ptuf.json` (Copilot / Kiro v3) は、他に何も残らなければ消す。Cline / Pi / OpenCode の生成ファイルは
  managed marker があるときだけ消す。Codex の `hooks = true` と Kiro v2 の `agents/default.json` は残す。
- **警告**: ptuf を含む command や script が残っていれば場所を出す。
- **失敗**: 読めない、または JSON として壊れたファイルは変更せず、残りを続けて exit `1`。登録がないのは
  exit `0`。変更がなければ書き込まない。
- policy は読まない。`.ptuf.yaml` が壊れていても外せる。
- エージェントからの実行は `--dry-run` も含めて `core.self_protection.binary` が deny する。

`--json` は常に配列で、要素は `agent` (Kiro は `kiro-v2` / `kiro-v3`) / `dryRun` / `removed` / `paths` /
`warnings` / `error`。dry run では `removed` は常に `false` で、外す予定のファイルを `paths` に出す。

`init` と `uninstall` は、設定ファイルが symlink ならリンク先を書き換える。

## hook response

Claude Code:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "ask",
    "permissionDecisionReason": "..."
  }
}
```

Codex:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "..."
  }
}
```

GitHub Copilot (bare envelope, `hookSpecificOutput` wrap なし):

```json
{
  "permissionDecision": "deny",
  "permissionDecisionReason": "..."
}
```

Kiro CLI v2 は JSON envelope を持たない。`Ask` / `Deny` reason は stderr のみで
通知し、stdout は常に空。`Ask` は `Deny` へ demote する。

Kiro CLI v3 は `Ask` だけ envelope を返す (`Deny` は stderr + exit `2`):

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "ask",
    "permissionDecisionReason": "..."
  }
}
```

Cline (`hookSpecificOutput` wrap なし、`shouldContinue` / `review` /
`overrideInput` は出さない):

```json
{
  "cancel": true,
  "errorMessage": "...",
  "context": "...",
  "contextModification": "..."
}
```

Cursor (bare envelope, `hookSpecificOutput` wrap なし。`permission` は
`ask` / `deny` のみ。Claude Code と同じく `Ask` を保持し降格しない):

```json
{
  "permission": "deny",
  "user_message": "...",
  "agent_message": "..."
}
```

Pi Coding Agent (bare envelope, `hookSpecificOutput` wrap なし。`decision` は
`allow` / `monitor` / `ask` / `deny`。Cursor と同じく `Ask` を保持し降格しない):

```json
{
  "decision": "deny",
  "rule_id": "core.filesystem.destructive-rm",
  "reason": "..."
}
```

`Allow` と `Monitor` は hook response を出さない (Claude Code / Codex /
Copilot / Kiro)。Cline は Allow / Monitor でも空 object `{}` を stdout に
書き、Cursor は `failClosed` hook の空 stdout が invalid 扱いになるため
`{"permission":"allow"}` を明示する。Pi はすべての Decision で bare
`decision` JSON を stdout に書く。block 時のみ Cline は
`cancel: true` envelope を出す。`Ask` は Claude Code / Cursor / Pi では保持、
それ以外では `Deny` へ demote する。

agent 別の Decision → exit / 出力契約:

| Agent | Allow / Monitor | Ask | Deny | invalid payload / policy load fail |
| --- | --- | --- | --- | --- |
| Claude Code | exit `0`, 空 stdout | exit `0`, `hookSpecificOutput` ask | exit `2`, `hookSpecificOutput` deny | exit `2`, deny |
| Codex | exit `0`, 空 stdout | `Ask` → `Deny` に demote (exit `2`) | exit `2`, `hookSpecificOutput` deny | exit `2`, deny |
| Copilot | exit `0`, 空 stdout | `Ask` → `Deny` に demote (exit `0`, bare JSON) | exit `0`, bare deny JSON | exit `0`, bare deny JSON |
| Kiro v2 | exit `0`, 空 stdout / 空 stderr | `Ask` → `Deny` に demote (exit `2`, stderr reason のみ) | exit `2`, stderr reason のみ | exit `2`, stderr reason のみ |
| Kiro v3 | exit `0`, 空 stdout / 空 stderr | exit `0`, `hookSpecificOutput` ask (**降格しない**) | exit `2`, stderr reason のみ | exit `2`, stderr reason のみ |
| Cline | exit `0`, stdout `{}` | `Ask` → `Deny` に demote (exit `0`, cancel JSON) | exit `0`, cancel JSON | exit `0`, cancel JSON |
| Cursor | exit `0`, bare `permission:allow` JSON | exit `0`, bare `permission:ask` JSON (**降格しない**) | exit `2`, bare `permission:deny` JSON | exit `2`, deny |
| Pi | exit `0`, bare `decision:allow` / `monitor` JSON | exit `0`, bare `decision:ask` JSON (**降格しない**) | exit `2`, bare `decision:deny` JSON | exit `2`, deny JSON |
| Antigravity | exit `0`, `decision:allow` JSON | exit `0`, `decision:force_ask` JSON (**降格しない**) | exit `0`, `decision:deny` JSON | exit `0`, deny JSON |

Copilot の `Ask` demote 文言は仕様で固定:

> `GitHub Copilot hooks do not reliably process interactive ask
> decisions; ptuf is blocking this request instead.`

Kiro の `Ask` demote 文言も仕様で固定:

> `Kiro CLI PreToolUse hooks do not define an interactive ask channel;
> ptuf is blocking this request instead.`

Cline の `Ask` demote 文言も仕様で固定:

> `Cline PreToolUse file hooks do not currently provide a uniformly
> reliable interactive review channel; ptuf is blocking this request
> instead.`

reserved rule `core.engine.invalid-payload` / `core.engine.policy-load-failed`
は全 agent で共通だが、Copilot と Antigravity では bare JSON + exit `0`、Kiro では stderr +
exit `2`、Cline では cancel JSON + exit `0`、Cursor では bare
`permission:deny` JSON + exit `2` で出す。`core.engine.deadline-exceeded` は
Antigravity だけが使う (判定が 20 秒を超えたとき)。

## MCP fact 抽出

`tool_name` が `mcp__<server>__<tool>` 形式なら、ptuf は server 固有 adapter を
書かずに以下の key を読む。

| key | 用途 |
| --- | --- |
| `path` | `Facts.path` / `Facts.paths` |
| `uri` など path の key の値が `file:` URI のとき | percent-decode した path も `Facts.paths` に追加 |
| `files[].path`, `items[].path`, `paths[]` | `Facts.paths` に追加する nested path |
| `url` | `Facts.url` |
| `content` | write payload として secret 判定に流す |

このため既存の `core.self_protection.*` や
`core.secrets.sensitive-read` は MCP 経路にもそのまま効く。

組み込みのファイル系 tool (`Read` / `Edit` / `Write` / `MultiEdit` /
`NotebookEdit` / `Grep`) では、どの adapter でも次をすべて判定する。adapter の
正規化が `file_path` / `content` に選ぶのは 1 つだが、クライアントが実際に使うのは
別のキーかもしれないため、残りも捨てない。1 つでも機密・保護対象なら止まる。

- path: `file_path` / `filePath` / `path` / `absolutePath` / `relativePath` /
  `targetFile` / `absolute_path` / `relative_path` / `target_file` /
  `notebook_path` と、`operations` / `files` / `items` / `paths` /
  `file_paths` / `image_paths` の各要素。重複と空文字列の別名は除く
- 書き込む本文 (`Grep` / `Read` を除く): `content` / `text` / `new_content` /
  `file_text` / `new_str` / `new_string` / `newString` / `newText` / `new_text` /
  `newStr` / `new` / `new_source`

### 検索と一覧の tool

中身を返す検索と、名前だけを返す一覧を分けて扱う。canonical な名前は `Grep` と
`Glob` / `LS`。`mcp__opencode__grep` / `mcp__pi__grep` / `mcp__kiro__grep_search` と、
検索から `Read` に直したものは `Grep` と、`mcp__opencode__glob` / `mcp__pi__find` は `Glob` と
同じ読み方をする。

- **中身を返す検索**: `path` は `Read` と同じに判定する。対象を絞る glob (`glob` / `globs` /
  `include` / `includePattern` / `include_pattern` / `file_pattern`) は、`path` (リンクと
  `..` を解決した形を含む。なければ cwd) につないで機密 path として分類する。`!` で始まる glob は除外なので見ない。glob は
  `Facts.paths` には入れない。狭い glob に当てた allowlist で、広い `path` の検索まで通さない
  ため
- **名前だけを返す一覧**: `pattern` / `glob_pattern` が指すディレクトリ (最後の要素より前) を
  `path` / `target_directory` につないで `Facts.paths` に入れる。`core.workspace` と plugin の
  path 条件が効く。`Glob` / `LS` は `core.secrets` の対象外。`.env` の有無が分かるだけで
  中身は出ず、`Bash` の `ls` とも揃う

`{a,b}` は展開する。`**` は 0 階層にも一致するので、ないものとして読む (`**/../*` は `../*`)。
4096 byte を超える glob、256 語を超える glob、`path` との組み合わせが 1024 を超える
検索、文字列 (またはその配列) でない glob は `core.engine.invalid-payload` で止める。

`path` も glob もない検索は cwd 全体を読む。その範囲に機密ファイルがあるかは調べない。

## Codex 入力正規化

Codex の payload は Claude Code と同じ形なので、そのまま読む。`view_image` だけは `Read` に
直す。

## Copilot 入力正規化

| Copilot tool 名 | canonical |
| --- | --- |
| `bash` | `Bash` |
| `powershell` | `PowerShell` |
| `view` | `Read` |
| `edit` | `Edit` |
| `create` | `Write` |
| `str_replace_editor` | `command` が `view` なら `Read`、それ以外は `Edit` |
| `grep` / `rg` | `Grep` |
| `glob` | `Glob` |
| `web_fetch` | `WebFetch` |
| その他 | そのまま |

## Kiro 入力正規化

`src/cli/kiro_input.rs` は `hook_event_name` の綴りで語彙を選ぶ。`PreToolUse`
(V3 engine) なら v3 表、`preToolUse` (V2 engine) なら v2 表を使い、field が
無い場合だけ adapter 世代 (`kiro-v2` / `kiro-v3`) を fallback にする。V3 engine は
legacy agent JSON の hook にも V3 payload を送るため、どちらの token で登録しても
両 engine の payload を正しく判定できる。v3 表は [`kiro-cli.md`](kiro-cli.md#入力-payload) を参照。

以下は v2 (V2 engine) の表。Kiro CLI の `preToolUse` payload は `{"hook_event_name":"preToolUse",
"tool_name":"<name>","tool_input":{...}}` の形を取る。`src/cli/kiro_input.rs`
が次の正規化を行う。

| Kiro tool 名 | canonical |
| --- | --- |
| `shell` / `execute_bash` / `execute_cmd` | `Bash` |
| `read` / `fs_read` / `fsRead` | `Read` |
| `write` / `fs_write` / `fsWrite` | `Write` |
| `grep` | `Grep` |
| `glob` | `Glob` |
| `web_fetch` / `webFetch` | `WebFetch` |
| `@<server>/<tool>` | `mcp__<server>__<tool>` |
| `@<server>/<tool>/<rest>` | `mcp__<server>__<tool>_<rest>` |
| その他 | そのまま (engine が generic / MCP 抽出) |

`tool_input` の正規化:

- `Bash`: `command` が無ければ `cmd` → `script` の順で先頭 string を
  `command` に複製する
- `Read` / `Write`: `file_path` が無ければ `path` → `paths[0]` →
  `operations[0].path` → `files[0].path` → `items[0].path` の順で先頭
  string を `file_path` に複製する。元の array は変更せず、core 側の
  `paths[]` / `operations[]` 抽出と重複排除に任せる
- `Write`: `content` が無ければ `text` → `new_content` の順で先頭 string を
  `content` に複製する

`hook_event_name` が `preToolUse` / `PreToolUse` 以外の場合は `core.engine.invalid-payload`
で fail-closed する。空 payload / 非 object payload / `tool_name` 欠落も同様。

## Cline 入力正規化

Cline の file hook payload は `hookName` envelope に包まれており、2 つの形を
取る。`src/cli/cline_input.rs` が両方を受け、canonical shape に正規化する。

- SDK / CLI file-hook 形: `{"hookName":"tool_call","tool_call":{"id","name",
  "input"}}`
- legacy extension 形: `{"hookName":"PreToolUse","preToolUse":{"toolName",
  "parameters"}}`

`tool_call` と `preToolUse` が両方あれば `tool_call` を常に優先する。

| Cline tool 名 | canonical |
| --- | --- |
| `execute_command` / `run_command` / `run_commands` / `bash` | `Bash` |
| `read_file` / `read_files` / `search_files` | `Read` |
| `list_files` / `list_code_definition_names` | `LS` |
| `editor` / `replace_in_file` / `edit_file` | `Edit` |
| `write_file` / `write_to_file` | `Write` |
| `apply_patch` | `apply_patch` |
| `fetch_web` / `fetch_web_content` / `web_fetch` | `WebFetch` |
| `use_mcp_tool` | `mcp__<server>__<tool>` |
| `access_mcp_resource` | `mcp__<server>__access_resource` |
| その他 | input field から推測 (`command` 系 → `Bash`、`url` 系 → `WebFetch`、`content`+path → `Write`)、推測不能ならそのまま |

`input` / `parameters` の正規化:

- `Bash`: `command` が無ければ `cmd` → `shellCommand` の順、さらに無ければ
  `commands[]` を改行連結して `command` に複製する。要素は文字列か
  `{command, args}` で、後者は `args` を quote して 1 行にする。読めない要素が
  あれば `command` を作らず fail-closed する。複数のキーの中身が食い違うとき、
  または読めない `commands` にほかのキーが並ぶときは、どれが実行されるか
  分からないので `core.engine.invalid-payload` で止める
- `Read` / `Edit` / `Write`: `file_path` が無ければ `filePath` → `path` →
  `absolutePath` → `relativePath` の順で `file_path` に複製する
- `WebFetch`: `url` が無ければ `uri` → `href` の順で `url` に複製する
- `use_mcp_tool` / `access_mcp_resource`: `arguments` (object もしくは
  JSON 文字列) を tool input へ flatten する。元の alias key は保持する

非 JSON / 非対応 `hookName` / `tool_call` も
`preToolUse` も無い / tool 名が空 のいずれも `core.engine.invalid-payload`
で fail-closed する。

## Cursor 入力正規化

Cursor の hook payload は `hook_event_name` (camelCase `hookEventName` 互換)
で event を区別する。`src/cli/cursor_input.rs` が enforce 対象 event を
canonical shape に正規化する。

| Cursor event | canonical tool |
| --- | --- |
| `preToolUse` | `tool_name` を正規化 (下表)。`tool_name` 欠落は fail-closed |
| `beforeShellExecution` | `Bash` |
| `beforeReadFile` | `Read` |
| `beforeMCPExecution` | `mcp__<server>__<tool>` |
| その他 (`postToolUse` / `afterFileEdit` / `sessionStart` / `stop` 等) | `core.engine.invalid-payload` で fail-closed (MVP では observe-only 化しない) |

`preToolUse` の `tool_name` 正規化:

| Cursor tool 名 | canonical |
| --- | --- |
| `Shell` / `Bash` | `Bash` |
| `Read` / `ReadFile` | `Read` |
| `Grep` | `Read` (`path` を `file_path` へ。結果にファイル内容が載るため)。`path` が無ければ `Grep` のまま |
| `Glob` | `Glob` |
| `LS` | `LS` |
| `Write` | `Write` |
| `Delete` / `DeleteFile` | `Write` (`path` を `file_path` へ。Kiro v3 `delete_file` と同じ扱い) |
| `Edit` | `Edit` |
| `ApplyPatch` / `apply_patch` | `apply_patch` |
| `WebFetch` / `Fetch` | `WebFetch` |
| `MCP` / `mcp__*` | `mcp__<server>__<tool>` |
| その他 | そのまま (engine が generic / MCP 抽出) |

field fallback (`tool_input` / camelCase `toolInput` / root いずれからも読む):

- `Bash`: `command` → `cmd` → `script` → root `command` の順で先頭 string を
  `command` に複製
- `Read` / `Write` / `Edit`: `file_path` → `path` → root `path` → `paths[0]`
  → `files[0].path` の順で `file_path` に複製
- `Write`: `content` → `text` → `new_content`
- `Edit`: `old_string` → `oldText` → `old`、`new_string` → `newText` → `new`
- `beforeMCPExecution`: `metadata.server` / `metadata.tool_name` (または
  `tool_input.*` / root) から `mcp__<server>__<tool>` を組み立てる。空白 /
  `/` / `.` 等は `_` へ正規化する (`kiro_input::normalize_at_mcp` と同型)

`tool_input` が JSON 文字列の場合は parse し、失敗時は `{"text":"<raw>"}` で
保持する (`copilot_input::decode_args` と同型)。空 payload / 非 object payload
も `core.engine.invalid-payload` で fail-closed する。

## fail-closed

`hook` と `check` は engine 構築に失敗すると
`core.engine.policy-load-failed` で deny する。これは CLI の固定契約であり、
ライブラリ API `decide()` とは意図的に異なる。

`hook` はさらに stdin 系の初期化エラー (read failure / 8 MiB 超過 / JSON
parse 失敗) と、command / パッチ / ファイルの path を取り出せない payload
([`decision-model.md`](decision-model.md) の「fail-closed の境界」) を
`core.engine.invalid-payload` で deny する。Claude Code の
hook 仕様では `exit 1` は **non-blocking warning** として扱われ tool 実行を
止めないため、これらは必ず exit `2` + adapter の deny JSON で返さなければ
fail-open になる。`failClosed: false` でもこの境界は緩めない。

Copilot adapter は同じ理由付けの裏返しを取る — Copilot protocol は
non-zero exit を hook *failure* として扱い tool 実行を止めない可能性が
あるため、reserved rule の deny も含めて **すべて exit `0` + bare deny
JSON** で返す。これにより host 側で「ptuf が落ちたから fail-open」と
解釈される経路を塞ぐ。

Kiro adapter は Claude / Codex と同じく exit `2` で block するが、JSON
envelope を持たないため reason は stderr のみで伝える。`Ask` は demote
されて exit `2` になる。

Cline adapter は Copilot と同じ理由付けを取る — Cline の file hook は経路に
よってプロセス失敗が fail-open になり得るため、reserved rule の deny も
含めて **すべて exit `0` + `cancel: true` JSON** で返す。`Ask` は demote
されて cancel JSON になる。`shouldContinue` は一切出さない。

## Update の境界

`ptuf update` は Decision エンジンを **経由しない**。`HookInput` を構築
することなく `std::process::Command` で `curl` / `cargo` / `gh` / `sh` /
`powershell` を spawn するだけの薄い shell-out で、policy / plugin /
audit 経路には一切触れない。fail-closed 契約 (`policy-load-failed`,
`invalid-payload`) も適用されない — update の失敗はネットワーク不通や
updater 非ゼロ exit などインフラ層の問題で、Decision 層の問題ではない。

入れる版が今の版より古いときは、`--version` の有無によらず `--force` なしでは exit `1` で
断る。比較は SemVer の優先順位 (`0.7.1-rc.1` < `0.7.1` < `0.8.0-rc.1`) で行い、
`is_release_tag` を通った tag は必ず比較できるので「比較できないから通す」分岐はない。
cargo install 経路にも確認済みの版を常に `--version` で渡す。crates.io への公開が
GitHub Releases より遅れると、版なしの `cargo install ptuf` は確認した版より古いものを
入れるためである。

ただし prebuilt installer 経路に限り **download → attestation verify →
execute** の 3 段階が走る: ptuf は `curl` (Unix) / `iwr` (Windows) で
installer script をプロセス専用 tmp に落とし、`gh attestation verify
<tmp> --repo watany-dev/ptuf --source-ref refs/tags/<tag>` で artifact
attestation を検証してからようやく `sh` / `powershell` で実行する。
`--source-ref` は求めた版に縛るためのもので、`--repo` だけだと本物の古い
installer も通る。このフラグは gh 2.68.0 で入ったので、それより古い `gh` は
エラーで終わり、installer は実行しない。`gh` が PATH に無い場合は exit
`1` で download 済みファイルを残置し、ユーザが GitHub CLI を入れて手動
verify できるようにする。`--skip-attestation` (もしくは
`PTUF_UPDATE_SKIP_ATTESTATION=1`) はこの check を skip し、stderr に
`WARNING` を 1 行出して未検証 install であることを監査可能にする。
cargo install 経路は `--locked` で transitive deps を pin する以外
追加検証を持たない (cargo 自身が `.crate` の hash を検証するため)。

`self_paths::ProtectedPaths` の自己保護ルール (別の ptuf hook 経由で
`~/.cargo/bin/ptuf` 等が書換対象となった場合に deny する) と `ptuf
update` の binary 差し替えは互いに干渉しない: 前者は **他プロセス** の
tool call を hook して block する経路で、後者は ptuf 自身が子プロセスを
起動して updater に差し替えを委譲する経路だからである。同一バイナリを
別ホスト経由で書こうとすれば self-protection が依然 deny する。

## `ptuf audit`

`ptuf audit` も Decision エンジンを **経由しない**。stdin は読まず、
既存 JSONL を read-only で開く。`hook` / `check` の fail-closed 契約
(`policy-load-failed`, `invalid-payload`) は適用しない。exit `2` は
deny 専用なので使わない。

```text
ptuf [--json] audit [--path <FILE>] [--decision <deny|ask|monitor|allow>]
                    [--rule <ID>] [--tool <NAME>]
                    [--since <CANONICAL_RFC3339|<N>m|<N>h|<N>d>]
                    [--limit <N>] [--stats]
```

parse (`src/cli/parse.rs` の `parse_audit`):

- `--flag value` / `--flag=value` は既存 `parse_check` / `parse_update` と同型
- `--decision` は `allow` / `monitor` / `ask` / `deny` 以外を
  `ParseError::UnexpectedArgument` で reject (新 variant は足さない)
- `--limit` は十進 `usize`。非数値は `UnexpectedArgument`
- 明示 `--limit` と `--stats` は `ParseError::ConflictingFlags`
- `limit: Option<usize>`。未指定は `None` (一覧モードで 20、`--stats` では使わない)
- `--limit 0` は `Some(0)` (全件)
- `--since` は `parse_since(value, SystemTime::now())`。grammar / overflow
  失敗は `UnexpectedArgument`
- `--json` は既存どおり subcommand **の前** のみ (`ptuf --json audit`)

`Command::Audit(AuditOptions)` の追加は公開 enum の網羅 match を壊す
breaking change。`AuditOptions` も公開になるが、`src/audit/read.rs` は
`pub(crate)` のまま。

run (`src/cli/run.rs` の `run_audit`):

| 条件 | exit | stdout | stderr |
| --- | --- | --- | --- |
| 成功 (テキスト) | `0` | レコード行 or stats 行 | summary。`--json` では出さない |
| 成功 (JSON) | `0` | pretty JSON (`init` と同型 `to_string_pretty`) | 成功 summary なし |
| ファイル不在 | `0` | 空 / ゼロ件数 JSON | テキストなら summary のみ |
| `audit.enabled: false` (`--path` なし) | `0` | 既存レコード (無ければ空) | `audit is currently disabled; showing existing records` |
| 引数不正 | `1` | 空 | `ptuf: …` (`io_runner` の parse エラー経路) |
| HOME unset で default path 不能 (`--path` なし) | `1` | 空 | `audit disabled` とは書かない |
| `--path` なしで config load 失敗 | `1` | 空 | 既存 `ConfigError` |
| I/O error (permission / 途中 Read 失敗 / ディレクトリを開いた) | `1` | 空 | エラー |

`--path` があるときは config / `audit.enabled` / `$HOME` を見ない。
reader 契約・JSON schema・control character escape は
[`audit.md`](audit.md) を正本とする。

