# Google Antigravity adapter (設計・未実装)

Google Antigravity の `PreToolUse` hook に対応する adapter
(`ptuf hook antigravity` / `ptuf init antigravity`) の設計書。追跡 issue は #412。
共通の hook 契約は [`cli-and-hooks.md`](cli-and-hooks.md)、判定モデルは
[`decision-model.md`](decision-model.md) を参照。

## 要点

- Antigravity の hook は**失敗すると素通りする** (fail-open)。拒否は「exit `0` と deny JSON」で
  しか伝わらないので、起動失敗・クラッシュ・時間切れも deny JSON に変える。
- hook プロセスの cwd は `hooks.json` のあるディレクトリで、作業ディレクトリではない。
  payload の `cwd` へ移ってから policy を読む。
- `run_command` のほかに、`run_workflow` と `manage_task` でも任意のコマンドを実行できる。
  どちらも `Bash` として検査する。
- リポジトリ側の `.agents/hooks.json` は、global の hook を**同じ名前で無効にできる**。
  登録名に乱数を付けて、リポジトリから名指しできないようにする。

## 根拠と確認範囲

2027-01-02 に、次の 3 つを突き合わせた。

| 情報源 | 版 |
| --- | --- |
| [公式 hooks docs](https://antigravity.google/docs/hooks/) / [permissions docs](https://antigravity.google/docs/permissions/) | 2027-01-01 取得の保存コピー |
| [公式 repo の CHANGELOG](https://github.com/google-antigravity/antigravity-cli/blob/main/CHANGELOG.md) | tag `1.6.7` (`09e22ec`) |
| 公式 release の `agy_cli_linux_x64.tar.gz` を実行 | `1.6.7` |

Antigravity CLI はソースを公開していない (公式 repo は CHANGELOG と例だけ)。そのため挙動は
バイナリで確かめた。公式に用意されている `GOOGLE_GEMINI_BASE_URL` を、決めた tool call を返す
ローカルのサーバーに向け、本物の `agy` に hook と tool を実行させた。モデルの応答だけが擬似である。

以下、**[実機]** はこの方法で確かめた事実、**[公式]** は docs / CHANGELOG の記載を指す。

### 未確認

| 項目 | 理由 |
| --- | --- |
| App 2.43.1 / IDE 2.10.0 で hook が発火するか | GUI とサインインが必要 |
| 対話画面 (TUI) での `force_ask` と、`--dangerously-skip-permissions` の組み合わせ | 初回の利用規約への同意が必要 |
| Auto mode (`--mode auto`) | API key 接続では使えなかった |
| Windows (`cmd.exe`) の fallback、macOS | Linux x64 だけで実行した |

App と IDE は、発火を確かめるまで対応対象として案内しない。

## Antigravity の契約

### 判定の効き方 [実機]

`run_command` を 1 回呼ばせた結果。「skip」は `--dangerously-skip-permissions`。

| hook の `decision` | `-p` | `-p` + 保存済み `command(*)` | `-p` + always-proceed | `-p` + skip | ACP |
| --- | --- | --- | --- | --- | --- |
| `deny` | 拒否 | 拒否 | 拒否 | 拒否 | 拒否 (skip 付きで確認) |
| `force_ask` | 拒否 | 拒否 | **実行** | **実行** | 確認 (保存済み許可・always-proceed・skip のどれでも) |
| `ask` | 拒否 | **実行** | **実行** | **実行** | 保存済み許可があれば**実行** |
| `allow` | 拒否 (通常の権限確認) | 未実施 | 未実施 | 実行 | 確認 (保存済み許可・always-proceed・skip なら実行) |
| `auto_approve` | **実行** | 未実施 | 未実施 | 実行 | 未実施 |

- `--dangerously-skip-permissions` でも hook は呼ばれ、`deny` は効く。
- 複数の hook があるときは厳しい判定が勝つ。`deny` と `auto_approve` はどちらの順でも拒否、
  `force_ask` と `auto_approve` はどちらの順でも確認になる。
- subagent の tool call でも hook は呼ばれる。

### 失敗時の挙動 [実機]

すべて skip 付きで実行した。

| hook の結果 | tool |
| --- | --- |
| exit `1` (stdout に deny JSON があっても) / exit `2` / SIGKILL | **実行される** |
| 実行ファイルがない / 空の stdout / 不正 JSON / 未知の `decision` | **実行される** |
| `timeout` 超過 | **実行される** |
| deny JSON の前に余計な出力がある | **実行される** |
| `<失敗する command> \|\| printf '<deny JSON>'` | 拒否 |
| 途中まで stdout に書いて失敗し、その後に fallback | **実行される** (JSON が壊れる) |
| exit `0` + deny JSON + stderr 出力 | 拒否 |

CLI 1.5.25 から、ユーザーと workspace の hook は fail-open になった [公式]。

### 実行環境 [実機]

- hook の cwd は `hooks.json` のあるディレクトリ (`~/.gemini/config` または `<repo>/.agents`)。
- payload の `cwd` は agent の作業ディレクトリ。workspace がないときは空になる [公式]。
- 親プロセスの環境変数は引き継がれる (`HOME` / `PATH` など。`ANTIGRAVITY_CONVERSATION_ID` が加わる)。
- 権限モードを示す値は payload にも環境変数にもない。skip 中かどうかを hook からは判別できない。

### payload [実機]

```json
{
  "hookEventName": "PreToolUse",
  "toolCall": {
    "id": "call_0",
    "name": "run_command",
    "args": { "CommandLine": "echo hi", "WaitMsBeforeAsync": 5000, "toolSummary": "Probe" }
  },
  "stepIdx": 2,
  "cwd": "/work/repo",
  "workspacePaths": ["/work/repo"],
  "conversationId": "…",
  "rootConversationId": "…",
  "lastUserInput": "…",
  "modelName": "…",
  "transcriptPath": "…",
  "artifactDirectoryPath": "…"
}
```

引数は hook より先に検証される。必須引数の欠落、未知の引数、大文字小文字の違う tool 名は
hook に届く前に拒否される。

## 設計

### 入力の正規化 (`src/cli/antigravity_input.rs`)

| Antigravity | canonical | 変換 |
| --- | --- | --- |
| `run_command` | `Bash` | `CommandLine` → `command` |
| `manage_task` (`Action: send_input`) | `Bash` | `Input` → `command` |
| `run_workflow` (`Script`) | `Bash` | `python3 -c '<Script>'` (shell quote する) |
| `run_workflow` (`ScriptPath`) | `Bash` | `python3 '<ScriptPath>'` (shell quote する) |
| `read_file` | `Read` | `Path` → `file_path` |
| `write_file` | `Write` | `Path` → `file_path`、`Content` → `content` |
| `edit_file` | `Edit` | `Path` → `file_path`、`Target` / `Replacement` → `old_string` / `new_string` |
| `edit_file` (`Edits: [{Target, Replacement}]`) | `Edit` | 各 `Replacement` を改行で連結して `new_string` へ |
| `call_mcp_tool` | `mcp__<ServerName>__<ToolName>` | `Arguments` を `tool_input` に |
| その他 | `mcp__antigravity__<name>` | 引数はそのまま |

旧名 `view_file` (`AbsolutePath`) / `write_to_file` (`TargetFile`, `CodeContent`) /
`replace_file_content` (`TargetFile`, `ReplacementContent`) も `Read` / `Write` / `Edit` に変換する。
CLI 1.6.7 では未知の tool として拒否されるが [実機]、App / IDE が旧名を使うかは未確認のため残す。
旧名の引数名は、実装時に旧版の schema で確かめる。

**`run_workflow` を `Bash` にする理由。** `Script` の Python は `subprocess` でコマンドを実行でき、
その中身は hook に届かない [実機]。`python3 -c` に変換すると既存の `core.engine.dynamic-eval` が
`Ask` を返す。Claude Code で `python3 -c` を実行したときと同じ扱いになり、新しい rule は要らない。

**`send_input` を `Bash` にする理由。** `bash` を背景で起動してから `Input` でコマンドを送ると、
実行される [実機]。shell 以外への入力 (`y` など) も `Bash` として判定するが、rule に一致しなければ
通る。1 行を複数回に分けて送る迂回は検出できない。

**`Path` は `file://` URI を decode する。** `file:///repo/%2eenv` は `/repo/.env` を読める [実機]。
いまの ptuf はこの綴りを機密ファイルと判定しない。`file://` と `file://localhost` で始まるときだけ
authority を除いて percent-decode する。通常の path は decode しない (Antigravity も decode しない)。
decode できない URI は `core.engine.invalid-payload` で拒否する。

次の payload は `core.engine.invalid-payload` で拒否する。

- JSON object ではない、`toolCall.name` がない、`toolCall.args` が object ではない
- `hookEventName` が `PreToolUse` 以外 (欠落は 1.5.4 より前の CLI のため許す)
- 上の表の tool で、検査に使う引数が欠けているか文字列ではない

### cwd

payload を parse した後、engine を組み立てる前に `std::env::set_current_dir` で作業ディレクトリへ
移る。config 探索、相対 path の解決、self-protection はどれもプロセスの cwd を使うので、
1 か所で揃う。hook は 1 回ごとに終了するプロセスなので、影響は外に残らない。

1. `cwd` が空でなければそこへ移る。
2. `cwd` がなければ `workspacePaths[0]` を使う。
3. 両方なければ移らず、global config だけで判定する。このとき repo 探索はしない。
4. 移れなければ `core.engine.policy-load-failed` で拒否する。

複数の workspace を開いているときも、project config は `cwd` のものだけを使う。

### 出力

常に exit `0` とし、stdout には JSON を 1 つだけ、1 回の write で書く。

| ptuf | stdout |
| --- | --- |
| `Allow` / `Monitor` | `{"decision":"allow"}` |
| `Ask` | `{"decision":"force_ask","reason":"…"}` |
| `Deny` / `core.engine.*` | `{"decision":"deny","reason":"…"}` |

- `auto_approve` は Antigravity 側の確認を飛ばすので使わない。
- `ask` は保存済みの許可で素通りするので使わない。
- stdout に書けなかったときは非ゼロで終わり、fallback に任せる。

**`Ask` の残る穴。** `-p` で確認を省く設定 (skip / always-proceed) にしていると、`force_ask` は
確認なしで実行される。代わりに `Ask` を `deny` にすれば塞がるが、対話中も承認して進めることが
できなくなる。hook からはモードを判別できないので、両立はできない。確認を省くことは利用者自身の
選択とみなして `force_ask` を採り、制約を `threat-model.md` と README に書く。
必ず止めたい操作は `Deny` の rule で守る。

### fail-open への備え

| 失敗 | 対策 |
| --- | --- |
| ptuf がない・起動できない・クラッシュした | `init` が書く command に deny JSON の fallback を付ける |
| 判定が長引いた | ptuf の中で 20 秒で打ち切り、deny JSON を書いて exit `0` |
| ptuf 全体が止まった | 防げない。hook の `timeout` は 30 秒とし、内部の期限より長くする |

command は次の形にする。

```sh
<ptuf> hook antigravity || printf '%s' '{"decision":"deny","reason":"ptuf did not run; reinstall it or run: ptuf init antigravity"}'
```

- Windows は `|| echo {"decision":"deny",…}` とする。実機で確かめるまで Windows は対象外にする。
- ptuf のバイナリを消すと全 tool が拒否される。気付かずに無防備になるより安全なので、意図した挙動とする。
- path に空白があっても動くように、バイナリの path は必要なときだけ quote する。
- 打ち切りは標準ライブラリだけで作る。読み込みと判定を別 thread に任せ、本体は
  `recv_timeout` で待つ。依存は増えない。対象は antigravity だけとし、他の adapter は変えない。

### init (`src/init/antigravity.rs`)

| scope | 書き込み先 |
| --- | --- |
| global (既定) | `~/.gemini/config/hooks.json` |
| `--scope local` | `<repo>/.agents/hooks.json` |

```json
{
  "ptuf-3f9c1a7e": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "<上の command>", "timeout": 30 }
        ]
      }
    ]
  }
}
```

- **登録名に乱数を付ける。** `<repo>/.agents/hooks.json` に `{"<名前>":{"enabled":false}}` があると、
  global の同名 hook は呼ばれなくなる。フォルダを信頼する操作をしていない `-p` でも起きた [実機]。
  名前が `ptuf` に固定だと、clone しただけのリポジトリに無効化される。乱数は
  `std::hash::RandomState` から作る。
- 既存の登録は名前ではなく command で見分ける。共通の `command_invokes_ptuf_hook` は末尾の token を
  見るので、antigravity では ` || ` より前だけを渡す。再実行しても名前は変えない。
- 既存の登録が `enabled: false` なら、`init` は `true` に戻してその旨を表示する。
- `matcher` は `"*"` とする。tool 名が増えたり変わったりしても hook が呼ばれる。
- 他の hook と未知の key は残す。

自動検出の条件は `~/.gemini/config/` か `~/.gemini/antigravity*/` があること。`~/.gemini/` だけでは
Gemini CLI と、`.agents/` だけでは他の agent と区別できない。

`init` は CLI のバージョンを確かめない。README には 1.5.30 以降を推奨と書く。`force_ask` の修正が
1.5.28 まで続き、1.5.30 で hook の既定値の不具合が直ったためである [公式]。

### 自己保護

`core.self_protection.antigravity-settings` (`ProtectedKind::AntigravitySettings`) を追加する。

- 対象は `~/.gemini/config/hooks.json` と `<repo>/.agents/hooks.json`、およびそこから呼ばれる script。
- **`<repo>/.agents/hooks.json` は、ファイルがなくても守る。** 新しく作るだけで global の hook を
  無効にできるためである。
- `~/.gemini/antigravity-cli/settings.json` は対象にしない。hook の登録を含まず、`deny` は
  always-proceed でも効く。

Antigravity 自身も `hooks.json` を保護するが、skip 付きでは上書きできた [実機]。

### 変更箇所

| ファイル | 変更 |
| --- | --- |
| `src/cli/mod.rs`, `src/cli/parse.rs` | `HookAgent::Antigravity`、token、`--scope` / `--root` / `--hooks` |
| `src/cli/antigravity_input.rs` (新規) | 正規化と、作業ディレクトリの取り出し |
| `src/cli/run.rs` | cwd の移動、打ち切り、dispatch |
| `src/hook_output.rs`, `src/cli/output.rs` | 出力と exit code |
| `src/init/antigravity.rs` (新規), `src/init/mod.rs` | 登録と自動検出 |
| `src/self_paths.rs`, `src/rules/self_protection.rs` | 自己保護 |

### テスト

- **単体 / PBT**: 正規化表の全行、`file://` の decode、parser が panic しないこと、exit code が常に `0`。
- **契約** (`tests/contracts.rs`): stdout が JSON 1 つだけであること。壊れた config、8 MiB 超の入力、
  打ち切りでも deny JSON になること。
- **fallback**: 生成した command を `sh -c` で実行し、バイナリがない場合と SIGKILL の場合に
  deny JSON が出ること。
- **cwd**: `~/.gemini/config` から起動しても、payload の `cwd` の `.ptuf` config が効くこと。
- **bypass corpus**: `file:///…/%2eenv` の読み取り、`send_input` の `git reset --hard`、
  `run_workflow` の `Script`、`.agents/hooks.json` の新規作成。
- **重 E2E**: adapter parity と latency に antigravity を加える。
- **実機**: 本書の擬似モデルサーバーの手順を `agy` の新版で手動で流す。CI には載せない
  (134 MB の非公開ソースのバイナリに依存するため)。

### 実装の順序

1. `ptuf hook antigravity` (正規化・cwd・出力・打ち切り)。
2. `ptuf init antigravity` と自己保護。**同じ PR に入れる。** 登録だけ先に出すと、agent が
   `hooks.json` を書き換えて外せる期間ができる。
3. README、`docs/agents.md`、`threat-model.md`、`cli-and-hooks.md`。

## 既知の制約

- `-p` で確認を省く設定にしていると、`Ask` は確認なしで実行される。
- `run_workflow` の `ScriptPath` は、中身を読まない。`python3 x.py` と同じ扱いである。
- `/btw` の質問では hook が呼ばれない (1.3.3 以降 [公式])。`/btw` から `read_file` を使えるので、
  機密ファイルの読み取りを ptuf では止められない見込みである (実機では未確認)。
- App / IDE、対話画面、Windows、macOS は未確認。

## 対象外

- Gemini API の Antigravity agent (リモート sandbox)。event 名も payload も別の契約である。
- `overwrite` による引数の書き換えと、`permissionOverrides`。
- plugin としての配布。
