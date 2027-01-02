# Config と Plugin

ptuf の runtime 設定は複数 scope の YAML を merge して決まる。plugin は
`apiVersion: ptuf.dev/v1` の YAML rule 集である。

## Config スコープ

優先順位は下ほど高い。

1. builtin defaults
2. `/etc/ptuf/policy.yaml`
3. `~/.config/ptuf/config.yaml`
4. `<repo>/.ptuf.yaml`
5. `<repo>/.ptuf.local.yaml`

存在しないファイルは無視する。

### プロジェクトルートの決め方

`<repo>` は `src/config/repo.rs` の `active_root` が決める。agent は `git init sub`
と `cd sub` で「最も近い `.git`」を自由に作れるので、それだけでは決めない。

1. 起点は `CLAUDE_PROJECT_DIR` (Claude Code がセッション開始時のディレクトリに
   固定して hook に渡す)。そこから 2 でルートが決まらなければ (`~` や、複数の
   リポジトリを置いた親ディレクトリでセッションを始めた場合) cwd を起点にする。
   `$HOME` 自体がリポジトリでも、`~` で始めたセッションは同じ扱いにする
2. 起点から上へ最も近い `.git` を探し、その階層か上の階層に `.ptuf.yaml` /
   `.ptuf.local.yaml` があれば**最も外側**の階層、なければ `.git` の階層をルートにする。
   `.git` がなければ、設定のある最も外側の階層をルートにする
3. どちらの起点でも決まらなければ `CLAUDE_PROJECT_DIR` 自体 (`$HOME` とその上は除く)、
   それもなければルートなし

結果として:

- 上の階層に設定があれば、submodule・入れ子の clone・worktree 自身の `.ptuf.yaml` は
  読まない。agent が `.git` と一緒に作った設定と区別できないため
- `$HOME` とその上の階層は「上の階層」に含めない (`$HOME` 自体がリポジトリの場合も、
  その下のリポジトリは自分の設定を使う)。共通の設定は `~/.config/ptuf` に置く
- ルートより上の階層 (ルートが決まらないときは cwd とその上の階層) の `.ptuf.yaml` /
  `.ptuf.local.yaml` は、まだ無くても self-protection の対象にする。作れば次の呼び出し
  から設定を乗っ取れるため。名指しの書き込みだけを止め、その階層へのコピーや階層自体の
  移動・削除は止めない
- `CLAUDE_PROJECT_DIR` を渡さない agent が、設定のある階層の外へ `cd` した場合は
  移動先がルートになる (既知の限界)

branch と lock file (`core.project_hygiene`) だけは、ルートではなく cwd で git が
実際に使うリポジトリから読む。中身のない `.git` は git と同じく読み飛ばし、
`.git` がファイルなら (worktree / submodule) `gitdir:` の先の `HEAD` を読む。

`~` は `$HOME`。Windows で `HOME` が無いとき (PowerShell / cmd から起動した hook) は
`%USERPROFILE%` を使う。`ptuf init` の登録先と self-protection の保護対象も同じ値から決まる。

## Config schema

```yaml
version: 1

mode: enforce
failClosed: true

packs:
  core.project_hygiene:
    enabled: true
    protectedBranches:
      - main
      - master
      - release/*

rules:
  core.git.reset-hard:
    enabled: true
    decision: ask
    severity: high

plugins:
  - path: ~/.config/ptuf/plugins/team.yaml
    enabled: true

allowlists:
  - id: allow-local-dev-server
    appliesTo:
      rules:
        - acme.dev.local-post
    when:
      url.hostAny:
        - localhost
        - 127.0.0.1
    expiresAt: "2026-06-01T00:00:00Z"
    reason: Local development callback.

audit:
  enabled: true
  path: ~/.local/share/ptuf/audit.jsonl
  includeAllowed: false
  includeDenied: true
  redaction: strict
```

### top-level key

| key | 型 | 説明 |
| --- | --- | --- |
| `version` | `u32` | 現在は `1`。省略は互換のため許容。`1` 以外は load 失敗 |
| `mode` | `enforce` / `monitor` | 実行 mode |
| `failClosed` | `bool` | **予約フィールド** — `ptuf init --verify` の fail-closed チェックとスキーマ互換用。ランタイムの `Engine::for_cwd` / CLI hook は常に policy load 失敗で `core.engine.policy-load-failed` として fail-closed し、このフラグは読まれない |
| `packs` | map | pack ごとの設定 |
| `rules` | map | rule id 単位の override |
| `plugins` | list | plugin file 参照 |
| `allowlists` | list | 時限付き例外 |
| `audit` | map | audit 出力設定 |

### `packs`

現在の `RawPack` は共通 shape で、実装上の認識キーは次のみ。

| key | 型 | 説明 |
| --- | --- | --- |
| `enabled` | `bool` | pack 全体の有効 / 無効。`hardDeny` と `overridable: false` の rule は無効化されない |
| `protectedBranches` | `string[]` | `core.project_hygiene` のみ使用 |
| `additionalWorkspaces` | `string[]` | `core.workspace` のみ使用。`~` / `$HOME` を展開し、engine が canonical 化して `repo_root` と合わせて境界集合を作る。空文字列はすべてのパスを境界の中にしてしまうため、`core.workspace` にあれば load 失敗。空の `HOME` は未設定と同じに扱い、`~` / `$HOME` を展開しない |

`core.project_hygiene` と `core.workspace` は default で `enabled: false`。
`core.workspace.outside-access` は Read も対象にするため、有効化すると
外部 lib (`~/.cargo/registry/...`, `/usr/include/...` など) の参照が
deny される。詳細は `policy-packs.md#core-workspace` を参照。

### `rules`

正確な rule id をキーにして override する。

| key | 型 | 説明 |
| --- | --- | --- |
| `enabled` | `bool` | 個別 rule の ON/OFF |
| `decision` | `allow` / `monitor` / `ask` / `deny` | default decision の上書き |
| `severity` | `info` / `low` / `medium` / `high` / `critical` | severity の上書き |

`hardDeny` や `overridable: false` の rule は下位 scope から弱められない。
`packs.<prefix>.enabled: false` も同じ免除を受ける (`overridable: false` は
rule override の `enabled: false` と同様、pack disable では消えない)。

### `plugins`

| key | 型 | 説明 |
| --- | --- | --- |
| `path` | path | plugin YAML。`~/` / `$HOME` / `${HOME}` を展開し、相対パスは **その config ファイルが置かれたディレクトリ** 基準で解決する。解決後の `plugin_paths` は絶対パス |
| `enabled` | `bool` | `false` なら参照だけ残して load しない |

### `allowlists`

| key | 型 | 説明 |
| --- | --- | --- |
| `id` | string | audit に出る識別子 |
| `appliesTo.rules` | string[] | 適用対象 rule id |
| `when` | mapping | plugin DSL と同じ条件式。**load 時にコンパイル**し、不正なら `policy-load-failed` で fail-closed (省略時のみ無条件) |
| `expiresAt` | RFC3339 string | 期限。canonical 形 (`2026-01-01T00:00:00Z` または `±HH:MM` offset) のみ。不正なら load 失敗 |
| `reason` | string | 人間向けメモ |

allowlist は suppression できた場合に `allowlistId` (最終 decision が `Allow` のときの先頭 1 件) と `allowlistIds` (抑止された全件) として audit に残る。`hardDeny` rule には効かない。組み込みのファイル系 tool の入力が別名キーで異なる path を 2 つ以上示すときは、どれが使われるか分からないので `when` 付きの entry は適用しない。URL が複数ある呼び出しと、host を読めない URL の扱いは [`url.*` の判定](#url-の判定)。`version` は `1` のみ (`None` は互換のため許容、それ以外は load 失敗)。

### `audit`

| key | 型 | 説明 |
| --- | --- | --- |
| `enabled` | `bool` | 書き込みを有効化。閲覧 CLI (`ptuf audit`) は既存ファイルを読める。`--path` 未指定時は warning を出して表示する |
| `path` | path | 出力先。`~/` / `$HOME` 展開あり、相対パスは config ファイル基準。省略時は既定パス。プロジェクト層 (`.ptuf.yaml` / `.ptuf.local.yaml`) の値はリポジトリ配下 (`..` を含まない相対パス) に限り有効で、それ以外は無視して下位層 / 既定パスを使う。どの層でも、self-protection の保護対象 (hook 設定・config・plugin・binary) と一致する出力先には書き込まず warning を出す |
| `includeAllowed` | `bool` | `Allow` を記録するか |
| `includeDenied` | `bool` | `Deny` を記録するか |
| `redaction` | `strict` / `off` | redaction mode |

## Plugin schema

```yaml
apiVersion: ptuf.dev/v1
kind: Plugin

metadata:
  name: acme.security
  version: 0.1.0
  description: Team-specific rules

capabilities:
  events: [PreToolUse]
  tools: [Bash]
  requires: [tool, event, shell.argv]

rules:
  - id: acme.security.no-curl
    title: Block raw curl
    severity: high
    defaultDecision: deny
    when:
      all:
        - event: PreToolUse
        - tool: Bash
        - shell.argv:
            headAny: [curl]
    reason: Avoid raw curl in this repository.
    remediation:
      - Use the project fetch helper instead.
    tests:
      deny:
        - input:
            tool_name: Bash
            tool_input:
              command: "curl https://example.com"
      allow:
        - input:
            tool_name: Bash
            tool_input:
              command: "ls"
```

### `metadata`

| key | 型 |
| --- | --- |
| `name` | string |
| `version` | string |
| `description` | string |

### `capabilities`

`requires` は loader が検証する。現在受け付ける値:

- `shell.ast`
- `shell.argv`
- `shell.pipeline`
- `tool`
- `event`
- `path`
- `url`
- `sensitive_path`

### `rules[*]`

| key | 型 | 説明 |
| --- | --- | --- |
| `id` | string | 安定 rule id |
| `title` | string | 1 行要約 |
| `severity` | enum | 必須 |
| `defaultDecision` | enum | 必須 |
| `overridable` | `bool` | 省略時 `true` |
| `hardDeny` | `bool` | 省略時 `false` |
| `when` | mapping | 条件式 |
| `reason` | string | deny / ask 理由 |
| `remediation` | string[] | 代替手順 |
| `tests` | object | `deny` / `allow` ケース |

`id` は loader が検証する:

- `core` および `core.` prefix の id は ptuf 組み込み rule 用に**予約**
  されており、外部 plugin が使うと `ReservedRuleId` エラーで load が
  失敗する (builtin なりすましの防止 — mode demotion の hardDeny 判定や
  audit 帰属が id で行われるため)。
- rule id は builtin / 全 plugin を通して**グローバルに一意**。同一
  plugin 内、plugin 間、plugin と builtin の衝突はいずれも
  `DuplicateRuleId` で load が失敗する。

## `when:` DSL

サポートしている leaf は次のとおり。

| key | shape | 説明 |
| --- | --- | --- |
| `event` | `string` | 現在は `PreToolUse` と比較 |
| `tool` | `string` | `tool_name` と一致 |
| `toolAny` | `string[]` | `tool_name` がいずれかに一致 |
| `shell.argv` | `{ headAny: [string] }` | command head がいずれかに一致。`bash -c`, `eval`, `xargs`, `find -exec` のような wrapper で surfaced した nested command も含む |
| `shell.pipeline` | `{ from: { commandAny: [...] }, to: { commandAny: [...] } }` | pipeline に from→to の流れがある (head は basename で照合し、末尾の版番号 `[0-9.]+` を除いた名前でも照合する: `python3.12` は `python` に一致) |
| `shell.ast` | — | **未サポート** — `capabilities.requires` では宣言できるが `when:` leaf には使えない |
| `path.filePathPrefixAny` | `string[]` | 抽出 path を正規化し、prefix は祖先の directory alias (`/tmp` → `/private/tmp`) を辿ったうえで component 単位の `Path::starts_with` で判定。最終成分が別名へ飛ぶ symlink (`build-link` → `/`) は辿らない。文字列 prefix や部分一致 (`/home/me/proj` 対 `/home/me/proj-secrets`) では一致しない |
| `url.schemeAny` | `string[]` | URL scheme が一致 |
| `url.hostAny` | `string[]` | URL host が一致。host は WHATWG URL と同じ規則で取り出す (`?` / `#` / `\` で authority が終わる、scheme 省略は `https`、percent-decode・小文字化・末尾 `.` 除去、`2852039166` / `0xa9.0xfe.0xa9.0xfe` は dotted decimal に、IPv6 は短縮形に正規化)。`[::ffff:a9fe:a9fe]` のように IPv4 を IPv6 で書いたものは、つながる先が同じなのでその IPv4 と一致する。設定側の値も同じ正規化をしてから比較し、IPv6 は `[]` なしで書いてもよい |
| `sensitive.pathKindAny` | `string[]` | 機密分類が一致 |
| `all` / `any` / `not` | nested | 論理結合 |

### `url.*` の判定

読むのは `WebFetch` と MCP の `url` / `urls` / `uri` / `uris` / `href` の文字列。配列の要素と、入れ子の object
の中も読む (`{"request": {"url": …}}`)。サーバーがどのキーを使うかは hook から分からないので、
URL ごとに `when` を判定し、rule は 1 つでも一致すれば働く。allowlist の `when` は、全部の URL が
一致したときだけ働く。ほかの名前のキー (`link` / `baseUrl` など) は読まない。

ptuf は IDNA の変換をしないので、ASCII 以外を含む host (全角文字、見えない文字、日本語の host) がどこに
つながるかは分からない。port が不正な URL なども host を読めない。読めない host は `url.hostAny` の
どの値とも「一致するかもしれない」ものとし、rule では `not` の内側でも止める側に、allowlist
では適用しない側に倒す。設定と同じ表記の host (`日本語.jp`) は一致とみなす。設定に ASCII 以外の host が
あるときは、`xn--` を含む host も読めない扱いにする。scheme も読めない文字列 (`://x`) は
`url.schemeAny` でも同じ扱いにする。

`file:///x` や `about:blank` のように host がない URL は、`url.hostAny` には一致せず、`url.schemeAny` だけで
判定する。次の形はクライアントによって開く先が変わるので、両方の読み方で判定する。

- `evil.com:/x` / `evil.com://x` / `u:p@evil.com/x`: 書かれたとおりの scheme と、前に `https://` を付けた URL。
  `mailto:a@evil.com` も同じ形なので、`evil.com` を止める rule では止まる
- `view-source:http://evil.com/` / `blob:https://…`: 外側と、中の URL

## Plugin check

`ptuf plugin check <path>` は plugin の `tests.deny` / `tests.allow` を、その rule
単体に対して実行する。built-in rule や engine の aggregate までは通さない。

## 組み込み rule の DSL 化 (`src/rules/builtins.yaml`)

ptuf 自身の組み込み rule も、DSL で表現できるものから順に同じ plugin
スキーマの YAML (`src/rules/builtins.yaml`, バイナリに埋め込み) へ移して
いる (ADR 0004)。`rules::iter()` が静的 Rust rule の後ろへ DSL 組み込みを
chain するため、pack 無効化・rule override・allowlist・`hardDeny` は両者に
同一機構で作用する。外部 plugin との違いは 2 点のみ:

- 埋め込み経路 (`load_builtin_str`) だけが `core.*` id を使える
- 埋め込み YAML のコンパイル失敗 (構造的に到達不能、テストで pin) 時は
  deny-everything の fail-closed sentinel
  (`core.engine.builtin-load-failed`) に縮退する

現在 DSL 化済み: `core.network.remote-script-pipe`。
