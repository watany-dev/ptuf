# ptuf 設計概要

本書は ptuf (PreToolUseFilter) の設計書群の入口である。一次情報は `src/`
配下の実装であり、本書群はその契約と意図を整理する。

## 現在の実装スコープ

ptuf `v0.7.3` は次を実装済み:

- `PreToolUse` 向け CLI とライブラリ
- Claude Code / Codex / GitHub Copilot / Kiro CLI / Cline / Cursor / Pi /
  OpenCode / Google Antigravity CLI adapter
- built-in pack:
  `core.filesystem` / `core.network` / `core.secrets` / `core.git` /
  `core.self_protection` / `core.engine` / `core.injection` /
  `core.project_hygiene` (opt-in)
- facts 抽出:
  `shell.*`, `path`, `url`, `sensitive_path`, `protected`, `project`
- `bash -c`, `sh -c`, `su -c`, `eval`, `xargs`, `find -exec` に対する bounded
  wrapper inspection と、wrapped redirect を含む self-protection
- layered YAML config, YAML plugin, allowlist, audit JSONL
- `ptuf init [<agent>]` (auto-detect), `ptuf check`, `ptuf plugin check <path>`
- `ptuf audit` (JSONL の read-only 閲覧。書き込み経路は変更しない)
- `tests/contracts.rs` による hook / audit / `init --json` 契約の固定

## ビルド前提と依存

- Rust edition は `2024`
- MSRV は `1.93.0`
- 実行時依存は `serde`, `serde_json`, `serde_yaml_ng`, `memchr`, `regex`,
  `toml_edit`
- RFC3339 (audit timestamp / allowlist `expiresAt`) は
  `src/audit/time.rs` の整数演算
- dev 依存は `proptest`, `tempfile`

## 公開 API

`src/lib.rs` は以下を公開する。

- `Decision`
- `aggregate`
- `Engine`
- `EngineError`
- `Outcome`
- `Facts`
- `HookInput`
- `decide`
- `try_decide`

`decide(&HookInput) -> Decision` は後方互換用の薄い API であり、まず
`Engine::for_cwd()` を試し、設定や plugin の読み込みに失敗した場合は
`Engine::builder().agent("embed-fallback").build()` にフォールバックする。
builder は `ProtectedPaths::collect_with_env` を必ず通すため、fallback 経路
でも binary / Claude / Codex settings の self-protection は populate される。
CLI 経路はこれと異なり fail-closed で動作する。

`try_decide(&HookInput) -> Result<Decision, EngineError>` は失敗を握り潰さ
ない並立 API。embed 利用側で CLI と同じ fail-closed 契約が欲しい場合に使う。

公開するのはこのリストと、別 crate である `fuzz/` が叩く信頼境界
(`config::yaml::parse_str` / `config::merge::merge` / `plugin::load_str` /
`facts::shell::parse` / `cli::fuzz_copilot_parse` / `cli::fuzz_opencode_parse`)、
および `tests/` / `benches/` が参照する範囲だけに限る。それ以外は
`pub(crate)` に留める。`Cargo.toml` の `unreachable_pub = "deny"` が
crate 外から到達できない `pub` を機械的に弾く。公開 API は PR CI の
`cargo-semver-checks` が守る対象でもあるため、内部項目に `pub` を付けると
ただのリファクタが SemVer 破壊として弾かれる。

この境界は **module 宣言の可視性で決まる**。`unreachable_pub` は
「module 鎖が crate 内に閉じている項目」しか見ないので、`pub mod` の中に
`pub fn` を置くと lint は何も言わない。したがって公開 API に属さない module は
`pub(crate) mod` で宣言する。`src/lib.rs` で `pub mod` のまま残すのは
`audit` / `cli` / `config` / `decision` / `engine` / `facts` / `hook_output` /
`io_runner` / `plugin` / `rules` と、feature gate 付きの `testing` だけで、
`hook_input` / `init` / `reason` / `self_paths` / `self_readers` / `update` は `pub(crate) mod`。
子モジュールで `pub` を保つのも `audit::record` / `facts::shell` /
`plugin::dsl` / `config::yaml` / `config::merge` / `testing::proptest` の
6 つ、つまり上記の信頼境界とテストが名指しするものだけである。

## CLI の現在形

実装済みサブコマンドは次のとおり。`--json` はトップレベルの global flag
で、subcommand の前にのみ書ける (`ptuf --json init ...`)。

- `ptuf hook claude-code`
- `ptuf hook codex`
- `ptuf hook copilot`
- `ptuf hook kiro` (= `kiro-v3`。`kiro-v2` も可)
- `ptuf hook cline`
- `ptuf hook cursor`
- `ptuf hook pi`
- `ptuf hook opencode`
- `ptuf hook antigravity`
- `ptuf [--json] init pi` (および他 adapter)
- `ptuf [--json] check --tool <name> <command>`
- `ptuf [--json] plugin check <path>`
- `ptuf [--json] init [<agent>] [--no-verify] [--dry-run]`
- `ptuf [--json] audit`
- `ptuf --help`
- `ptuf --version`

`ptuf [--json] audit` は監査 JSONL の閲覧。詳細は [`audit.md`](audit.md)。

`init` は引数なしで `$HOME` / repo root を見て agent を auto-detect する。
verify は既定で実行され、`--no-verify` で skip、`--dry-run` 時は書き込みも
verify も行わない。

## 目的

コーディングエージェントが外部ツールを呼ぶ直前に介在し、危険な操作や
プロジェクト規約違反を deterministic に止める。

## Goals

- 破壊的操作、remote script pipe、機密ファイルの読取・外部送信を既定で防ぐ
- 生の文字列ではなく facts に正規化して判定する
- YAML plugin で project-specific / team-specific rule を追加できる
- agent に理由と代替手順を返す

## Non-goals

- すべてのコマンドを完全に安全化すること
- LLM 判定を default にすること
- 任意実行形式の plugin を default 許可すること

## 関連文書

| ファイル | 内容 |
| --- | --- |
| [`architecture.md`](architecture.md) | 実行パイプライン、facts、I/O 契約 |
| [`decision-model.md`](decision-model.md) | `Decision` の意味、集約順序、mode、fail-closed |
| [`policy-packs.md`](policy-packs.md) | 実装済み built-in pack と rule 一覧 |
| [`config-and-plugins.md`](config-and-plugins.md) | config schema、plugin schema、allowlist |
| [`cli-and-hooks.md`](cli-and-hooks.md) | `init` / `hook` / `check` と agent 統合 |
| [`kiro-cli.md`](kiro-cli.md) | Kiro CLI adapter の正規化・fail-closed |
| [`antigravity.md`](antigravity.md) | Google Antigravity adapter の設計と実機確認の結果 |
| [`audit.md`](audit.md) | audit JSONL schema、redaction、閲覧 CLI |
| [`npm-distribution.md`](npm-distribution.md) | npm 配布 (platform-package 方式) の設計 |
| [`threat-model.md`](threat-model.md) | STRIDE 脅威モデル・信頼境界・残存リスク |
| [`mutants-inventory.md`](mutants-inventory.md) | mutation testing の結果と MISSED の棚卸し・issue 対応 |
| [`testing.md`](testing.md) | example-based test と PBT の役割分担 |
| [`roadmap.md`](roadmap.md) | 各マイルストーンの到達点と今後の候補 |

## 言語規約

- `README.md` は英語
- `docs/install.md` / `docs/agents.md` などの user-facing how-to は
  README からのリンク先として英語で揃える
- `docs/design/` と `CLAUDE.md` は日本語
- rule id、型名、CLI 名などの安定識別子は実装と同名を保つ
