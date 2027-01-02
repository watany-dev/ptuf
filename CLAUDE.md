# CLAUDE.md

このファイルは Claude Code がこのリポジトリで作業する際の指針です。
プロジェクト概要・品質方針・モジュール詳細は以下を参照する。

- ユーザ向け概要 / CLI 使用例 / 開発ゲートの一覧 → `README.md`
- 設計・モジュール構成・エラーハンドリング方針・言語規約
  → `docs/design/overview.md` (そこから architecture / decision-model
  / policy-packs / config-and-plugins / cli-and-hooks / audit / testing
  / roadmap にリンクあり)

## 必須チェック (commit / push 前)

`make check` を必ずローカルで通すこと。これは CI と同じ 6 ステップ
(fmt-check / clippy / test / test-opencode / `cargo doc` / cargo-deny) を実行する。
test-opencode は生成 TypeScript callback を実行するため Node 24 を要する。手順の
詳細は `CONTRIBUTING.md` と `Makefile` を参照。`make check` は
cargo-deny だけを必要に応じて install し、tarpaulin / fuzz / mutants /
semver-checks はそれぞれの target 側で入れる。

初回クローン後に `make install-hooks` を実行すれば、`scripts/hooks/pre-push`
が `git push` 時に自動で `make check` を走らせ、CI ゲートが落ちる差分の
push を物理的にブロックする。

PBT は 3 段の予算で同じ proptest ブロックを繰り返し打つ:

- `make pbt-quick` (`PROPTEST_CASES=1024`) — PR CI ゲート相当、ローカル最短ループ
- `make pbt` (`PROPTEST_CASES=10000`) — main push 時の `pbt-deep` job 相当、夜間 / リリース前に手動
- `make pbt-deep` (`PROPTEST_CASES=100000`) — リリース前ソーク。CI には載せない

`make e2e` (`tests/e2e_heavy.rs`, `--test-threads=1`) は実 `ptuf` を subprocess で連続 spawn し、
fd / tempfile リーク・8 MiB stdin 境界・並列 hook と shared audit JSONL・4 層 config フル統合・
8 adapter parity・病的入力 (クラッシュ / ハング検出)・per-call latency 予算・subcommand 連続実行の
8 軸 44 ケースを `#[ignore]` で実行する重 E2E。spawn ハーネスはタイムアウト付きで、ハングは
失敗化し signal kill (クラッシュ) も検出する。`make check` には含めず、nightly / リリース直前に手動実行する。

`make check` 非対象の追加 QA 層 (`.github/workflows/nightly.yml` で夜間実行):

- `make fuzz` / `make fuzz-soak` — `cargo fuzz` による信頼境界 6 種 (shell parser /
  hook pipeline / config merge / plugin DSL / copilot parse / opencode parse) の coverage-guided fuzzing。
  `fuzz/` は独立 workspace で nightly toolchain を要する。クラッシュ種は
  `fuzz/artifacts/` に commit。
- `make mutants` — `cargo-mutants` による decision コア (`src/decision.rs` / `src/rules/**` /
  `src/engine/**` に加え `src/plugin/dsl.rs` / `src/facts/shell.rs` / `src/facts/output.rs` / `src/facts/flow.rs` / `src/facts/streams.rs` /
  `src/facts/param.rs` / `src/facts/parallel.rs` / `src/facts/carrier.rs` / `src/facts/embedded.rs` /
  `src/facts/tmux.rs` / `src/facts/windows_path.rs` / `src/facts/windows_shell.rs` / `src/facts/workdir.rs` / `src/facts/fd.rs` /
  `src/config/merge.rs` / `src/self_paths.rs` / `src/self_find.rs` / `src/self_readers.rs`、
  スコープは `.cargo/mutants.toml`) の mutation testing。
  `make mutants-diff` は `BASE` (既定 `origin/main`) からの差分行だけを変異させ、PR CI の
  `mutants-diff` job (MISSED で失敗するブロッキングゲート) と同等。テストだけを
  削る・弱める変更は PR では変異せず、nightly の全スコープで検出する。nightly が失敗すると
  `nightly-issue` job が追跡 issue を起票 / 追記する。MISSED の棚卸しは `docs/design/mutants-inventory.md`。
- `make test-scripts` — `scripts/*.py` の stdlib-only unittest (`tests/scripts/`)。PR CI の
  `test-scripts` job で実行する。
- `make decision-diff` — 生成した数十万件の hook 入力を `BASE` (既定 `origin/main`) と手元の
  両方で判定し、判定が弱くなった (deny → ask / allow など) 入力があれば失敗する。PR CI の
  `decision-diff` job と同等。誤検知の修正など意図した緩和は `loosened.d/<issue か話題>.jsonl` に
  宣言する (書式は `loosened.d/README.md`)。リリース前は `BASE=vX.Y.Z` で前の版とも比べる。
- `make semver` — `cargo-semver-checks` で公開 API の SemVer 破壊を検知 (PR CI でも実行)。
- `make tla` / `make kani` — 形式モデル。TLA+ (`formal/tla/`, TLC) は audit の並行追記・
  判定パイプラインの合成則を全探索し、Kani は `src/**` の `#[cfg(kani)]`
  harness で日付演算を証明する。`formal/tla/violations/` は
  「違反が出るべき」反例 (修正前バグ) の固定。`make formal-git` / `make formal-rm` / `make formal-shell` /
  `make formal-secrets` / `make formal-fetch` は git・rm・シェルの読み方・機密ファイル・ダウンロードのモデルを
  実装と実物のコマンドに突き合わせる。詳細は `formal/README.md`。

敵対的 bypass の回帰は `tests/bypass/corpus.jsonl` (版管理) に集約し、`make check` の
`test` ステップで `tests/bypass_corpus.rs` が検証する。fuzz / 監査で新規 bypass を
発見したら corpus に追記する。

GitHub 側の設定 (main の ruleset / Required checks / environment / immutable releases) は
`docs/repository-settings.md` にチェックリストとして置く。CI の job 名を変えたら同じ PR で
Required checks も直す。

## アーキテクチャ規約

- 設計詳細は `docs/design/overview.md` から辿る
- 新規ロジックは必ず `src/lib.rs` 配下に置く
- `src/main.rs` は CLI shim のため coverage 集計から除外する

## 技術原則

- **Minimal Dependencies** — 追加クレートは必要性を吟味する
- **Safety-First** — `unsafe_code = "forbid"` (`Cargo.toml [lints.rust]`) でゼロ unsafe を強制。
  `clippy::pedantic` / `nursery` / `cargo` を group warn、`unwrap_used` / `expect_used` /
  `panic` / `todo` / `unimplemented` / `dbg_macro` / `print_stdout` / `print_stderr` /
  `exit` 等の restriction を deny。production で局所的に許可する場合は
  `#[expect(... reason = "...")]` を使い、テストでは `clippy.toml` の
  `allow-{unwrap,expect,panic,print,dbg}-in-tests = true` が有効。
- **Test Coverage** — `cargo-tarpaulin` で 95% 以上を維持
- **Supply Chain** — `cargo-deny` で advisories / licenses / bans / sources を監査

詳細は `docs/design/architecture.md` を参照。

## 開発手法

- **TDD** — failing test → 実装 → リファクタ
- **CHANGELOG** — `CHANGELOG.md` は直接編集せず、`changelog.d/<issue か話題>.md` に 1 ファイル足す
  (書式は `changelog.d/README.md`)。`src/` を変えた PR にないと CI が落ちる。`make changelog` で確認
- **Tidy First** (Kent Beck) — 機能変更前に、ガード節・デッドコード削除・対称性整え・ヘルパ抽出・コメント明確化で読みやすさを上げられないか検討する

## セキュリティ監査

`/security-audit` (Codex は `$security-audit`) で Cloudflare 公式のセキュリティ監査スキルを使う。
明示呼出し専用。導入元コミット・更新手順は `.claude/skills/security-audit/INSTALLATION.ja.md`。
