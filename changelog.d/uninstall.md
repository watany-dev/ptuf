### Changed (BREAKING)
- 公開 API: `cli::Command` に `Uninstall` を追加。網羅 `match` を書いているライブラリ利用者は修正が必要。

### Added
- `ptuf uninstall [<agent>]` を追加。`ptuf init` が書いた登録を、引数なしなら全エージェント分、`$HOME` と
  今のリポジトリから外す。binary を先に消してエージェントが止まったときは
  `npx @watany-dev/ptuf uninstall` で復旧できる。エージェントからの実行は
  `core.self_protection.binary` が deny する。

### Changed
- Pi と OpenCode で ptuf の binary が見つからないとき、止めた理由に直し方を表示する
  (反映には `ptuf init` の再実行が必要)。

### Fixed
- `ptuf init` が symlink の設定ファイルを通常ファイルに置き換えていた不具合を修正。リンク先を書き換える。
