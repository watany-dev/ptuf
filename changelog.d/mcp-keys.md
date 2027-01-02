### Security
- MCP の引数で、`path` など決まったキーの文字列しかパスと読まず、`directory`・`old_path`・
  `absolutePath` などのキー、配列 (`files: ["…"]`)、入れ子 (`edits[].path`・`args.path`) に書いた
  パスが allow になる bypass を修正。キーを語に分けて読み、どの深さでも判定する。`file:` の URI は
  パスに直して判定する。`core.workspace`・`core.secrets`・`core.self_protection` に効く。(#466, #484)
- MCP の `delete_directory` や `move_file` に保護ファイルを含むディレクトリを渡すと allow になる
  bypass を修正。(#484)
- MCP の `command` / `cmd` / `commands` をシェルのコマンドラインとして判定するようにした。
  `rm .ptuf.yaml` や `rm -rf /` を MCP 経由で実行する形を、`Bash` と同じ rule で止める。(#484)
- Kiro の `code` のように、ptuf が名前を知らない組み込み tool の呼び出しも、パスを判定する。(#484)

### Fixed
- `core.workspace` を有効にすると、`{"to": "Foo <a@example.com>"}`・`{"from": "10:30"}`・
  `{"uri": "https://example.com/a"}` や、プロジェクト内を指す `file:` の URI を渡す MCP の呼び出しが
  拒否される誤検知を修正。(#511)
- パスを何万件も並べた MCP の呼び出しの判定が、件数の 2 乗で遅くなる問題を修正。

### Changed
- `allowlists` の `when` は、MCP の呼び出しでは、workspace の外を指すパスのすべてに合うときだけ
  例外になる (`core.workspace.outside-access` 以外の rule では、渡したパスのすべて)。これまでは
  1 つ合えば、ほかのパスも通していた。(#466)
