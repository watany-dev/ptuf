# 調査に使った道具

v0.7.3 までの見逃しと誤検知を探すのに使ったものです。製品のコードではなく、CI にもつないでいません。手元で動かしたままの形なので、パス (`/tmp/…`、`/path/to/ptuf`) は使う前に直してください。

| ディレクトリ | 中身 |
| --- | --- |
| `net-tla/` | ダウンロードしてそのまま実行する形、URL の書き方、`ptuf update` の TLA+ モデル |
| `secret-tla/` | 機密ファイルの読み取りと送信、値のマスクのモデル |
| `self-tla/` | 保護ファイルを書き換える形のモデル |
| `outside-access-tla/` | `core.workspace` の境界のモデル |
| `invisible-tla/` | 不可視文字の検出のモデル。`os_probe.py` は OS ごとのシェルの違いを見る |
| `regression-v073/` | v0.7.2 と v0.7.3 の判定を比べたスクリプト。結果は `findings.md` |
| `antigravity/` | Antigravity CLI (`agy`) を、手元の偽のモデルサーバで動かす試験。`ci/` は macOS と Windows で流すための workflow |

- 多くは、`.tla` を TLC で動かして状態を書き出し、`.py` が ptuf の判定や本物のコマンドと突き合わせます。`.rs` は、判定をまとめて呼ぶための小さな実行ファイルです。
- `rm`、`find`、`git` のモデルは、整えたものが `formal/tla/` にあります。
- **`regression-v073/oracle*.py` などは、危険なコマンドを chroot や使い捨ての場所で実際に動かします。使い捨てのコンテナの中でだけ使ってください。**
- 判定の結果の一覧 (約 8 MB) と TLC の出力は、作り直せるので入れていません。`net-tla/stage3/lists.py` が読む GitHub Linguist の言語一覧も入れていません。
