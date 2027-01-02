### Security
- v0.7.3 で、`pushd ~/.claude; popd +1; rm settings.json` のように `pushd` の後に番号や `-n` を
  付けた `popd`、`dirs -c`、`pushd -n` を使うと、設定ファイルの削除や書き換えが allow に
  なっていた退行を修正。今の場所に残る形を、元の場所へ戻ると読んでいた。`/usr` などを消す
  同じ形も止める。
