# Decision Model

ptuf の判定結果は `Decision` で表現する。複数 rule が一致した場合は、より制限的な
ものを採用する。

## Decision 種別

| Decision | 意味 |
| --- | --- |
| `allow` | 実行許可 |
| `monitor` | 実行許可しつつ audit に残す |
| `ask` | ユーザ確認へ昇格させる |
| `deny` | 実行拒否する |

Rust の公開 enum:

- `Decision::Allow`
- `Decision::Monitor { rule_id }`
- `Decision::Ask { rule_id, reason }`
- `Decision::Deny { rule_id, reason }`

## 集約規則

優先順位は固定で:

```text
deny > ask > monitor > allow
```

これは `DecisionKind` の variant 順 (`Allow < Monitor < Ask < Deny`) と一致し、
`aggregate` は `Decision::kind` の max を取る。`aggregate([])` は `Allow`。

## CLI / hook との対応

| 条件 | Claude Code | Codex | GitHub Copilot | Kiro (v2) | Cline | Cursor | Pi |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Allow` | exit `0` | exit `0` | exit `0`、stdout 空 | exit `0` | exit `0`、stdout `{}` | exit `0`、bare `permission:allow` JSON | exit `0`、bare `decision:allow` JSON |
| `Monitor` | exit `0` | exit `0` | exit `0`、stdout 空 | exit `0` | exit `0`、stdout `{}` | exit `0`、bare `permission:allow` JSON | exit `0`、bare `decision:monitor` JSON |
| `Ask` | exit `0` + hook response `ask` | adapter で `Deny` に変換され exit `2` | adapter で `Deny` に変換、bare JSON envelope を stdout、exit `0` | adapter で `Deny` に変換され exit `2` (stderr のみ) | adapter で `Deny` に変換、cancel JSON を stdout、exit `0` | exit `0`、bare `permission:ask` JSON (**降格しない**) | exit `0`、bare `decision:ask` JSON (**降格しない**) |
| `Deny` | exit `2` | exit `2` | bare JSON envelope を stdout、exit `0` | exit `2` (stderr のみ) | cancel JSON を stdout、exit `0` | exit `2`、bare `permission:deny` JSON | exit `2`、bare `decision:deny` JSON |

`Ask` / `Deny` は reason を stderr にも書く。GitHub Copilot は preToolUse
hook の非ゼロ exit を hook 失敗として扱うため、`Deny` / `Ask` でも exit
code は `0` のままで、判定は stdout の bare JSON envelope
(`hookSpecificOutput` ラッパなし) で伝える。fail-closed 経路
(`core.engine.invalid-payload` / `core.engine.policy-load-failed`) も同じ
contract に従う。Kiro v2 は JSON envelope を持たないため stderr のみで通知する。
Kiro v3 (既定) は Claude Code と同じく `Ask` を保持し、`hookSpecificOutput` ask を
stdout に書いて exit `0`、`Deny` は stderr + exit `2` で返す。
Cline も file hook の非ゼロ exit を hook 失敗扱いにするため、`Deny` / `Ask`
でも exit code は `0` のままで、判定は stdout の cancel JSON envelope
(`{"cancel":true,"errorMessage":"…"}`) で伝える。`Allow` / `Monitor` でも
stdout に `{}` を出し、`shouldContinue` は一切出さない。

## mode

| mode | 挙動 |
| --- | --- |
| `enforce` | `Deny` をそのまま block する |
| `monitor` | `hardDeny` 以外の `Deny` を `Monitor` に降格する |

`hardDeny: true` の rule が `Deny` を返した場合は mode に関わらず `Deny` のまま
block する。repository 側の `.ptuf.yaml` で `mode: monitor` を指定しても、
`destructive-rm` や `remote-script-pipe` などの critical rule は弱化できない。

降格は集約前に rule ごとに適用する。`aggregate` は同じ kind の決定が複数あると
最後のものを返すため、集約後の 1 件だけを降格すると、後ろに評価される
非 `hardDeny` の `Deny` (rule override で格上げしたもの、plugin rule など) と
同時に発火した `hardDeny` まで `Monitor` に落ちてしまう。rule ごとの降格では
非 `hardDeny` の `Deny` だけが `Monitor` になり、同時に発火した `Ask` もそのまま残る。

降格される `Deny` が `rules.<id>.decision: deny` による格上げで、rule 自身は
`Ask` を返していた場合は `Monitor` ではなく元の `Ask` に戻す
(`filter::demote_with_floor`)。厳しくする override が monitor mode で
結果を弱めないためで、`formal/tla/DecisionPipeline.tla` の
`StricterOverrideNeverWeakens` がこの性質を全探索で検査する。明示的な
`decision: monitor` (緩める override) はそのまま `Monitor`。

降格前にいずれかの rule が `Deny` を返し、mode による降格で最終結果が `Deny` でなくなった場合は
`Outcome.mode_demoted = true` となり、audit の `modeDemoted` にも反映される。

## fail-closed の境界

- CLI (`hook`, `eval`) は policy load に失敗すると
  `core.engine.policy-load-failed` で deny する
- `hook` は stdin 読み取り失敗 / 8 MiB 超過 / JSON parse 失敗を
  `core.engine.invalid-payload` で deny する (Claude Code は exit 1 を
  non-blocking warning と解釈するため deny + exit 2 が必須。GitHub Copilot
  と Cline は逆に非ゼロ exit を hook 失敗扱いにするため deny + exit `0` +
  stdout に JSON envelope (Copilot は bare、Cline は cancel) で伝える)
- `hook` は判定対象 (`Bash` の command、`apply_patch` のパッチ、ファイル系 tool の
  path) を取り出せない payload も `core.engine.invalid-payload` で deny する。rule に
  渡すものが無いまま `Allow` になるのを防ぐため。パッチの本文や一括読み取りの要素は、
  1 つでも読めなければ止める。`Grep` / `Glob` / `LS` の `path` は
  省略できるので、欠落は通し、文字列以外だけを止める。読めない glob も止める
  ([cli-and-hooks.md](cli-and-hooks.md#検索と一覧の-tool))
- これらは `failClosed: false` でも変わらない
- 値を複数持つ変数 (`for` の一覧) を引数に使うコマンドは、全部の値を並べた 1 コマンドとして
  判定する。後ろの語の意味を決める語 (コマンド名、`sudo -u $u` など wrapper の引数、git の
  subcommand まで) に使うと、pipeline を値ごとに複製して判定する。コピーした変数 (`X=$d`) は
  元の変数と独立に全部の値を取りうるものとする。条件付きの代入では前の周回の値が残るため、
  同じ周回の値と組にすると見逃しになる ([`LoopExpansion.tla`](../../formal/README.md))。
  複製も次の予算に含む。loop の本体は 1 度だけ上から読むので、周回の終わりに代入した値を
  次の周回の先頭で使う形は見えない
- 同じ行の変数展開 (`A=…; cmd $A`) には、1 回の parse 全体 (入れ子の payload を
  含む) で共有するバイト予算がある (16 KiB + コマンド長の 64 倍、上限 4 MiB)。
  1 語が使えるのは残りの半分までで、巨大な語の後ろの `X=/; rm -rf $X` も展開できる。
  予算に収まらない語は書かれたまま残し、そのコマンドを含む pipeline を「実行時まで中身が
  決まらないコマンド」として `core.engine.dynamic-eval` が `Ask` を返す。
  収まる語の展開と他の rule の評価は続けるので、同じ行に読める `rm -rf /` が
  あれば `Deny` になる。`Deny` に固定しないのは、大きな値を使う正当な
  スクリプトもこの経路に入るため
- 変数の演算子 (`${X:-w}` / `${X:=w}` / `${X:+w}` / `${X%p}` / `${X#p}` / `${X/p/w}` / `${X:n:m}` /
  `${X,,}` / `${X^^}` / `${!X}`) と、`echo` / `printf` だけの `$(…)` は、書かれたままの読みに、展開した読みを
  足して判定する。置き換えないのは、パターンのクォートが parse 後には分からず、展開が bash と
  ずれうるため。値の分からない変数は未設定とみなし、`${X:+w}` のある変数だけは設定済みの読みも足す
  (4 個まで。超えれば `Ask`)。
  - 値は分かるのに演算を読めない形 (`${X:1+1}`、`${X^p}`、拡張パターン) と、8 段を超える入れ子は `Ask`
  - 値の分からない変数への `%` などは文字のまま残し、それだけを理由に止めない
    (`rm "${f%.o}"` のような日常の形まで確認になるため)
  - リダイレクト先は、仮定なしに展開できるときは展開した形だけを残す
  - 予算は、足す読みの数に応じて増やす
- `$(…)` / `<(…)` / 展開される heredoc 内の `` `…` `` の終わりが読み取れないときは、
  引用符と括弧だけで推定した終わり (それもなければ入力の末尾) までをその中身として
  判定し、後ろのコマンドも判定したうえで、`core.engine.dynamic-eval` が `Ask` を返す。
  bash が受け付けない入力か、読み方をモデル化していない形 (展開を含む heredoc の TAG、
  `((…) )` の中の heredoc など) で、後ろのコマンドを読み違えている恐れがあるため
- `PowerShell` の行に読めない構文があれば、読めた部分を判定したうえで
  `core.engine.dynamic-eval` が `Ask` を返す
  ([cli-and-hooks.md](cli-and-hooks.md#シェルを実行する-tool))
- ライブラリ API `decide()` は後方互換のため default engine にフォールバックする

`failClosed` は runtime 中の policy 評価の意図を表す設定であり、CLI 初期化の
成否までは緩めない。

## hardDeny / overridable

各 rule は 2 種類のロック属性を持てる。

- `hardDeny: true`
  - allowlist で suppression できない
  - 個別 disable による弱化も許さない
- `overridable: false`
  - 下位 scope から `decision` / `severity` を変えられない
  - `rules.<id>.enabled: false` でも `packs.<prefix>.enabled: false` でも無効化されない

具体的な対象は [`policy-packs.md`](policy-packs.md) の各表に従う。

## reason の規約

`Ask` / `Deny` の reason は、次を含む実行可能な文章に揃える。

1. どの rule が止めたか
2. 何が問題か
3. どう直すか

実装では `reason::build()` がこの書式を組み立てる。
