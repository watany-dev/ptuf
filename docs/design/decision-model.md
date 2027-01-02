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
  複製も次の予算に含む
- 変数は、その場所で取りうる値を全部持つ (`src/facts/flow.rs`)。実行されたかどうか決まらない
  代入 (`&&` / `||` の後ろ、`if` / `case` / loop の中) は、前の値に足す。無条件の代入は
  置き換える。`exit` / `return` / `break` で終わる枝の値は、その後ろに残さない
  - `( )`、`&` で裏に回したコマンド、パイプの各段の代入は外に残さない。最後の段だけは、zsh が
    シェル自身で実行するので、前の値に足す
  - loop は、周回の終わりの値が次の周回に増えなくなるまで読み直す (3 回まで)。まだ増える変数と
    `X=$X$d` のように自分の値から作る変数は「不明な値」も持つとし、コマンド名に使えば `Ask` になる
  - 関数の本体は、呼び出しごとに引数を入れて読み、呼び出したコマンドの内側のコマンドとして
    判定する。どの定義が有効かは決めず、同名の定義を全部読む。自分自身の呼び出しは 1 段だけ
    追う。呼び出しが 16 段を超えるか下の予算を使い切ったら `Ask` にする
  - 配列は要素ごとに持つ。数字でない添字は、どの要素でもありうるとする
  - `read` / `mapfile` は、行から読める入力 (here-string、`< <(echo …)`、パイプの前の段の
    `echo` など) だけを値にする。読めない入力なら、失敗して値が残る場合もあるので、前の値と
    不明な値の両方を持つ
  - `readonly` の変数、リダイレクトの付いた組み込み、`env unset X` のように組み込みとして
    動かない呼び方は、代入に失敗しうるので前の値も残す
  - 値の分からない変数は書かれたまま残す。`rm -rf $X` の `X` が不明でも止めない
    (コマンド名なら `Ask`)
  - 引数の変数は空白で分割しない。引用符の有無が語に残らず、`git commit -m "$MSG"` の方が
    多いため。`for d in $LIST` と配列の要素は分割し、`IFS` に空白以外を入れた行は、その文字で
    分割した値も足す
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
- コマンドの間を流れるテキストは、行に書かれた範囲で追う (`src/facts/streams.rs`)。`{ … }` /
  `( … )` / loop / `if` / `case` / 関数は 1 つのコマンドとして扱い、中のコマンドの出力を集めて
  外のパイプやファイルに渡し、外から来る stdin を中の全コマンドに渡す。先のコマンドが
  読み切るかどうかは決めない ([`StreamFlow.tla`](../../formal/README.md))
  - コマンドやまとめが stdout をファイルに向けたら、外には渡さない。直後が `|` のときだけは渡す
    (zsh は両方に送る)。`3> log` や `>&1` は stdout を動かさないものとして読む
  - シェルに渡る出力に読めない部分があれば `Ask`。`crontab -` などシェル以外が読む場合は、
    `(crontab -l; echo JOB) | crontab -` を止めないように、最後のコマンドの出力だけで決める
  - パイプの後ろのまとめの中で、stdin をプログラムとして読むコマンドだけを、上流と同じ
    pipeline に足す。自分のスクリプトを持つ `bash check.sh "$l"` は足さない
  - ファイルは、書かれたテキストを全部覚える。行に書かれていない中身は、ほかのスクリプトと同じく
    判定しない
  - 別名は 16 段まで追い、自分自身の中では展開しない。超えたら `Ask`
  - 同じテキストの 2 回目以降の読み取りは 64 KiB の予算から引き、使い切ったら `Ask`
- `$(…)` / `<(…)` / 展開される heredoc 内の `` `…` `` の終わりが読み取れないときは、
  引用符と括弧だけで推定した終わり (それもなければ入力の末尾) までをその中身として
  判定し、後ろのコマンドも判定したうえで、`core.engine.dynamic-eval` が `Ask` を返す。
  bash が受け付けない入力か、読み方をモデル化していない形 (展開を含む heredoc の TAG、
  `((…) )` の中の heredoc など) で、後ろのコマンドを読み違えている恐れがあるため
- bash と zsh、または bash の版によって読み方が変わり、片方でだけコマンドが動く形は、両方を
  読めれば両方を判定し、読めなければ `core.engine.dynamic-eval` が `Ask` を返す。どのシェルで
  動くかは hook に渡らないため。行末の `\` は、残す読み方と捨てる読み方の両方を判定する。
  `Ask` になるのは次の形
  - コマンドの後ろの `(#…)` に続きがある行 (`ls (#); rm -rf /`)。bash ではコメント、zsh では glob
  - 中に演算子がある配列 (`A=(a; …)`)。bash は配列を捨てて次の行から実行する
  - bash 5.3 の `${ …; }` のうち、5.2 までの読み方では終わりの位置が変わるもの
  - リダイレクトの後ろの `[[` (`>f [[ …`)。zsh でだけ条件式になる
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
