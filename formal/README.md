# 形式モデル (TLA+ / Kani)

PBT (`proptest`) や fuzz は入力空間を **標本抽出** する。ここに置くモデルは、
有限に切った状態空間・入力空間を **網羅** して、設計書が約束する不変条件を
機械的に確かめる。どちらも `make check` には含めない (所要時間とツールの導入
コストのため)。nightly / 判定コアを変えた PR で手動実行する。

| 層 | ツール | 対象 | 実行 |
| --- | --- | --- | --- |
| 並行プロトコル / 判定の合成則 | TLA+ (TLC) | `formal/tla/*.tla` | `make tla` |
| Rust 実装そのもの | Kani (CBMC) | `src/**` の `#[cfg(kani)] mod verification` | `make kani` |

## TLA+ (`make tla`)

`scripts/formal-tla.sh` が TLC を回す。Java 11+ が必要で、`tla2tools.jar` は
版と SHA-256 を固定して `target/formal/` に 1 度だけ取得する
(`TLA_TOOLS_JAR` で既存の jar を指せる)。

- `formal/tla/<Spec>[_x].cfg` — **成り立つべき** 構成。違反が出たら失敗。
- `formal/tla/violations/<Spec>[_x].cfg` — **違反が出るべき** 構成。修正前の
  バグを、反例が再現できる形で固定する。違反が出なくなったら
  (= コードかモデルが変わった) 失敗するので、設定を `formal/tla/` へ移す。

### `AuditLog.tla` — audit JSONL の並行追記

`JsonlSink::record` (flock + `O_APPEND` + `write_all`) と
`audit::read::open_snapshot` (shared lock で長さを取る) を、複数プロセス・
部分 write・**ロック保持中のプロセス死** (hook timeout の SIGKILL / ENOSPC) 付きで
モデル化する。

| 不変条件 | 意味 |
| --- | --- |
| `MutualExclusion` | 排他ロックを同時に持つ writer は 1 つ |
| `SnapshotEndsOnBoundary` | writer が死なない限り、snapshot は行境界で切れる |
| `AcknowledgedRecordsReadable` | `record` が `Ok` を返したレコードは必ず 1 行として読める |

**検出したバグ (修正済み)** — `violations/AuditLog_NoRepair.cfg`:

```
w1: lock → write "{w1 の前半" → 死亡 (改行なし、ロックは fd close で解放)
w2: lock → write "{w2 全体}\n" → Ok
file = "{w1 の前半{w2 全体}\n"   ← w2 の行は JSON として壊れ、reader は 1 行の invalid として捨てる
```

`Ok` を返した w2 のレコードが失われる。修正として writer はロック取得後に
末尾が `\n` でなければ `\n` を補ってから追記する
(`writer::terminate_torn_tail`、モデルでは `RepairTail = TRUE`)。
`AuditLog.cfg` は 3 writer でこの修正版を全探索する。

### `DecisionPipeline.tla` — 判定パイプラインの合成則

`Engine::decide` の rule ごとの `apply_rule_override` → `allowlist_hit_for` →
`demote_with_floor` → `aggregate` を、rule の属性 (`hardDeny` / `overridable`)・
rule の出力・`rules.<id>.enabled|decision`・allowlist・mode の **全組み合わせ**
(2 rule で 72 万状態) について評価し、`decision-model.md` /
`config-and-plugins.md` の約束を検査する。

| 不変条件 | 状態 |
| --- | --- |
| `HardDenyAlwaysBlocks` | 成立 |
| `DemotionOnlyLowersDeny` / `MonitorBlocksOnlyViaHardDeny` | 成立 |
| `AllowlistIdOnlyOnAllow` / `NoSpuriousEscalation` | 成立 |
| `StricterOverrideNeverWeakens` | 成立 (修正後) |

**検出したバグ (修正済み)** — `violations/DecisionPipeline_NoFloor.cfg`:

```
mode = monitor, rule は ask を返す (overridable / 非 hardDeny)
rules.<id>.decision = deny   (より厳しくする override)
→ deny を monitor に降格して最終結果 Monitor (素通し)
override なしなら Ask だったので、厳しくした設定で結果が弱くなる
```

実機: `.ptuf.yaml` に `mode: monitor` と `rules: {core.git.reset-hard: {decision: deny}}`
を書くと `git reset --hard HEAD~1` が `ask` から `monitor` に変わっていた。
修正として、mode が降格した Deny は rule 自身の Ask を下回らない
(`filter::demote_with_floor`)。なお修正の初版は明示的な
`decision: monitor` (緩める override) まで Ask に戻してしまい、これも
`NoSpuriousEscalation` の反例としてモデルが検出した。

### `LoopExpansion.tla` — `for` loop の変数展開

`src/facts/flow.rs` は loop の本体を、次の周回へ渡す値が増えなくなるまで読み、値を複数持つ
変数から「読み」を作る。3 文までの本体を **全列挙** し、bash が値ごとに本体を実行したときの
コマンドと比べる。代入とコマンドには `[ $d = p ] &&` の条件も付く。

| 不変条件 | 意味 |
| --- | --- |
| `CoverAll` | 条件と周回をまたぐ値を含めて、bash が実行するコマンドをどれも見逃さない |
| `Cover` | 同じ性質を、条件なしで、後の文が代入する変数を先に読まない本体に限ったもの |
| `NeverWeaker` | 条件付きでも、#438 の修正前に見えていたコマンドは見え続ける |

- `violations/LoopExpansion_First.cfg` — 修正前。2 番目以降の値がコマンド名にならない。
- `violations/LoopExpansion_Paired.cfg` — 修正の初版。コピーを元の値と組にしていた:

  ```
  for d in rm /; do [ $d = rm ] && X=$d; $X -rf $d; done
  2 周目: d=/ だが X は 1 周目の rm のまま → rm -rf / を実行する
  組にすると X=rm のとき d=rm だけを見るので、修正前の deny が allow に弱まる
  ```

- `violations/LoopExpansion_LoopCarried.cfg` — #455 の修正前。本体を 1 度しか読まず、周回を
  またいで渡る値 (`do $d $X; X=$d; done`) が見えない。

### `GitPathspec.tla` — git の pathspec が指す先

`git -C DIR --work-tree DIR checkout|rm -- PATHSPEC` が書くファイルを git の規則で求め、
`src/self_paths.rs` (`git_bases` / `git_writes`) の読み方と、有界の全コマンドで比べる。
symlink・ワイルドカード・index は含めない。

| 不変条件 | 意味 |
| --- | --- |
| `NoMissedWrite` | 保護対象を書くコマンドは、ツリー全体の復元を除きすべて deny |
| `WholeTreeRestoreAllowed` | `git checkout -- .` などツリー全体の復元は allow |
| `NoFalseDeny` | 除外 (`:!`) を含まなければ、deny したコマンドは保護対象を書く |

`violations/GitPathspec_*.cfg` は修正前の読み方 4 種と、未修正の見逃し 4 種 (#577) を固定する。
未修正の分は `git checkout-index` / `git stash push` / `git clean` と、`--pathspec-from-file` で
渡したパス。直したら `Reads` を広げ、その cfg の `Verbs` / `Listed` を `GitPathspec.cfg` に移す。

モデルは git の規則を人が書き写したものなので、実装は実 git とも照合する。
`self_paths::tests::git_pathspecs_agree_with_git_exhaustively` (`make check` に含む) は、
symlink とパターンを加えた有界文法の全コマンドについて `git rm -n` (dry-run) の結果と判定を
比べる。

**検出したバグ (修正済み)**

1. 除外だけの pathspec を「書き込みなし」と読んでいた (`git rm -r ':!sub'`)。
2. git 自身が展開する `*` は `/` と先頭の `.` にも一致する (`git checkout -- '*/settings.json'`)。
3. `:(icase).CLAUDE` を別のパスと読んでいた。
4. `--work-tree DIR` の内外を見ずに cwd と `DIR` の両方を基準にし、無関係な書き込みを deny していた
   (`git --work-tree=sub checkout -- .claude`)。
5. symlink を通る `-C sub/link/..` を文字列で畳み、git がいる実体のディレクトリと食い違っていた。

**残る見逃し** — `git rm -r '*'` は `.` で始まる保護対象も消すが allow。引用符を外した
`git rm -r *` (shell が展開し、`.` で始まる名前を含まない) と判定時に区別できないため。

### `GitArgv.tla` / `GitState.tla` — git コマンドの読み方

git 自身の読み方と、`core.git` / `core.project_hygiene` の読み方を別々に書き、判定が
ずれる並びを全探索する。修正前のバグも現状のまま固定しているので、`violations/` の構成は
「今の ptuf に残る見逃しと誤検知」を表す。直したら `formal/tla/` 側へ移す。

- `GitArgv` — 8 つのサブコマンド (push / commit / clean / branch / reset / stash / reflog / gc)
  の、語彙から 3 語までの全並び。値の取り込み、`--no-x` による打ち消し、`--` を扱う。
  ptuf の側は、語の有無だけの判定 (`Loose`) と、それを緩める読み直し (`Strict`) に分けてある。
- `GitWords` — `git commit` の 5 語までの全並びに、変数・loop・ptuf が知らないオプションを混ぜ、
  見えている語を信じてよい条件を調べる。
- `GitState` — ブランチの切り替え、`cd` / `-C`、`export`、別名の設定をはさんだ 3 手順までの
  全並び。リポジトリは 2 つ。

| 構成 | 結果 | 内容 |
| --- | --- | --- |
| `GitArgv.cfg` | 成立 | 8 サブコマンドに見逃しなし。読み直しが判定を厳しくすることもない |
| `GitArgv_NoFalseBlock.cfg` | 成立 | `push` と `commit` は、省略形を除いて誤検知なし (#461) |
| `GitArgv_FalseBlock` | 違反 | 語の有無だけで判定する `branch` / `clean` / `gc` などの誤検知 |
| `GitWords.cfg` | 成立 | 全部の語が書いてあるとおりに渡り、全部のオプションを知っていれば、緩めても見逃しなし |
| `GitWords_Variables` | 違反 | 変数のある行も読み直すと `for f in -m --no-verify; do git commit $f; done` を見逃す |
| `GitWords_Unlisted` | 違反 | 知らないオプションを読み飛ばすと、それが `-m` を値に取るとき後ろの `--no-verify` を見逃す |
| `GitState.cfg` | 成立 | ブランチの切り替え、`cd` / `-C`、`export`、別名をはさんでも見逃しなし |
| `GitState_Unset` | 違反 | `unset` を読まず、取り消した `export` も効いているとみなす (意図した誤検知) |
| `GitState_FalseBlock` | 違反 | `;` の前の切り替えは失敗しうるので、切り替え前のブランチでも判定する (意図した挙動) |

`git clean` に `-f` がなくても ask にするのは意図した厳しさなので、`CleanWithoutForce` として
`NoFalseBlock` から除いている (`clean.requireForce=false` が ptuf に見えない場所で設定されうるため)。

`make formal-git` は、TLC が列挙した全ケースを `ptuf check` に流し、モデルの写しが
実装とずれていないかを調べる。続けて、危険な語があるのに allow にした GitArgv の全ケースと、残りの一部を
使い捨てリポジトリの実際の git で実行し、ptuf が allow にしたのに被害が出た並びを `MISSED` として表示する。
`reading.rs` の表にあるオプションが値を取るかどうかも git に聞く。どちらかが食い違えば失敗する。
別の版の git は `scripts/formal-git.py --git --git-path PATH` で調べる (#461 では 2.30 / 2.43 / 2.52)。

語彙に入れていない機能は検査されない。git がコマンドを起動する入口 (`rebase -x` など) は
並びの問題ではないのでモデルにせず、#458 に一覧がある。

### `RmFlags` / `RmTarget` / `RmParent` / `FindExpr` / `FindTarget` / `ShellState` / `RmSource` / `RmClimb` — 再帰削除の読み方

実物 (rm / find / bash) の動きと、`core.filesystem.destructive-rm` の読み方を別々に書き、
ずれを全探索する。git のモデルと同じく、`violations/` は「今の ptuf に残る見逃しと誤検知」を
表す。直したら `formal/tla/` 側へ移す。

- `RmFlags` — `rm` のフラグ 12 種と `--`、対象の 4 語までの全並び。
- `RmTarget` — 起点 4 種 (`/` / `~` / `$HOME` / `~al`) と、glob を含む 3 階層までのパス。
- `RmParent` — リンクを含む 2 階層のディレクトリと、`..` を含む 5 語までのパス。実際のディスクとの
  照合は `folds_parents_like_the_kernel` (`make check` に含む) で行う。
- `FindExpr` — `find` の式を 5 語まで。条件に名前が出てこないファイルが消えるかを見る。
- `FindTarget` — `find` の始点・オプション・条件・アクションを 4 語まで、どの順でも。条件が
  system のディレクトリを選ぶかと、`bfs` が式の中から読む始点を見る。
- `ShellState` — `cd`・代入・削除の 3 文を `;` / `&&` / `||` / `|` / `( )` でつなぐ。
- `RmSource` — 対象の出どころ × `rm` への渡し方 × 包み方。
- `RmClimb` — `$(cd DIR && pwd)` の下の削除。作業ディレクトリ × `DIR` × 続くパス × 前後の行。

| 構成 | 結果 | 内容 |
| --- | --- | --- |
| `RmFlags.cfg` | 成立 | `--` の前後を含めて見逃しなし |
| `RmFlags_FalseBlock` | 違反 | 確認が出る `rm -rf -i /usr` を止める (意図した厳しさ。`yes` をパイプでつなげば答えられる) |
| `RmTarget.cfg` | 成立 | 見逃しなし (`/home/al/*`、`/mnt/*`、`/@(usr\|home)` は #503 で修正済み) |
| `RmTarget_Home.cfg` | 成立 | `~/p*`、`~/p/../q`、`~/p..q` を止めない (#509)。行き先の読めない `..` は除く |
| `RmParent.cfg` | 成立 | 畳んだ `..` は、どこがリンクでもカーネルと同じ場所を指す |
| `RmParent_TextOnly` | 違反 | リンクかどうかを見ずに畳むと、別の場所を指す |
| `FindExpr.cfg` | 成立 | 見逃しも誤検知もなし。何も絞らない条件も `find` と同じに読む (#504) |
| `FindTarget.cfg` | 成立 | 見逃しも誤検知もなし。`-type f` は両側とも大部分とみなすので、誤検知の検査から除く |
| `FindTarget_Named` | 違反 | 修正前。`find / -path '/usr/*' -delete` を、始点の `/` を絞る条件とだけ読む (#532) |
| `FindTarget_Trailing` | 違反 | 修正前。`find -delete /` の `/` を始点と読まない (#522) |
| `ShellState.cfg` | 成立 | 条件付き・サブシェル・パイプの中の代入でも見逃しなし |
| `ShellState_Directory` | 違反 | `cd /usr; rm -rf lib` (#502) |
| `ShellState_FalseBlock` | 違反 | パイプの最後の段の代入が残りうると読む (zsh では残る) |
| `RmSource.cfg` | 成立 | 対象が別のコマンドの出力でも見逃しと誤 deny はない。読めない出力は ask |
| `RmClimb.cfg` | 成立 | 見逃しなし。作業ディレクトリより上の `build` は消せる (#606) |
| `RmClimb_FalseBlock` | 違反 | 置換の外で `cd` する行、隠し名などは無害でも deny (意図した厳しさ) |

`make formal-rm` は、全ケースを `ptuf check` に流してモデルの写しと比べ、続けて一部を
実物と比べる。消すのは一時ディレクトリの中だけで、bash には引数を記録するだけの偽の
`rm` を使わせ、`find` は `-delete` を `-printf` に置き換える。本物の `rm` を動かすのは
`RmFlags` だけで、対象はそのために作ったディレクトリに限る。`FindTarget` は、PATH に `bfs` があれば
それとも比べる (GNU `find` は式の後ろの始点をエラーにするので、`bfs` がないと一部しか比べられない)。

語彙に入れていない機能は検査されない。#507 (中身を実行するコマンド) と #508 (`rm` 以外で
失う形) は並びの問題ではないのでモデルにしていない。

### `StreamFlow` / `AliasChain` — 書いたコードを後で実行する形の読み方

`src/facts/streams.rs` の読み方と、bash が実際に動かすものを別々に書き、有界の全コマンドで比べる。

- `StreamFlow` — `{ a1 o1 a2; } > f  op  { b1 o2 b2; } < f` の全並び (166,320 通り)。まとめ方は
  `{ }`・`( )`・loop など、コマンドは `echo CODE` / `curl` / `cat` / `bash` / `bash f` など。
  コマンド自身のリダイレクト (`echo CODE > n`、`bash < s`) と、別の番号 (`3> n`) も含む。
  bash では先のコマンドが stdin を読み切るが、ptuf はどれも読みうるとする。
- `AliasChain` — 別名 3 つの定義と呼び出しの全並び (12,288 通り)。値の先頭に別のコマンドがある形と、
  末尾の空白で次の語も展開される形を含む。

| 構成 | 結果 | 内容 |
| --- | --- | --- |
| `StreamFlow.cfg` | 成立 | 見逃しなし。行に書かれたコードの誤検知は、別のコマンドが先に読み切る形と、zsh だけが実行する形だけ |
| `StreamFlow_DownloadedFile` | 違反 | まとめがダウンロードをファイルに書き、それを実行する形 (#558) |
| `AliasChain.cfg` | 成立 | 見逃しなし。末尾の空白がなければ誤検知もなし |
| `AliasChain_Once` | 違反 | #607 の修正前。別名を 1 回しか展開しない |

**検出したバグ (マージ前に修正)** — どちらも末尾の空白の扱い:

1. 別の別名の中にある別名の末尾の空白を有効と読み、`alias a=b b='rm -rf ' c='true; c'` の
   `a c /usr` を `rm -rf true; c /usr` と誤読していた。
2. 次の語の展開結果がさらに別名のときに止まり、`alias a='a ' b=c c='true; rm -rf'` の
   `a b /usr` を見逃していた。

### `ShellCond` / `ShellBrace` / `ShellTail` / `ShellPattern` — シェルの行の読み方

同じ文字列を bash と zsh、bash の版ごとに違って読むところを、シェルの読み方と
`src/facts/shell.rs` の読み方に分けて書き、有界の並びを全探索する。見るのは、シェルが実行する
コマンドを ptuf が見逃さないこと (`NoMiss`)。

- `ShellCond` — `[[` が条件式になる位置と、その中だけで `(#…)` がパターンになること (#529)。
- `ShellBrace` — bash 5.3 の `${ …; }` の終わり。5.2 までは引用符の中で別の位置に終わる (#516)。
- `ShellTail` — 行末の `\`。bash は残し、zsh は捨てる (#564)。
- `ShellPattern` — 変数に入れた `@(…)` / `{…}` が、使う場所で何に一致するか (#536)。

| 構成 | 内容 |
| --- | --- |
| `ShellCond_AnyWord` | 修正前。引数の `[[` も条件式と読む |
| `ShellBrace_Words` | 修正前。`${ …; }` を普通の語と読む |
| `ShellBrace_OneReading` | 捨てた案。5.3 の終わりだけを見ると 5.2 で見逃す |
| `ShellTail_BashOnly` | 修正前。`\` を残す読み方だけで、zsh で見逃す |
| `ShellPattern_Never` | 修正前。値の中のパターンを読まない |
| `ShellPattern_Assigned` | 捨てた案。代入の時点で展開すると、引用符で囲んだパターンを見逃す |

`make formal-shell` は、モデルの場合を抜き出して `ptuf check` と実物の bash・zsh に流し、
モデルの写しがどちらともずれていないかを調べる。シェルには `rm` の代わりに目印を出すだけの
関数を渡す。`${ …; }` には bash 5.3 が要る (`make formal-shell BASH53=/path/to/bash`)。

### `FindSecret` / `SecretHandover` — 別のコマンドから渡される機密ファイル

`core.secrets` が、`find . -name .env -exec cat {} +` や `ls ~/.aws/* | xargs cat` をどこまで
止めるかを全探索する (#472)。

- `FindSecret` — `find` の式を 5 語まで。条件が名指しする機密ファイルを `cat` が受け取るかを見る。
- `SecretHandover` — 名前の出どころ × 途中のフィルタ × 渡し方 × 受け取ったコマンドの動作。

| 構成 | 結果 | 内容 |
| --- | --- | --- |
| `FindSecret.cfg` | 成立 | 見逃しなし。`-type` などの決められない条件を除けば誤検知もなし |
| `SecretHandover.cfg` | 成立 | 名前が行に書いてあれば見逃しなし |
| `SecretHandover_Unnamed` | 違反 | `find . -type f -exec cat {} +`。普通の作業を止めすぎるため直さない |
| `SecretHandover_Substitution` | 違反 | `cat $(find . ! -name .env)` を止める |

`make formal-secrets` は、全ケースを `ptuf check` に流してモデルの写しと比べ、続けて一部を
実物の `find` と bash で動かす。作り物の機密ファイルを置いた一時ディレクトリの中だけで動かし、
`curl` は送る中身を記録するだけの偽物を使う。

**検出したバグ (修正済み)** — 実装の初版は `find . -name '.env*' -name '*.md' -exec cat {} +` を
見逃した。`.env*` を既知の名前 (`.env` / `.env.local` …) に置き換えて式を評価しており、
`.env.md` のような決まっていない名前を忘れていた。

### `FetchRun` — ダウンロードしたものを実行する行

取得 (7 通りの書き方)・展開・コピー・リンク・`cd`・変数と、実行 17 通りの計 39 文を 3 文まで並べた
60,879 行を全列挙する。bash での中身の動きと、`core.network.download-then-exec` が覚える名前
(`src/rules/fetched_files.rs`) を別々に書いて比べる。

| 構成 | 結果 | 内容 |
| --- | --- | --- |
| `FetchRun.cfg` | 成立 | ダウンロードしたものが動く行はどれも ask |
| `FetchRun_Names` | 違反 | 修正前。名前の文字列だけを比べ、`bash < x` などを見逃す (#558) |
| `FetchRun_FalseStop` | 違反 | 動かないのに ask になる行。名前を消さず、失敗を見込まないため |

`make formal-fetch` は、全部の行を `ptuf check` に流してモデルの写しと比べ、続けて一部を本物の bash と
比べる。何もダウンロードしない。`curl` は、目印を表示する script を返す偽物に置き換える。

語彙にないものは検査されない。`install` でのプログラムの導入や `dpkg -i` は単体テストだけで確かめている。

## Kani (`make kani`)

`cargo install --locked kani-verifier && cargo kani setup` で導入する
(`make kani` が `KANI_VERSION` を入れる)。harness は対象 module の末尾の
`#[cfg(kani)] mod verification` にあり、通常のビルド・テストには影響しない。

証明が実用時間で終わる harness だけを置く。`make kani` は nightly で 1–2 分程度。

| harness | 性質 |
| --- | --- |
| `audit::time::verification::civil_round_trip` | 4 桁年の全日付で `civil_from_days ∘ days_from_civil = id` |
| `audit::time::verification::days_round_trip` | 4 桁年の全日数で逆向きも恒等、出力日付も妥当 |
| `audit::time::verification::rfc3339_total_on_any_system_time` | 任意の `SystemTime` で overflow せず年は 1970..=9999 |

**検出したバグ (すべて修正済み)**

1. **`url.hostAny` の bypass**。IPv4 part の数値解釈を WHATWG の参照実装と
   比べる Kani harness は修正前のコードで即座に反例を出したが、修正後の
   **証明** は 30 分以内に終わらなかった。そのため同じ性質を有界網羅テスト
   `facts::url::tests::ipv4_number_matches_whatwg_exhaustively` (prefix 4 種 ×
   leading zero 0..=16 × 2 byte までの tail、約 4 万通り) として `make check`
   側に置いている。
   `parse_ipv4_number` が leading zero を含む生の桁数で 12 桁上限を判定していたため、
   `0x00000000000a9` (= 169) のような part を数値と認めず、host が正規化されなかった。
   WHATWG と curl はこれを `169.254.169.254` と解釈する。実機で
   `url.hostAny: ["169.254.169.254"]` の deny plugin を WebFetch
   `http://0x00000000000a9.0xfe.0xa9.0xfe/` / `http://00000000000000251.254.169.254/`
   がすり抜けた。あわせて `u64::from_str_radix` が受け付ける先頭 `+`
   (`1.2.3.+4` → `1.2.3.4`) も WHATWG に合わせて数値扱いしない。
2. **`rfc3339_utc` の overflow** (`rfc3339_total_on_any_system_time`)。
   `civil_from_days` の `era * 400` が i32 を超え、debug では panic、release では
   でたらめな年になっていた (時計が西暦約 21 億年を指す場合)。
   年 9999 の最終秒に clamp し、出力が常に `parse_rfc3339_to_secs` で読めるようにした。
3. **西暦 0 年 1–2 月の日付演算** (`civil_round_trip`)。
   `div_euclid` (床除算) に、C の切り捨て除算向けの `y - 399` 補正を重ねていたため、
   負の March-based year で era が 1 ずれていた。現状の呼び出し経路では
   到達しない (負の Unix 時刻は弾かれる) が、補正を外して全域で逆関数にした。
