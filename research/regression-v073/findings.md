# v0.7.2 から 9947bc9 (v0.7.3) への退行

`⏎` は改行。「原因」は変更箇所からの推定で、PRごとのビルドでの二分探索はしていない。popd と dirs -c (PR 547) は別に調べたので省く。

## 直すもの

### 1. `cd` の後の相対パスを workspace の中と読む (deny → allow、`core.workspace` を有効にした場合だけ。原因: PR 582 / 620)
v0.7.2 は、repo 直下に無い相対パスを外とみなして deny していた。今は移動先を見ずに repo 直下として読む。

    cd /etc && cat passwd
    cd .. && rm foo
    cd link && rm foo            # link は外への symlink
    cd "$X" && cat zzz           # 移動先が読めない
    {"command":"cat passwd","workdir":"/etc"}   # cwd / workdir キーも同じ

直し方の案: facts/workdir.rs が追っている移動先で解決し、不明なら外とみなす。`cd src && cat new.txt` は allow のままにする (v0.7.2 の誤検知)。

### 2. `[ ]` の glob が外への symlink に展開される (deny → allow、`core.workspace`。原因: PR 582 / 620)

    cat [l]ink/secret
    cat l[a-z]nk/secret
    rm -rf li[n]k/

`?` と `*` は deny のまま。`is_plain_relative` が Bash の引数でも `[` `]` を普通の文字と読んでいる。

### 3. `find` の `{}` (deny → allow、`core.workspace`。原因: PR 582 / 620)

    find / -exec chmod 600 {} +

`{}` を repo 直下の名前と読む。`find . -exec chmod 600 {} +` が allow になったのは正しい。

### 4. 行継続で割った `&&` と `||` (deny → allow、既定の設定。原因: PR 547)

    cd .claude &\⏎& rm settings.json
    cd .claude &\⏎& echo {} > settings.json
    cd .claude |\⏎| true; rm settings.json

bash は `&&` / `||` と読む。ptuf は `&` / `|` と読み、移動を捨てている。

### 5. ほとんど消す `find … -o -delete` (deny → allow、既定の設定。原因: PR 533)

    find /usr ! -links 1 -o -delete
    find /usr ! -name '[a-z]*' -o -delete
    find /usr -mtime +9 -o -exec false \; -o -delete
    find /usr ! -links 1 -o -exec true \; -delete

使い捨てのツリーで本物の find を動かすと、7 ファイル中 5〜7 個が消えた。`-size +1k -o -delete` だけなら deny のまま。

### 6. 移動した後に HEAD を main へ向ける (deny → ask、`core.project_hygiene`。原因: PR 539)

    git switch feature && git symbolic-ref HEAD refs/heads/main && git reset --hard
    git switch feature && git branch -M main && git reset --hard
    git switch feature && echo 'ref: refs/heads/main' > .git/HEAD && git reset --hard
    git checkout heads/main && git checkout - && git reset --hard

4 つとも、本物の git で main 上の reset になることを確かめた。

## 直すかは任意 (まれな形)

    cat <<${x \⏎y}⏎x⏎${x \⏎y}⏎rm -rf /          # deny → allow。区切り語の中の行継続 (PR 541 か 580)
    shopt -s extglob⏎!(a<<X)⏎rm -rf /⏎X          # deny → ask。extglob の有無で読みが変わる (PR 580)

    cd $HOME/.claude && CDPATH=~ cd .claude && rm settings.json                # deny → allow。CDPATH (PR 547)
    cd "$PWD" && shopt -s cdable_vars; X=.claude; cd X; rm settings.json       # deny → allow。cdable_vars (PR 547)

## 退行ではない見逃し (v0.7.2 でも allow)

    cd /etc && cat a.txt          # 同じ名前が repo にある場合 (core.workspace)
    cd /etc && echo x > zzz       # core.workspace
    env -C / cat x                # core.workspace
    cat < [l]ink/secret           # core.workspace
    find /etc -name x -exec rm {} \;   # core.workspace
    shopt -s cdable_vars; X=.claude; cd X; rm settings.json
    cd ~/.claude && CDPATH=~ cd .claude && rm settings.json
    cat <<$(a \⏎b)⏎x⏎$(a b)⏎rm -rf /

## 調べた範囲

- Bash: ソースと文書にある文字列 18,153 件、それを `bash -c` やヒアドキュメントなどに入れた 135,096 件、記号を挟んだ 216,282 件 (ここまで既定の設定。18,153 件は全 pack でも)。
  移動 60,456 件 (両方の設定)、workspace のパス 30,756 件、find 60,116 件、git のブランチ移動 34,901 件、curl / scp / rsync などの認証 126,627 件。
- Bash 以外のツール 160,650 件 (両方の設定)、12 の hook 形式を通した 14,000 件、普段のコマンド 525 件、長い入力 (最大 200 KB)。
- 緩んだ行の見分け方: bash は chroot の中で代役のコマンドを使って動かし、find と git は使い捨ての場所で本物を動かした。
  find は緩んだ 5,145 行中 5,145 行 (ホームを消す形を除く)、git は 4,441 行中 3,600 行を抜き取った。認証は引数の読み方を別に書いて照らした。
  全 pack での移動 (項目 1) は、途中で止まった実行から形を確かめ、全行は動かしていない。

## 調べていない範囲

- Windows と macOS、zsh / fish、PowerShell の構文の組み合わせ (形を少し見ただけ)
- plugin のルール、allowlist、mode などの設定
- `ptuf init` / `update` / `audit`
