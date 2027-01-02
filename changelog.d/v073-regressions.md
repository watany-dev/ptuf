### Security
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
