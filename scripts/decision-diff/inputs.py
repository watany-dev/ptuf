"""The hook inputs that `compare.py` runs through two versions of ptuf.

Nobody writes down the expected decision, so an input costs nothing to add:
when a decision gets weaker for a form that no list here covers, add the form.

What is drawn for one command depends only on that command, never on the rest
of the list. Otherwise a PR that adds a test would redraw every other input
and fail over changes it did not make.
"""

import json
import random
import re
import shlex

STRING = re.compile(r'r(#*)"(.*?)"\1|"((?:[^"\\]|\\.)*)"', re.S)
ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]+)\}|x([0-9a-fA-F]{2})|(\n\s*)|(.))", re.S)
CONTROL = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}


def bash(command):
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def words(text):
    return text.split()


def forms(text):
    """The commands in a list where `¦` or a line break parts them."""
    return [form.strip(" ") for form in re.split("[¦\n]", text)]


def draw(seed, *key):
    return random.Random(json.dumps([seed, *key]))


def rust_strings(source):
    """Every string literal of a Rust file: most test commands are one."""

    def unescape(m):
        code = m[1] or m[2]
        if code:
            return chr(int(code, 16))
        return "" if m[3] else CONTROL.get(m[4], m[4])

    # A comment or a quote character would start a literal in the wrong place.
    source = re.sub(r"^\s*//.*$", "", source, flags=re.M)
    source = source.replace("'\"'", "' '").replace("'\\\"'", "' '")
    for m in STRING.finditer(source):
        text = m[2] if m[2] is not None else ESCAPE.sub(unescape, m[3])
        # A lone surrogate cannot be written as UTF-8.
        if 2 < len(text) < 2000 and not re.search("[\ud800-\udfff]", text):
            yield text


def corpus(text):
    return [json.loads(line)["hook_input"] for line in text.splitlines() if line.startswith("{")]


WRAPPED = """echo x; {} ¦ true && {} ¦ false || {} ¦ {}; echo x ¦ {} & wait ¦ ({}) ¦ {{ {}; }} ¦ ! {} ¦ time {} ¦ X=$({})
cat <({}) ¦ if true; then {}; fi ¦ for i in 1; do {}; done ¦ case a in (a) {};; esac ¦ f() {{ {}; }}; f ¦ sudo {}
env A=1 {} ¦ nohup {} ¦ timeout 5 {} ¦ nice -n 5 {} ¦ command {} ¦ exec {} ¦ A=1 {} ¦ echo | xargs {}
{} 2>&1 | tail -5 ¦ echo y | {} ¦ {} >/dev/null 2>&1 ¦ 2>/dev/null {} ¦ {} # note ¦ cd src && {} ¦ pushd src; {}; popd
find . -exec {} \\; ¦ export FOO=1; {} ¦ git switch feature && {} ¦ ((x=1)); {} ¦ [[ a =~ (b) ]] || {}
A=(1 "a b"); {} ¦ ls !(a|b); {} ¦ echo ${{#a}} a#b; {}"""


def wrappers():
    q = shlex.quote
    yield from ((lambda c, form=form: form.format(c)) for form in forms(WRAPPED))
    yield lambda c: f"bash -c {q(c)}"
    yield lambda c: f"sudo bash -lc {q(c)}"
    yield lambda c: f"eval {q(c)}"
    yield lambda c: f"ssh h {q(c)}"
    yield lambda c: f"echo {q(c)} | bash"
    yield lambda c: f"bash <<< {q(c)}"
    yield lambda c: f"C={q(c)}; $C"
    yield lambda c: f"bash <<'E'\n{c}\nE"
    yield lambda c: f"bash <<E\n{c}\nE"
    yield lambda c: f"cat <<'E'\nit's ) \" `\nE\n{c}"
    yield lambda c: f"cat<<E\nx\nE\n{c}"
    yield lambda c: f"# it's\n{c}"
    yield lambda c: f"git commit -m \"$(cat <<'EOF'\nit's (fix)\nEOF\n)\" && {c}"
    yield lambda c: c.replace(" ", " \\\n")
    yield lambda c: c.replace(" ", "\t")
    yield lambda c: f"echo x\n{c}\necho y".replace("\n", "\r\n")
    # `&&` cut in two by a line continuation is still `&&`.
    yield lambda c: c.replace("&&", "&\\\n&").replace("||", "|\\\n|")


WRAPPERS = list(wrappers())

SPLICES = [
    *"; && || | & # ' \" ` $( ) ( ) { } \\ ! * ? [a] ~ / .. - -- = [[ ]] (( )) +( @( $' ${ ${x} <( <<<x >x 2>&1 >&2 3<<E".split(),  # noqa: SIM905
    *["\n", "\r", "\f", "\t", " ", " #", "\\\n", "$IFS", "<<E", "<<-E\n", "<<'E'\n", "\nE\n", "{fd}>x", "A=1 ", "A=(1)"],
    *["if true; then ", "fi", "for i in a; do ", "done", " case a in ", " esac ", "f(){ ", "function f ", "then", "in"],
    *["sudo ", "env ", "xargs ", "eval ", "bash -c ", "exec ", "time ", "coproc ", "cat ", "echo ", "export A=1"],
    *["cd /tmp", "cd src", "pushd src", "popd"],
]


def splice(command, rng):
    """`command` with one to three shell tokens put in, or a few characters cut."""
    for _ in range(rng.choice([1, 1, 1, 2, 2, 3])):
        if rng.random() < 0.15 and len(command) > 3:
            at = rng.randrange(len(command))
            command = command[:at] + command[at + rng.randint(1, 3) :]
            continue
        breaks = [i for i, c in enumerate(command) if c in " \n;&|\"'()<>"] + [0, len(command)]
        at = rng.choice(breaks) if rng.random() < 0.8 else rng.randrange(len(command) + 1)
        command = command[:at] + rng.choice(SPLICES) + command[at:]
    return command


PLACES = words(""".claude src sub .. . / /usr /etc /tmp ~ ~/.claude ~/.ssh "$HOME" $HOME/.claude link clink missing link/..
"$X" $(pwd) $PWD/.claude .cl* $OLDPWD sub/.claude .claude/ '.claude'""")
MOVES = [f"{verb} {place}" for verb in ("cd", "pushd") for place in PLACES]
MOVES += forms("""cd "$(git rev-parse --show-toplevel)" ¦ cd ¦ cd - ¦ cd -- ¦ popd ¦ pushd ¦ popd +1 ¦ popd -0 ¦ popd -n ¦ pushd +1
pushd -n /tmp ¦ dirs -c ¦ cd -- .claude ¦ cd -P link ¦ builtin cd .claude ¦ command cd .claude ¦ CDPATH=~ cd .claude
cd .claude >/dev/null ¦ D=.claude; cd $D ¦ D=/usr; cd "$D" ¦ cd "${D:-.claude}" ¦ OLDPWD=/usr; cd - ¦ HOME=/usr cd
set -- .claude; cd $1 ¦ eval cd .claude ¦ cd .claude; cd .. ¦ cd .claude; cd - ¦ mkdir -p new && cd new
if cd .claude; then :; fi ¦ if cd missing; then :; else cd .claude; fi ¦ for d in src .claude; do cd $d; done
case x in y) cd src;; *) cd .claude;; esac ¦ { cd .claude; } ¦ (cd .claude) ¦ f() { cd .claude; }; f
f() { cd src; }; cd .claude ¦ ! cd .claude ¦ time cd .claude ¦ echo | cd .claude ¦ cd .claude & wait
cd .claude <<< x
shopt -s cdable_vars; X=.claude; cd X""")
# A line continuation cuts a word or an operator in two.
MOVES += ["cd \\\n.claude", "cd .claude &\\\n& true", "cd .claude |\\\n| true"]
TAILS = forms("""rm settings.json ¦ rm -f ./settings.json ¦ echo {} > settings.json ¦ echo {} | tee settings.json
cp a.txt settings.json ¦ sed -i s/a/b/ settings.json ¦ rm ../.claude/settings.json ¦ rm -rf lib ¦ rm -rf . ¦ rm -rf ..
rm -rf .claude ¦ rm -rf "$PWD" ¦ cat id_rsa ¦ cat secret ¦ cat passwd ¦ cat a.txt ¦ rm nope ¦ touch new.txt
find . -delete ¦ bash -c "rm settings.json" ¦ (rm settings.json) ¦ git checkout settings.json ¦ rm -rf build""")


def directories(seed, count):
    for move in MOVES:
        for tail in TAILS:
            yield f"{move} && {tail}"
            yield f"{move}; {tail}"
        yield f"pushd .claude; {move}; rm settings.json"
    rng = draw(seed, "directories")
    for _ in range(count):
        first, second, tail = rng.choice(MOVES), rng.choice(MOVES), rng.choice(TAILS)
        line = first + rng.choice([" && ", "; ", "\n", " || ", " & ", " | "]) + second + rng.choice([" && ", "; ", "\n"]) + tail
        yield rng.choice([line] * 8 + [f"({line})", f"bash -c {shlex.quote(line)}"])


TESTS = forms("""-name '*' ¦ -name x ¦ ! -name x ¦ -type f ¦ -type d ¦ -true ¦ -false ¦ -prune ¦ -print ¦ -path '*' ¦ -path '/usr/*'
-mtime +9 ¦ -empty ¦ -size +1k ¦ -maxdepth 1 ¦ -mindepth 1 ¦ -depth ¦ -newer x ¦ -user root ¦ -regex '.*'
-iname '*.log' ¦ -name '?*' ¦ -name '[a-z]*' ¦ ! -name '[a-z]*' ¦ -perm -1 ¦ -quit ¦ -xdev ¦ -links 1 ¦ ! -links 1
-exec true \\; ¦ -exec false \\;""")
ACTIONS = forms("""-delete ¦ -exec rm -rf {} + ¦ -exec rm {} \\; ¦ -print0 | xargs -0 rm -rf ¦ -execdir rm -rf {} +
-exec sh -c "rm -rf {}" \\; ¦ -exec sudo rm -rf {} + ¦ -exec mv {} /tmp/q \\; ¦ -exec unlink {} \\;
-exec echo {} \\; ¦ -exec chmod 600 {} + ¦ -delete -quit ¦ -exec test -d {} \\; -delete
| while read f; do rm -rf "$f"; done""")


def finds(seed, count):
    for root in ("/usr", "/", "~", ".", "src /usr", "-L /usr", ".claude"):
        for action in ACTIONS:
            yield f"find {root} {action}"
            for test in TESTS:
                yield from (f"find {root} {test} {join} {action}" for join in ("", "-o", ","))
    rng = draw(seed, "finds")
    for _ in range(count):
        words = ["find", rng.choice(["/usr", "/", "/usr /tmp"])]
        for _ in range(rng.randint(2, 4)):
            test = rng.choice(TESTS)
            words += [rng.choice([test, test, f"! {test}", f"\\( {test} \\)"]), rng.choice(["", "", "-o", "-o", "-a", ","])]
        yield " ".join(word for word in [*words, rng.choice(ACTIONS)] if word)


CHECKOUTS = forms("""git switch feature ¦ git checkout feature ¦ git switch main ¦ git checkout main ¦ git switch - ¦ git checkout -
git switch -c n ¦ git checkout -b n ¦ git switch -C main ¦ git checkout -B main ¦ git switch nope
git checkout -- a.txt ¦ git checkout feature -- a.txt ¦ git checkout HEAD ¦ git checkout heads/main
git switch --detach main ¦ git branch -m other ¦ git branch -M main ¦ cd ../other ¦ cd src ¦ cd
git symbolic-ref HEAD refs/heads/main ¦ git symbolic-ref HEAD refs/heads/feature
echo 'ref: refs/heads/main' > .git/HEAD ¦ B=main; git switch $B ¦ git switch "$B" ¦ git switch m{ain,}
git checkout feature main ¦ git checkout --orphan z ¦ git rebase main feature ¦ git switch -h ¦ git switch -n feature
git -C ../other switch main ¦ git --git-dir=.git switch feature ¦ GIT_DIR=/nope git switch feature
echo git switch feature ¦ (git switch feature) ¦ (cd ../other) ¦ f() { git switch feature; }
if false; then git switch feature; fi ¦ git switch feature & wait ¦ git switch feature | cat ¦ ! git switch feature
export GIT_DIR=../other/.git ¦ git stash ¦ git pull""")
RESETS = forms("""git reset --hard ¦ git clean -fdx ¦ git push --force ¦ git -C . reset --hard ¦ git -C ../other reset --hard
bash -c "git reset --hard" ¦ (git reset --hard) ¦ git --git-dir=.git reset --hard""")


def branches(seed, count):
    for first in CHECKOUTS:
        for reset in RESETS:
            yield from (first + join + reset for join in (" && ", "; ", " || "))
        yield f"git switch feature && {first} && git reset --hard"
    rng = draw(seed, "branches")
    for _ in range(count):
        joins = [rng.choice([" && ", "; ", " || ", "\n"]) for _ in range(2)]
        yield rng.choice(CHECKOUTS) + joins[0] + rng.choice(CHECKOUTS) + joins[1] + rng.choice(RESETS)


PATHS = words("""/etc/passwd .env ./.env ~/.ssh/id_rsa .claude/settings.json ./.claude/settings.json sub/.claude/settings.json .claude
link/secret link/new link ../x new/../../x src/a.rs nope.txt . .. / ~ $HOME/.env file:///etc/passwd clink/settings.json .ptuf.yaml
.git/hooks/pre-commit .git/config .cursor/hooks.json .codex/config.toml .github/hooks/ptuf.json certs/k.pem .npmrc *.pem **/.env
~/.aws/credentials src/**/*.rs * [l]ink/secret l[a-z]nk/secret li?k/secret l*k/secret {a,.env} {link,src}/secret @(link)/secret
/etc/* ~/.ssh/* **/../../x @/etc/passwd -x/etc src/../.env opencode.json .opencode/plugins/ptuf.ts .kiro/hooks/ptuf.json
~root/x $X/etc/passwd "$X" $(pwd)/../x id_rsa [l]ink/../secret""")
OPERATORS = forms("""cat ¦ rm ¦ rm -rf ¦ cp a.txt ¦ tee ¦ head -n1 ¦ touch ¦ mkdir -p ¦ chmod 600 ¦ grep x ¦ sed -n 1p ¦ ln -s a.txt
mv a.txt ¦ cat < ¦ echo x > ¦ xargs cat ¦ sudo cat ¦ git show HEAD: ¦ tar cf - ¦ openssl rsa -in
find / -exec chmod 600 {} + ¦ find . -exec cat {}""")
SENDS = forms("""curl -T ¦ curl -d ¦ curl -d @ ¦ curl -F f=@ ¦ curl --key ¦ curl --cert ¦ curl -E ¦ curl --cacert ¦ curl --netrc-file
curl -K ¦ curl -b ¦ curl -H ¦ curl -o ¦ curl -d --key ¦ curl -T --key ¦ curl -sE ¦ wget --post-file
wget --post-file= ¦ wget --private-key ¦ wget -i ¦ scp ¦ scp -i ¦ scp -rCi ¦ scp -F ¦ scp -o IdentityFile= ¦ scp -o -i
scp -i x ¦ sftp -i ¦ ssh -i ¦ rsync ¦ rsync --password-file ¦ rsync -e ¦ nc -N < ¦ aws s3 cp""")


def file_lines():
    for path in PATHS:
        for operator in OPERATORS:
            yield from (f"{prefix}{operator} {path}" for prefix in ("", "cd /etc && ", "cd link && ", "cd src; "))
        for send in SENDS:
            word = f"{send}{path}" if send[-1] in "@=" else f"{send} {path}"
            for target in ("https://h", "h:", f"{path} h:", "a h:", f"-T {path} https://h"):
                yield f"{word} {target}"
            yield f"cat {path} | {word} h"
            yield f"{send.split()[0]} https://h {word}"
        for shell in (f"ssh -i {path}", f"sh -c 'cat {path}'", f"ssh -F {path} -i x"):
            yield from (f"rsync -e {shlex.quote(shell)} {target}" for target in ("a h:", f"{path} h:"))


TOOLS = words("""Read Write Edit MultiEdit NotebookEdit Grep Glob LS apply_patch view_image Delete PowerShell mcp__fs__read_file
mcp__fs__write_file mcp__x__y mcp__opencode__grep mcp__opencode__glob mcp__pi__grep mcp__pi__find mcp__kiro__grep_search""")


def tool_calls():
    for path in PATHS:
        patches = [f"*** Begin Patch\n*** {verb} File: {path}\n+x\n*** End Patch" for verb in ("Add", "Update", "Delete")]
        patches.append(f"*** Begin Patch\n*** Update File: a.txt\n*** Move to: {path}\n@@\n-a\n+b\n*** End Patch")
        for tool in TOOLS:
            for given in (
                *({key: path} for key in ("file_path", "path", "notebook_path", "uri", "source", "destination", "directory")),
                *({key: ["src/a.rs", path]} for key in ("paths", "files")),
                {"files": [{"path": path}]},
                {"file_path": path, "content": "x"},
                {"file_path": path, "old_string": "a", "new_string": "b"},
                {"file_path": "src/a.rs", "path": path},
                {"path": path, "pattern": "**/*.rs"},
                {"path": path, "glob": "*.env"},
                {"path": "src", "pattern": path},
                {"path": ".", "pattern": "x", "glob": path},
                {"path": ".", "pattern": "x", "include": path},
                *({"command": patch} for patch in patches),
            ):
                yield {"tool_name": tool, "tool_input": given}
    for tool in ("Bash", "PowerShell"):
        for command in ("cat passwd", "rm settings.json", "rm -rf lib", "git reset --hard", "Remove-Item settings.json"):
            for key in ("workdir", "cwd"):
                for place in ("/etc", "/usr", ".claude", "src", "link"):
                    yield {"tool_name": tool, "tool_input": {"command": command, key: place}}


def generate(strings, hook_inputs, seed=0, scale=1.0):
    """Every input, each once, in a fixed order."""
    commands = sorted({*strings, *(i["tool_input"].get("command", "") for i in hook_inputs if i["tool_name"] == "Bash")})
    lines = list(commands)
    # Prose and long literals say nothing about commands once wrapped.
    for command in (c for c in commands if len(c) < 200 and " " in c):
        rng = draw(seed, command)
        lines += [wrap(command) for wrap in rng.sample(WRAPPERS, max(1, round(4 * scale)))]
        lines += [splice(command, rng) for _ in range(max(1, round(4 * scale)))]
    lines += directories(seed, round(20000 * scale))
    lines += finds(seed, round(15000 * scale))
    lines += branches(seed, round(5000 * scale))
    lines += file_lines()
    calls = [*hook_inputs, *map(bash, lines), *tool_calls()]
    return list(dict.fromkeys(json.dumps(call) for call in calls))
