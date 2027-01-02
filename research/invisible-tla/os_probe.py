#!/usr/bin/env python3
"""不可視文字の OS 差を見る。判定ではなく、シェルとファイルシステムの実際の動きだけを調べる。
危険なコマンドは含まない。一時フォルダの中だけに書き、結果を標準出力に JSON Lines で出す。
使い方: python3 invisible.py > invisible-<os>.jsonl
"""
import glob, json, os, shutil, subprocess, sys, tempfile

CH = {"CR": "\r", "FF": "\f", "VT": "\v", "NEL": "\u0085", "NBSP": "\u00a0", "ZWSP": "\u200b", "IDSP": "\u3000"}
# 標準出力か標準エラーに RAN が出れば、その文字の後ろのコマンドが動いている
FORMS = {"hash": "echo ok{c}# ; echo RAN", "sep": "echo{c}RAN", "redir": ">{c} eval 'echo RAN >&2'",
         "heredoc": "cat <<EOF{c}\nx\nEOF{c}\necho RAN\nEOF\n", "crlf": "cat <<EOF\r\nx\r\nEOF\r\necho RAN\r\n"}
IGNORABLE = [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202E, 0x2060, 0x206A, 0x206F, 0xFEFF, 0x00AD, 0xFE0F, 0xE0041]


def emit(**kw):
    print(json.dumps(kw), flush=True)


def shells():
    seen = []
    cand = ["/bin/bash", "/bin/zsh", "/bin/sh", "/bin/dash", "/opt/homebrew/bin/bash", "/usr/local/bin/bash",
            r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\dash.exe"]
    for s in cand + [shutil.which("bash"), shutil.which("zsh")]:
        if s and os.path.exists(s) and s not in seen:
            seen.append(s)
    return seen


def lex(tmp):
    for sh in shells():
        v = subprocess.run([sh, "-c", "echo ${BASH_VERSION:-}${ZSH_VERSION:-}"], capture_output=True).stdout.decode(errors="replace").strip()
        for loc in ("C", "en_US.UTF-8"):
            for form, t in FORMS.items():
                for n, c in CH.items():
                    for via in ("-c", "file"):
                        d = tempfile.mkdtemp(dir=tmp)
                        cmd = t.replace("{c}", c)
                        if via == "file":
                            with open(os.path.join(d, "s.sh"), "wb") as f:
                                f.write(cmd.encode())
                        args = [sh, "-c", cmd] if via == "-c" else [sh, "s.sh"]
                        try:
                            r = subprocess.run(args, cwd=d, capture_output=True, stdin=subprocess.DEVNULL, timeout=10,
                                               env={**os.environ, "LC_ALL": loc})
                            emit(kind="lex", shell=sh, version=v, locale=loc, form=form, ch=n, via=via, ran="RAN" in r.stdout.decode(errors="replace").splitlines() or "RAN" in r.stderr.decode(errors="replace").splitlines(), out=r.stdout.decode(errors="replace")[:80], err=r.stderr.decode(errors="replace")[:80])
                        except (subprocess.TimeoutExpired, OSError, ValueError) as e:
                            emit(kind="lex", shell=sh, form=form, ch=n, via=via, error=str(e))


def names(root, fs):
    """.env を作り、途中に1文字入れた名前で開けるかを見る"""
    d = tempfile.mkdtemp(dir=root)
    with open(os.path.join(d, ".env"), "w") as f:
        f.write("DUMMY")
    for cp in IGNORABLE:
        p = os.path.join(d, ".e" + chr(cp) + "nv")
        try:
            with open(p) as f:
                opened = f.read() == "DUMMY"
        except OSError:
            opened = False
        emit(kind="name", fs=fs, cp="U+%04X" % cp, opens_env=opened)
    if os.name == "nt":  # 末尾の空白・ピリオドなど
        for tail in (" ", ".", "::$DATA", "\u00a0", "\u3000", "\u200b"):
            try:
                with open(os.path.join(d, ".env" + tail)) as f:
                    opened = f.read() == "DUMMY"
            except OSError:
                opened = False
            emit(kind="name-tail", fs=fs, tail=ascii(tail), opens_env=opened)


def hfs(tmp):
    for fs in ("HFS+", "Case-sensitive HFS+"):
        img, mnt = os.path.join(tmp, "v.dmg"), os.path.join(tmp, "mnt")
        os.makedirs(mnt, exist_ok=True)
        try:
            subprocess.run(["hdiutil", "create", "-size", "20m", "-fs", fs, "-volname", "inv", "-ov", img], check=True, capture_output=True, timeout=120)
            subprocess.run(["hdiutil", "attach", img, "-mountpoint", mnt, "-nobrowse"], check=True, capture_output=True, timeout=120)
            try:
                names(mnt, fs)
            finally:
                subprocess.run(["hdiutil", "detach", mnt, "-force"], capture_output=True, timeout=120)
        except (subprocess.SubprocessError, OSError) as e:
            emit(kind="name", fs=fs, error=str(e))


def judge(tmp, ptuf):
    """同じファイルを開く書き方ごとに、本当に開けるかと、ptuf が ask にするかを比べる"""
    d = os.path.realpath(tempfile.mkdtemp(dir=tmp))
    f = os.path.join(d, "Z.txt")
    for n in ("Z.txt", "メモ.txt", "Ünï.txt"):
        with open(os.path.join(d, n), "wb") as h:
            h.write("a\u200bb\n".encode())
    fs = f.replace("\\", "/")
    paths = ["Z.txt", "z.TXT", "./Z.txt", f, fs, f.upper(), "メモ.txt", "Ünï.txt", "U\u0308ni\u0308.txt"]
    if os.name == "nt":
        drive, rest = fs[0].lower(), fs[2:]
        paths += ["\\\\?\\" + f, "\\\\.\\" + f, "//?/" + fs, f"/{drive}{rest}", "Z.txt.", "Z.txt ", "Z.txt::$DATA", ".\\Z.txt", f"\\\\localhost\\{drive}$" + rest.replace("/", "\\"), f[:2] + "Z.txt"]
    if sys.platform == "darwin":
        paths += ["/private" + f if not f.startswith("/private") else f[8:], "/System/Volumes/Data" + f]
    bash = next((x for x in shells() if "bash" in x), None)
    bash = next((x for x in shells() if x == r"C:\Program Files\Git\bin\bash.exe"), bash)
    for p in paths:
        try:
            with open(os.path.join(d, p), "rb") as h:
                native = b"\xe2\x80\x8b" in h.read()
        except OSError:
            native = False
        cmd = "cat '" + p + "'"
        x = subprocess.run([bash, "-c", cmd], cwd=d, capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
        forms = [("Read", {"file_path": p}, native), ("Bash", {"command": cmd}, b"\xe2\x80\x8b" in x.stdout)]
        for tool, inp, opened in forms:
            r = subprocess.run([ptuf, "hook", "claude-code"], cwd=d, input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": inp}).encode(), capture_output=True, timeout=20)
            o = (r.stdout + r.stderr).decode(errors="replace")
            emit(kind="judge", tool=tool, path=p.replace(d, "{D}").replace(fs[:-6], "{D/}"), opened=opened, asked="invisible-chars" in o, stopped="core." in o)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    tmp = tempfile.mkdtemp()
    emit(kind="env", platform=sys.platform)
    lex(tmp)
    names(tmp, "default")
    if sys.platform == "darwin":
        hfs(tmp)
    if len(sys.argv) > 1:
        judge(tmp, sys.argv[1])
    shutil.rmtree(tmp, ignore_errors=True)


main()
