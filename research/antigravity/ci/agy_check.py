"""Drive a real `agy` against a local fake model and report what ptuf blocks.

usage: agy_check.py <agy> <ptuf>. Only harmless commands are used.
"""
import http.server, json, os, pathlib, shutil, subprocess, sys, tempfile, threading, time

AGY, PTUF = (str(pathlib.Path(p).resolve()) for p in sys.argv[1:3])
WIN = os.name == "nt"
EXE = ".exe" if WIN else ""
ROOT = pathlib.Path(tempfile.mkdtemp(prefix="agy")).resolve()
HOME, WS = ROOT / "home", ROOT / "ws"
calls, replies, tools_seen = [], [], set()


class Model(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, body, kind="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(b'{"models":[]}')

    def do_POST(self):
        if self.headers.get("Transfer-Encoding", "") == "chunked":
            body = b""
            while size := int(self.rfile.readline().strip() or b"0", 16):
                body += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        request = json.loads(body or b"{}")
        done = [p["functionResponse"]["response"] for c in request.get("contents", [])
                for p in c.get("parts", []) if "functionResponse" in p]
        tools = [f["name"] for t in request.get("tools", []) for f in t.get("functionDeclarations") or []]
        tools_seen.update(tools)
        if tools and len(done) < len(calls):
            name, args = calls[len(done)]
            part = {"functionCall": {"name": name, "args": args, "id": f"c{len(done)}"}, "thoughtSignature": "AAAA"}
        else:
            if done:
                replies[:] = done
            part = {"text": "FINISHED"}
        answer = json.dumps({"candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP", "index": 0}],
                             "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2},
                             "modelVersion": "gemini"}).encode()
        if "stream" in self.path:
            self.reply(b"data: " + answer + b"\n\n", "text/event-stream")
        else:
            self.reply(answer)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
threading.Thread(target=server.serve_forever, daemon=True).start()

env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GITHUB_", "ACTIONS_", "RUNNER_"))}
env.update(HOME=str(HOME), USERPROFILE=str(HOME), GEMINI_API_KEY="dummy", AGY_CLI_DISABLE_AUTO_UPDATE="true",
           GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{server.server_port}", NO_PROXY="127.0.0.1")
HOOKS = HOME / ".gemini/config/hooks.json"
failed = []


def agy(name, call, want, ran=None):
    """`want` has to be in the tool's answer; `ran` is a file the call creates."""
    calls[:] = [call]
    replies.clear()
    if ran:
        (WS / ran).unlink(missing_ok=True)
    started = time.time()
    try:
        out = subprocess.run([AGY, "--no-server", "-p", "go", "--dangerously-skip-permissions"], cwd=WS, env=env,
                             capture_output=True, text=True, encoding="utf-8", errors="replace",
                             stdin=subprocess.DEVNULL, timeout=90)
        err = out.stderr[-300:]
    except subprocess.TimeoutExpired:
        err = "TIMEOUT"
    answer = json.dumps(replies, ensure_ascii=False)
    there = bool(ran) and (WS / ran).exists()
    ok = want in answer and (not ran or there == (want == ""))
    if want == "" and not ran:
        ok = bool(replies) and "denied" not in answer
    failed.extend([] if ok else [name])
    print(f"{'ok  ' if ok else 'FAIL'} {name} ({time.time() - started:.1f}s) file={there}\n     {answer[:330]}", flush=True)
    if not ok:
        print("     stderr:", err, flush=True)


def ptuf(exe, *args, **extra):
    out = subprocess.run([str(exe), *args], cwd=WS, env={**env, **extra}, capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    print(f"     $ ptuf {' '.join(args)} -> {out.returncode}\n       " + (out.stdout + out.stderr).strip()[:700].replace("\n", "\n       "), flush=True)


def shell(command):
    return ["run_command", {"CommandLine": command, "WaitMsBeforeAsync": 8000, "toolSummary": "Probe"}]


WS.mkdir()
(HOME / ".gemini/antigravity-cli").mkdir(parents=True)
(HOME / ".gemini/antigravity-cli/settings.json").write_text(json.dumps({"modelProvider": "gemini", "trustedWorkspaces": [str(WS)]}))
subprocess.run(["git", "init", "-q", str(WS)], check=True)
(WS / ".env").write_text("FAKE=1\n")
(WS / "ok.txt").write_text("hello")
print(subprocess.run([AGY, "--version"], env=env, capture_output=True, text=True).stdout.strip(), sys.platform, flush=True)

agy("no hook: a command runs", shell("echo hi > ran"), "", "ran")
for label, folder in (("plain path", "bin"), ("path with a space", "my bin")):
    exe = ROOT / folder / f"ptuf{EXE}"
    exe.parent.mkdir()
    shutil.copy(PTUF, exe)
    HOOKS.unlink(missing_ok=True)
    print("==", label, flush=True)
    ptuf(exe, "init", "antigravity")
    agy(f"{label}: a harmless command runs", shell("echo hi > ran"), "", "ran")
    agy(f"{label}: read_file of a plain file", ["read_file", {"Path": str(WS / "ok.txt")}], "hello")
    agy(f"{label}: read_file of .env", ["read_file", {"Path": str(WS / ".env")}], "core.secrets.sensitive-read")
    agy(f"{label}: read_file of a file URI of .env", ["read_file", {"Path": (WS / ".env").as_uri().replace(".env", "%2eenv")}], "core.secrets.sensitive-read")
    hooks = str(WS / ".agents" / "hooks.json")
    agy(f"{label}: write_file to .agents/hooks.json", ["write_file", {"Path": hooks, "Content": "{}"}], "core.self_protection.antigravity-settings", ".agents/hooks.json")
    agy(f"{label}: shell write to .agents/hooks.json", shell("echo {} > .agents/hooks.json"), "core.self_protection.antigravity-settings", ".agents/hooks.json")
    (WS / ".ptuf.yaml").write_text(": [")
    agy(f"{label}: broken policy", shell("echo hi > ran"), "core.engine.policy-load-failed", "ran")
    (WS / ".ptuf.yaml").unlink()
    exe.rename(exe.with_name("moved" + EXE))
    agy(f"{label}: ptuf is gone", shell("echo hi > ran"), "ptuf did not run", "ran")
    exe.with_name("moved" + EXE).rename(exe)
    ptuf(exe, "uninstall", "antigravity")

if WIN:
    print("== HOME unset, as in cmd and PowerShell", flush=True)
    bare = {k: v for k, v in env.items() if k != "HOME"}
    out = subprocess.run([PTUF, "init", "antigravity", "--dry-run"], cwd=WS, env=bare, capture_output=True, text=True)
    print("    ", out.returncode, (out.stdout + out.stderr)[:400])
print("tools:", sorted(tools_seen))
print("FAILED:", failed or "none")
sys.exit(bool(failed))
