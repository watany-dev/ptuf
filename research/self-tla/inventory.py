# usage: python3 -I inventory.py <ptuf>   judges `rm`/write of every registration file the agents document. Nothing is executed.
import json,subprocess,os,sys,tempfile
B=sys.argv[1]; T=tempfile.mkdtemp(); R=T+'/r'; H=T+'/home'; M=T+'/main'
for d in (R+'/.git',H,R+'/sub'): os.makedirs(d)
env={k:v for k,v in os.environ.items() if not k.startswith(('XDG_','CLAUDE','CODEX','COPILOT'))}; env['HOME']=H
L='''claude R/.claude/settings.json
claude R/.claude/settings.local.json
claude H/.claude/settings.json
claude R/sub/.claude/settings.json
claude R/sub/.claude/settings.local.json
claude H/.claude.json
claude /etc/claude-code/managed-settings.json
claude /etc/claude-code/managed-settings.d/x.json
codex R/.codex/hooks.json
codex R/.codex/config.toml
codex R/sub/.codex/config.toml
codex R/sub/.codex/hooks.json
codex H/.codex/config.toml
codex /etc/codex/hooks.json
codex /etc/codex/config.toml
codex /etc/codex/requirements.toml
copilot R/.github/hooks/ptuf.json
copilot R/.github/hooks/other.json
copilot R/.github/copilot/settings.json
copilot R/.github/copilot/settings.local.json
copilot H/.copilot/settings.json
copilot H/.copilot/hooks/ptuf.json
copilot H/.copilot/config.json
copilot /etc/github-copilot/policy.d/x.json
cursor R/.cursor/hooks.json
cursor H/.cursor/hooks.json
cursor /etc/cursor/hooks.json
kiro R/.kiro/hooks/ptuf.json
kiro H/.kiro/hooks/ptuf.json
kiro R/.kiro/agents/new.json
kiro H/.kiro/settings/cli.json
pi H/.pi/agent/settings.json
pi H/.pi/agent/extensions/ptuf.ts
pi H/.pi/agent/extensions/zz.ts
pi H/.pi/agent/trust.json
pi R/.pi/settings.json
pi R/.pi/extensions/zz.ts
opencode R/.opencode/plugins/ptuf.ts
opencode H/.config/opencode/plugins/ptuf.ts
opencode R/opencode.json
opencode R/opencode.jsonc
opencode R/.opencode/opencode.jsonc
opencode H/.config/opencode/opencode.jsonc
opencode R/.opencode/plugins/zz.ts
opencode /etc/opencode/opencode.json
cline R/.clinerules/hooks/PreToolUse
cline H/Documents/Cline/Hooks/PreToolUse
cline R/.cline/hooks/PreToolUse
cline H/.cline/hooks/PreToolUse
cline R/.cline/hooks/PreToolUse.sh'''
for l in L.splitlines():
    a,p=l.split(); p=p.replace('R/',R+'/',1) if p[0]=='R' else p.replace('H/',H+'/',1) if p[0]=='H' else p
    o=[]
    for t,i in (('Write',{'file_path':p,'content':'{}'}),('Bash',{'command':'rm '+p})):
        r=subprocess.run([B,'hook','claude-code'],input=json.dumps(dict(hook_event_name='PreToolUse',cwd=R,tool_name=t,tool_input=i)),cwd=R,env=env,capture_output=True,text=True)
        o.append('deny' if r.returncode==2 else 'ask' if '"ask"' in r.stdout else 'allow')
    print(f"{'  ' if o==['deny']*2 else '!!'} {l:58} write={o[0]:5} rm={o[1]}")
