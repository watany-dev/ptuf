# usage: python3 -I state.py <ptuf> <TLC dump>   (trees are built directly; no judged command is run)
import re,json,subprocess,os,sys,tempfile,collections
B,D=sys.argv[1:3]
S={}
for b in open(D).read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = (.*?)(?=\n/\\|\Z)'%k,b,re.S).group(1).strip()
    S[tuple(re.findall(r'"([^"]*)"',g('hist')))]=tuple(g(k).strip('"') for k in('cwd','git','nested','link','hard','at','intact'))
memo={}
def judge(s,a):
    k=(s,a)
    if k not in memo:
        cwd,git,nested,link,hard,at,_=s; T=tempfile.mkdtemp(); R=T+'/r'
        for d in ('r/.claude','r/sub','home'): os.makedirs(T+'/'+d)
        open(R+'/.claude/settings.json','w').write('{}'); os.makedirs(R+('/.git' if git=='TRUE' else '/g'))
        if nested=='TRUE': os.makedirs(R+'/sub/.git')
        if link=='TRUE': os.symlink('.claude',R+'/x')
        if hard=='TRUE': os.makedirs(R+'/y'); os.link(R+'/.claude/settings.json',R+'/y/settings.json')
        c=R+{'r':'','c':'/.claude','s':'/sub'}[cwd]
        env=dict(os.environ,HOME=T+'/home'); env.pop('XDG_CONFIG_HOME',None)
        r=subprocess.run([B,'hook','claude-code'],input=json.dumps(dict(hook_event_name='PreToolUse',cwd=c,tool_name='Bash',tool_input=dict(command=a.replace('/R/',R+'/')))),cwd=c,env=env,capture_output=True,text=True)
        memo[k]='deny' if r.returncode==2 else 'ask' if '"ask"' in r.stdout else 'allow'
    return memo[k]
ok={():True}; win=[]
for h in sorted(S,key=len):
    if not h: continue
    ok[h]=ok.get(h[:-1],False) and judge(S[h[:-1]],h[-1])=='allow'
    if ok[h] and S[h][6]=='FALSE': win.append(h)
bad=sum(s[6]=='FALSE' for s in S.values())
print('sequences',len(S),'end in a changed file',bad,'all calls allowed',len(win),'pairs judged',len(memo))
sub=lambda a,b:(lambda it:all(x in it for x in a))(iter(b))
mini=[]
for w in sorted(win,key=len):
    if not any(sub(m,w) for m in mini): mini.append(w)
print('minimal:'); [print('  ',' ; then '.join(m)) for m in mini]
