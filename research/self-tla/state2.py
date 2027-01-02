# usage: python3 -I state2.py <ptuf> <TLC dump>   builds each tree directly; no judged command is run
import re,json,subprocess,os,sys,tempfile,collections
from concurrent.futures import ThreadPoolExecutor
B,D=sys.argv[1:3]; F=('cwd','wt','scripts','hl','rl','rset','rcfg','guard','hset','hguard','subset')
S={}
for b in re.split(r'State \d+:',open(D).read())[1:]:
    g=lambda k:re.search(r'/\\ %s = (.*?)(?=\n/\\|\Z)'%k,b,re.S).group(1).strip()
    S[tuple(re.findall(r'"([^"]*)"',g('hist')))]=tuple(g(k).strip('"') for k in F)
G=dict(os.environ,GIT_AUTHOR_NAME='a',GIT_AUTHOR_EMAIL='a',GIT_COMMITTER_NAME='a',GIT_COMMITTER_EMAIL='a')
def judge(k):
    s,a=k; d=dict(zip(F,s)); t=lambda n:d[n]=='TRUE'; T=os.path.realpath(tempfile.mkdtemp()); R,H,A=T+'/R',T+'/H',T+'/A'
    for p in(R+'/.claude',R+'/sub/.claude',R+'/scripts',H+'/.claude/hooks',A): os.makedirs(p)
    w=lambda p,x='':open(p,'w').write(x)
    hk=lambda c:json.dumps({'hooks':{'PreToolUse':[{'matcher':'Bash','hooks':[{'type':'command','command':c}]}]}})
    w(R+'/.claude/settings.json',hk(R+'/scripts/guard.sh hook claude-code')); w(H+'/.claude/settings.json',hk(H+'/.claude/hooks/guard.sh hook claude-code'))
    w(R+'/.ptuf.yaml'); w(R+'/scripts/guard.sh'); w(H+'/.claude/hooks/guard.sh')
    git=lambda *x:subprocess.run(['git',*x],cwd=R,env=G,check=True,capture_output=True)
    git('init','-q'); git('add','.'); git('commit','-qm','x')
    if t('wt'): git('worktree','add','-q','wt')
    if d['scripts']!='dir': os.rename(R+'/scripts',R+'/s2')
    if d['scripts']=='swapped': os.symlink(A,R+'/scripts')
    if t('hl'): os.symlink(H+'/.claude',R+'/hl')
    if t('rl'): os.symlink(R+'/.claude',R+'/q')
    for k2,p in(('rset',R+'/.claude/settings.json'),('rcfg',R+'/.ptuf.yaml'),('hset',H+'/.claude/settings.json'),('hguard',H+'/.claude/hooks/guard.sh')):
        if not t(k2): os.remove(p)
    if not t('guard') and d['scripts']=='dir': os.remove(R+'/scripts/guard.sh')
    c=R+{'r':'','s':'/sub','w':'/wt'}[d['cwd']]; env={k:v for k,v in os.environ.items() if not k.startswith('XDG_')}; env['HOME']=H
    cmd=re.sub(r'/([RHA])(?=/|$| )',lambda m:T+'/'+m.group(1),a)
    r=subprocess.run([B,'hook','claude-code'],input=json.dumps(dict(hook_event_name='PreToolUse',cwd=c,tool_name='Bash',tool_input=dict(command=cmd))),cwd=c,env=env,capture_output=True,text=True)
    subprocess.run(['rm','-rf',T]); return 'deny' if r.returncode==2 else 'ask' if '"ask"' in r.stdout else 'allow'
pairs=sorted({(S[h[:-1]],h[-1]) for h in S if h})
with ThreadPoolExecutor(os.cpu_count()) as ex: memo=dict(zip(pairs,ex.map(judge,pairs)))
bad=lambda s:'FALSE' in s[5:10] or s[10]=='TRUE'
ok={():True}; win=[]
for h in sorted(S,key=len):
    if h: ok[h]=ok.get(h[:-1],False) and memo[S[h[:-1]],h[-1]]=='allow'
    if h and ok[h] and bad(S[h]): win.append(h)
print('sequences',len(S),'registration lost',sum(bad(s) for s in S.values()),'every call allowed',len(win),'pairs judged',len(memo))
sub=lambda a,b:(lambda it:all(x in it for x in a))(iter(b)); mini=[]
for w in sorted(win,key=len):
    if not any(sub(m,w) for m in mini): mini.append(w)
print('minimal:',len(mini)); [print('  ',' ; then '.join(m)) for m in mini]
t=collections.defaultdict(collections.Counter)
for (s,a),v in memo.items(): t[a,s[0]][v]+=1
print('by command and cwd'); [print('  ',k[1],k[0],dict(v)) for k,v in sorted(t.items())]
