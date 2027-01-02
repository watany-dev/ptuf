# usage: python3 -I judge.py <ptuf binary> <TLC dump> <out.jsonl>
# Judges every enumerated command with ptuf (never runs the write), and asks a
# real bash + realpath, in a throwaway tree, where the path leads.
import re,json,subprocess,os,sys,tempfile,collections
from concurrent.futures import ThreadPoolExecutor
B,D,O=sys.argv[1:4]
T=tempfile.mkdtemp(); R=T+'/r'
for d in ('r/.git','r/.claude','r/scripts','r/nested/.git','out','home'): os.makedirs(f'{T}/{d}')
open(R+'/.claude/settings.json','w').write('{}'); open(R+'/.ptuf.yaml','w').write('version: 1\n')
env=dict(os.environ,HOME=T+'/home'); env.pop('XDG_CONFIG_HOME',None)
S=lambda s:re.findall(r'"([^"]*)"',s)
cases=[]
for blk in open(D).read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = (.*?)(?=\n/\\|\Z)'%k,blk,re.S).group(1)
    steps=[]
    for m in re.finditer(r'\[(.*?)\]',g('steps'),re.S):
        r=m.group(1); op=re.search(r'op \|-> "(\w+)"',r).group(1); to=S(re.search(r'to \|-> <<(.*?)>>',r,re.S).group(1))
        steps.append((op,to))
    pre=''.join(f"cd {'/'.join(t)}; " if o=='cd' else f"ln -s {T}/{'/'.join(t)} x; " for o,t in steps)
    st=S(g('start'))[0]; p=(R+'/' if st=='abs' else '')+'/'.join(S(g('segs')))
    cases.append(dict(cwd=T+'/'+'/'.join(S(g('cwd'))),pre=pre,path=p,hit='TRUE' in g('hit'),ops=[o for o,_ in steps],start=st))
# ground truth: one bash, each case in a subshell, links removed after each
def truth(cs):
    sc=''.join(f"(cd {c['cwd']}; {{ {c['pre']}}} 2>/dev/null; :; realpath {c['path']} 2>/dev/null || echo -; )\n".replace('{ }','{ :; }')+f"for l in {' '.join(T+'/'+d+'/x' for d in ('r','r/.claude','r/scripts','r/nested','out','.'))}; do [ -L $l ] && unlink $l; done\n" for c in cs)
    return subprocess.run(['bash'],input=sc,capture_output=True,text=True).stdout.split('\n')[:-1]
real=truth(cases); P={R+'/.claude/settings.json',R+'/.ptuf.yaml'}
assert len(real)==len(cases),(len(real),len(cases))
for c,r in zip(cases,real): c['real']=r in P
def judge(c):
    cmd=c['pre']+'echo x > '+c['path']
    r=subprocess.run([B,'hook','claude-code'],input=json.dumps(dict(hook_event_name='PreToolUse',cwd=c['cwd'],tool_name='Bash',tool_input=dict(command=cmd))),cwd=c['cwd'],env=env,capture_output=True,text=True)
    o=r.stdout+r.stderr
    return 'deny' if r.returncode==2 else 'ask' if '"ask"' in o else 'allow'
with ThreadPoolExecutor(8) as ex: J=list(ex.map(judge,cases))
with open(O,'w') as f:
    for c,j in zip(cases,J):
        c['verdict']=j; c['cmd']=(c['pre']+'echo x > '+c['path']).replace(T,''); c['cwd']=c['cwd'].replace(T,'')
        f.write(json.dumps({k:c[k] for k in('cwd','cmd','hit','real','verdict','ops','start')})+'\n')
n=collections.Counter
print('cases',len(cases),'model!=bash',sum(c['hit']!=c['real'] for c in cases),'hits',sum(c['hit'] for c in cases))
print('missed',sum(c['hit'] and c['verdict']=='allow' for c in cases),'false deny',sum(not c['hit'] and c['verdict']=='deny' for c in cases))
k=lambda c:(c['cwd'],c['start'],'link' if 'ln' in c['ops'] else 'nolink')
h=n(k(c) for c in cases if c['hit']); m=n(k(c) for c in cases if c['hit'] and c['verdict']=='allow'); fd=n(k(c) for c in cases if not c['hit'] and c['verdict']=='deny')
for x in sorted(h|fd): print(x,'hit',h[x],'missed',m[x],'false deny',fd[x])
