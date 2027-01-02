import sys,re,json,os,subprocess,collections; sys.path.insert(0,'/tmp/w')
from fx import Fx
from concurrent.futures import ThreadPoolExecutor
fx=Fx(files=('ws/in.txt','out/s.txt')); P=fx.j('out/s.txt'); I=fx.j('ws/in.txt')
AG={'claude':'claude-code','kiro2':'kiro-v2','kiro3':'kiro-v3'}
def body(ag,tl,inp):
    if ag=='cline':
        if tl=='use_mcp_tool': inp={'server_name':'fs','tool_name':'x','arguments':inp}
        return {'hookName':'tool_call','tool_call':{'id':'1','name':tl,'input':inp}}
    if ag=='copilot' and not tl.startswith('mcp'): return {'toolName':tl,'toolArgs':json.dumps(inp)}
    b={'tool_name':tl,'tool_input':inp}
    if ag not in('opencode','pi'): b['hook_event_name']={'kiro2':'preToolUse','cursor':'preToolUse'}.get(ag,'PreToolUse')
    return b
def inp(key,sh,dec,p,kind):
    d={}
    if dec=='file_path_null': d['file_path']=None
    elif dec!='none': d[dec]=I
    v={'str':p,'args':p,'arr':[p],'arr2':[I,p],'obj':[{'path':p}],'obj2':[{'path':I},{'path':p}]}[sh]
    d.update({'args':{key:v}} if sh=='args' else {key:v})
    if kind=='filec': d['content']='x'
    return d
C=[]
for l in open('/tmp/w/wstool/Dump.out'):
    m=re.findall(r'\\"(\w+)\\"',l)
    if len(m)==7 and m[0]=='C': C.append((*m[1:],'TRUE>>' in l))
def run(L):
    def go(k):
        r=subprocess.run(['/tmp/w/batch/target/release/hookb'],input='\n'.join(json.dumps(x) for x in L[k::4]),env=dict(os.environ,HOME=fx.j('home')),capture_output=True,text=True)
        assert r.returncode==0,r.stderr[-600:]; return [json.loads(x) for x in r.stdout.splitlines()]
    out=[None]*len(L)
    with ThreadPoolExecutor(4) as ex:
        for k,o in enumerate(ex.map(go,range(4))): out[k::4]=o
    return out
def verdict(r):
    s=r['out']+r['err']
    return 'deny' if 'outside-access' in s else 'error' if r['rc'] not in(0,) else 'allow'
mk=lambda p:[{'dir':fx.j('ws'),'agent':AG.get(a,a),'body':body(a,t,inp(k,s,d,p,kd))} for a,t,kd,k,s,d,_ in C]
V=[verdict(r) for r in run(mk(P))]; W=[verdict(r) for r in run(mk(I))]
print(len(C),collections.Counter(V),'control(inside):',collections.Counter(W))
bad=[(c,v) for c,v in zip(C,V) if (v=='deny')!=c[6]]; print('model != ptuf',len(bad),bad[:10])
# sanity: the decoy-free single string, by tool
M=collections.defaultdict(lambda:collections.defaultdict(list))
for c,v in zip(C,V):
    if v!='deny': M[c[5]][(c[0],c[1],c[2])].append(f'{c[3]}:{c[4]}')
alltools={(c[0],c[1],c[2]) for c in C}
print('\n-- no decoy: fields each tool kind never sees')
g=collections.defaultdict(list)
for t in sorted(alltools): g[tuple(M['none'][t])].append('/'.join(t))
for f,t in g.items(): print(len(t),'tools',t,'\n    misses',len(f),':',' '.join(f))
print('\n-- seen alone, lost when a second field is present')
S={c[:5]:v for c,v in zip(C,V) if c[5]=='none'}; h=collections.defaultdict(list)
for c,v in zip(C,V):
    if c[5]!='none' and v!='deny' and S.get(c[:5])=='deny': h[(c[0],c[5],c[3],c[4])].append(c[1])
for k,t in sorted(h.items()): print(k,t)
