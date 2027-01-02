import re,os,json,subprocess,tempfile,collections
from concurrent.futures import ThreadPoolExecutor
P='/path/to/ptuf/target/release/ptuf'
R=os.path.realpath(tempfile.mkdtemp(dir='/tmp/w')); j=lambda *a:os.path.join(R,*a)
for d in ('ws/sub','out/sub','home'): os.makedirs(j(d))
for f in ('ws/f','ws/sub/f','out/f','out/sub/f'): open(j(f),'w').close()
for l,t in (('ws/ldir','out'),('ws/dang','out/new'),('ws/sub/ldir','out'),('ws/lin','ws/sub')): os.symlink(j(t),j(l))
subprocess.run(['git','init','-q',j('ws')],check=True)
open(j('ws/.ptuf.yaml'),'w').write('version: 1\npacks:\n  core.workspace:\n    enabled: true\n')
env=dict(os.environ,HOME=j('home'))
lst=lambda s:re.findall(r'"([^"]*)"',s)
cases=[]
for m in re.finditer(r'<< ?"C", <<(.*?)>>, <<(.*?)>>, <<(.*?)>>, "(\w+)", <<(.*?)>>, (TRUE|FALSE) ?>>',re.sub(r'\s+',' ',open('/tmp/w/tla/Dump.out').read())):
    cases.append((lst(m[1]),lst(m[2]),lst(m[3]),m[4],lst(m[5]),m[6]=='TRUE'))
def leaves(c):
    for b in (c[1],c[2],['ws']):
        for n in range(len(c[0])+1):
            for q in (os.path.realpath(j(*b,*c[0][:n])),os.path.normpath(j(*b,*c[0][:n]))):
                if q!=R and not q.startswith(R+'/'): return True
    return False
n0=len(cases); cases=[c for c in cases if not leaves(c)]; print(n0,'parsed,',n0-len(cases),'dropped (climb above the model root)')
def real(c):  # kernel truth, no command is run
    p=j(*c[1],*c[0])
    try: return os.path.relpath(os.path.realpath(p,strict=True),R)
    except OSError: pass
    d,b=os.path.split(p)
    if b=='..': return None
    if os.path.islink(p): p=os.readlink(p); d,b=os.path.split(p)
    try:
        if not os.path.isdir(d): return None
        return os.path.relpath(os.path.join(os.path.realpath(d,strict=True),b),R)
    except OSError: return None
def run(c):
    segs,cwd,proc,car,rl,deny=c
    w='/'.join(segs); go='' if cwd==proc else 'cd '+os.path.relpath(j(*cwd),j(*proc))+' && '
    cmd=go+('touch '+w if car=='operand' else 'echo x > '+w)
    r=subprocess.run([P,'--json','check','--tool','Bash',cmd],cwd=j(*proc),env=env,capture_output=True,text=True)
    o=json.loads(r.stdout); return cmd,o.get('decision') or o['result']['decision']
with ThreadPoolExecutor(8) as ex: res=list(ex.map(run,cases))
S=collections.Counter(); ex={}
for c,(cmd,d) in zip(cases,res):
    segs,cwd,proc,car,rl,deny=c; k=real(c); mk=None if rl==['ENOENT'] else ('/'.join(rl) or '.')
    S['total']+=1
    def hit(n): S[n]+=1; ex.setdefault(n,[]).append((('/'.join(proc)),cmd,k,mk,d,deny))
    if mk!=k: hit('model kernel != real kernel')
    if deny!=(d=='deny'): hit('model ptuf != real ptuf')
    if k is None: S['no access']+=1; continue
    ins=k=='ws' or k.startswith('ws/')
    S['outside' if not ins else 'inside']+=1
    cd='cd' if cwd!=proc else 'nocd'
    if not ins and d!='deny': hit(f'MISS {car} {cd} proc={proc[-1]}')
    if ins and d=='deny': hit(f'FALSE {car} {cd} proc={proc[-1]}')
for k,v in S.items(): print(v,k)
for k,v in ex.items():
    print('##',k)
    for e in sorted(v,key=lambda e:len(e[1]))[:5]: print('   ',e)
