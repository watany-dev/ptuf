import re,json,collections,subprocess
rows=[];out=[]
for b in open('/tmp/tla/out.dump').read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = (.*)'%k,b).group(1)
    L=lambda s:re.findall(r'"([^"]*)"',s)
    s,c=L(g('segs')),L(g('cwd')); st=L(g('start'))[0]
    p=('~/' if st else '')+'/'.join(s)
    cmd=f'cat {p}' if (st or not c) else f'cd ~/{"/".join(c)} && cat {p}'
    rows.append((cmd,g('bad')=='TRUE',g('hit')=='TRUE',bool(c),s,st))
inp='\n'.join(json.dumps({"tool":"Bash","input":{"command":r[0]}}) for r in rows)
import time;t=time.time()
res=subprocess.run(['/path/to/ptuf/target/release/xc'],input=inp,capture_output=True,text=True,env={'HOME':'/tmp/probe/home'},cwd='/tmp/probe/work').stdout.splitlines()
print('judge',round(time.time()-t,1),'s',len(rows),len(res))
miss=[r for r,x in zip(rows,res) if r[1] and x.startswith('Allow')]
bad=sum(r[1] for r in rows)
def cls(r):
    k=[]
    if r[3]: k.append('cwd')
    if any('*' in x for x in r[4]): k.append('glob')
    if '..' in r[4]: k.append('dotdot')
    return '+'.join(k) or 'plain'
print('bad',bad,'miss',len(miss)); C=collections.defaultdict(list)
for r in miss: C[cls(r)].append(r[0])
for k,v in C.items(): print(k,len(v),v[:6])
fp=[r for r,x in zip(rows,res) if r[2] and not r[1] and not x.startswith('Allow')]
ok=sum(1 for r in rows if r[2] and not r[1]); print('public reads',ok,'stopped',len(fp),[r[0] for r in fp[:12]])
