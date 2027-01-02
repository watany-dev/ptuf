import re,json,subprocess,collections
M={'FWevil':'ｅvil','FW169':'１69','IDEO':'。','-SHY':'\u00ad'}
def sub(x):
    for a,b in M.items(): x=x.replace(a,b)
    return x
rows=[]
for b in open('u.dump').read().split('State ')[1:]:
    g=[json.loads(re.search(r'/\\ %s = (".*?")\n'%k,b+'\n')[1]) for k in 'suhpt']; rows.append(g)
U=[sub(''.join(r)) for r in rows]; inp='\n'.join(json.dumps(x) for x in U)
js="const L=require('fs').readFileSync(0,'utf8').split('\\n');for(const l of L){let s=JSON.parse(l);let h=null;if(!/^\\s*[a-z][a-z0-9+.-]*:/i.test(s)||/^\\s*(localhost|[^\\/:]*\\.[^\\/:]*):/.test(s))s='https://'+s.replace(/^\\/\\//,'');try{h=new URL(s).hostname}catch{};console.log(JSON.stringify(h))}"
N=[json.loads(x) for x in subprocess.run(['node','-e',js],input=inp,capture_output=True,text=True).stdout.splitlines()]
P=[json.loads(x) for x in subprocess.run(['/tmp/h/target/release/uh'],input=inp,capture_output=True,text=True).stdout.splitlines()]
assert len(N)==len(P)==len(U)
n=lambda h:h[:-1] if h and h.endswith('.') else h
bad=[(r,u,a,b) for r,u,a,b in zip(rows,U,N,P) if a and n(a)!=b]
print('urls',len(U),'valid for WHATWG',sum(x is not None for x in N),'host differs',len(bad),'ptuf null',sum(b is None for *_,b in bad))
for k,i in(('host',2),('user',1),('scheme',0),('port',3),('tail',4)): print(k,collections.Counter(r[i] for r,*_ in bad).most_common(20))
seen=set()
for r,u,a,b in bad:
    if r[2] not in seen: seen.add(r[2]); print(repr(u),'WHATWG',a,'ptuf',b)
core=[x for x in bad if x[0][0]=='http://' and x[0][1]=='' and x[0][3]=='' and x[0][4]=='/']; print('plain form',[(x[0][2],x[2],x[3]) for x in core])
rest=[x for x in bad if x[0][2] not in {c[0][2] for c in core}]; print('others',len(rest),[x[1:] for x in rest[:6]])
