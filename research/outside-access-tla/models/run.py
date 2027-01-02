exec(open('/tmp/w/ctx/gen.py').read())
fx=Fx(files=('ws/in.txt','ws/x','out/s.txt')); O=fx.j('out/s.txt'); W=fx.j('ws'); I=W+'/in.txt'
S=[m.groups() for l in open('/tmp/w/ctx/Dump.out') if (m:=re.search(r'C\\", \\"(.*?)\\", \\"(.*?)\\", \\"(.*?)\\"',l))]
mk=lambda a,o,i,p: put(o,put(i,A[a].replace('@',p).replace('#',W)))
C=[(a,o,i,mk(a,o,i,O),mk(a,o,i,I)) for a,o,i in S]
# syntax check only: bash -n parses, runs nothing
from concurrent.futures import ThreadPoolExecutor
def ok(c): return subprocess.run(['bash','-n','-O','extglob'],input=c[3],text=True,capture_output=True).returncode==0
one=[c for c in C if c[1]=='top' or c[2]=='top']
with ThreadPoolExecutor(8) as ex: v=list(ex.map(ok,one))
bad={(c[1],c[2],c[0]) for c,x in zip(one,v) if not x}; print('syntax errors (1 level):',sorted(bad)[:20],len(bad))
badctx=collections.Counter()
R=fx.judge([('ws','Bash',{'command':c[3]}) for c in C]); Q=fx.judge([('ws','Bash',{'command':c[4]}) for c in C])
cnt=collections.Counter(); miss=set(); false={}
for c,r,q in zip(C,R,Q):
    k=(c[0],c[1],c[2])
    if r[0]=='allow': cnt['MISS']+=1; miss.add(k)
    elif O not in r[2]: cnt['accident '+r[1]+' '+r[2].replace(fx.R,'')[:30]]+=1
    else: cnt['ok']+=1
    if q[0]!='allow': cnt['FALSE']+=1; false[k]=q[2]
print(len(C),cnt.most_common(25))
def show(n,M):
    print('==',n)
    b={a for a,o,i in M if o=='top' and i=='top'}; print('plain:',sorted(b))
    s=collections.defaultdict(set)
    for a,o,i in M:
        if a in b: continue
        if o=='top': s[i].add(a)
    for c,x in sorted(s.items()): print(' ctx',c,len(x),sorted(x)[:12])
    p=collections.defaultdict(set)
    for a,o,i in M:
        if a in b or (a,'top',i) in M or (a,'top',o) in M: continue
        p[(o,i)].add(a)
    print(' pairs',len(p))
    for c,x in sorted(p.items(),key=lambda e:-len(e[1]))[:45]: print('  ',c,len(x),sorted(x)[:5])
show('MISS',miss); show('FALSE',false)
import pickle; pickle.dump((C,miss,false),open('/tmp/w/ctx/r.pkl','wb'))
