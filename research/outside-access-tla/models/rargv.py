import sys,re,collections,json; sys.path.insert(0,'/tmp/w')
from fx import Fx; from heads import H,SKIP
V={'-n':'5'}
fx=Fx(files=('ws/in.txt','ws/5','ws/x','out/s.txt'),links=(('ws/-l','@/out/s.txt'),))
OUT='../out/s.txt'
def words(h,t):
    o=H[h]; j=None
    if t=='In': return ['in.txt']
    if t=='Out': return [OUT]
    if t=='DashOut': return ['-l']
    if t=='DD': return ['--']
    if t=='Flag': j=o.get('g'); return j and [j]
    if t=='TSep': j=o.get('t') or o.get('n'); return j and [j,'5']
    if t=='TSepP': j=o.get('t'); return j and [j,'/']
    if t=='FSep': j=o.get('f'); return j and [j,OUT]
    if t=='FAtt': j=o.get('f'); return j and [j+OUT]
    if t=='FLong': j=o.get('F'); return j and [f'{j}={OUT}']
    if t=='PSep': j=o.get('p'); return j and [j,'x']
    if t=='PAtt': j=o.get('p'); return j and [j+'x']
    if t=='PLong': j=o.get('P'); return j and [j+'=x']
    if t=='PFile':
        if 'P_F' in o: return [o['P_F']+'='+OUT]
        j=o.get('pf'); return j and [j,OUT]
S=[]
for l in open('/tmp/w/argv/Dump.out'):
    l=l.strip().strip('"').replace('\\"','"')
    m=re.match(r'<<"C", <<(.*?)>>, <<(TRUE|FALSE), (TRUE|FALSE)>>, (TRUE|FALSE), (TRUE|FALSE)>>',l)
    if m: S.append((re.findall(r'"(\w+)"',m[1]),m[2]=='TRUE',m[3]=='TRUE',m[4]=='TRUE',m[5]=='TRUE'))
print(len(S),'abstract cases')
C=[]
for h,o in H.items():
    cl=(bool(o.get('first')),h in SKIP)
    for w,a,b,real,deny in S:
        if (a,b)!=cl: continue
        ws=[words(h,t) for t in w]
        if any(x is None for x in ws): continue
        C.append((h,w,real,deny,' '.join([h]+sum(ws,[]))))
R=fx.judge([('ws','Bash',{'command':c[4]}) for c in C])
cnt=collections.Counter(); mins={}; mm=[]
for (h,w,real,deny,cmd),(d,rule,j) in zip(C,R):
    got=rule=='core.workspace.outside-access'; cnt['total']+=1
    if d!='allow' and not got: cnt['other rule '+rule]+=1
    if got!=deny: cnt['model ptuf != real ptuf']+=1; mm.append(cmd)
    k=('MISS' if real and not got else 'FALSE' if got and not real else None)
    cnt['real outside' if real else 'real inside']+=1
    if k: cnt[k]+=1; mins.setdefault((k,h),[]).append((len(w),w,cmd))
for k,v in cnt.items(): print(v,k)
print('mismatch e.g.',sorted(mm,key=len)[:12])
# minimal: no shorter failing subsequence
def sub(a,b): it=iter(b); return all(x in it for x in a)
pat=collections.defaultdict(list)
for (k,h),L in mins.items():
    L.sort(key=lambda e:e[0]); keep=[]
    for n,w,cmd in L:
        if not any(sub(x,w) for x,_ in keep): keep.append((w,cmd))
    for w,cmd in keep: pat[(k,' '.join(w))].append((h,cmd))
for (k,w),v in sorted(pat.items(),key=lambda e:(e[0][0],-len(e[1]))): print(k,'|',w,'|',len(v),'heads:',' '.join(h for h,_ in v)[:170],'| e.g.',v[0][1])
