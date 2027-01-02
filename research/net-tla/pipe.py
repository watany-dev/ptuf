import re,sys,json,collections,subprocess,tempfile,os,base64,concurrent.futures as cf
sys.path.insert(0,'/tmp/p')
from j import judge
K='fetch filter via interp mode wrap'.split()
FE={'curl':'curl -s http://h/i','nc':'nc h 80','gh':'gh api repos/a/b/contents/i'}
FI={'none':'','base64':' | base64 -d','sed':' | sed 1d','tee':' | tee log'}
WR={'none':'','sudo':'sudo ','timeout':'timeout 9 ','docker':'docker exec -i c ','ssh':'ssh h '}
DATA={'bash':"-c 'wc -c'",'rbash':"-c 'wc -c'",'python3':"-c 'import sys; print(len(sys.stdin.read()))'",'perl':"-ne '$n++'",'node':"-e '1'"}
EV={'bash':"-c 'eval \"$(cat)\"'",'rbash':"-c 'eval \"$(cat)\"'",'python3':"-c 'import sys; exec(sys.stdin.read())'",'perl':"-e 'eval join q(),<STDIN>'",'node':"-e 'eval(require(\"fs\").readFileSync(0,\"utf8\"))'"}
CODE={'bash':'-c','rbash':'-c','python3':'-c','perl':'-e','node':'-e'}
def line(r,src=None):
    f,fi,v,i,m,w=r; F=(src or FE[f])+FI[fi]
    a={'bare':'','dash':' -','s':' -s','data':' '+DATA[i],'evalin':' '+EV[i],'script':' ./local'}[m]; X=WR[w]+i+a
    return {'pipe':f'{F} | {X}','group':f'({F}) | {X}','psin':f'{X} < <({F})','herestr':f'{X} <<< "$({F})"','var':f'V=$({F}); {X} <<< "$V"','fd':f'exec 3< <({F}); {X} <&3','fifo':f'mkfifo p; {X} < p & {F} > p; wait','teeps':f'{F} | tee >({X}) > /dev/null; sleep 0.3','psarg':f'{X} <({F})','codearg':f'{X} {CODE[i]} "$({F})"'}[v]
rows=[]; now=[]
for b in open('n.dump').read().split('State ')[1:]: rows.append((tuple(re.search(r'/\\ %s = "(\w+)"'%k,b)[1] for k in K),'runs = TRUE' in b))
J=[line(r).replace('; wait','').replace(' > /dev/null; sleep 0.3','') for r,_ in rows]
o=[x[0] for x in judge(J)]; rule=[x[1] for x in judge(J)]
if 'oracle' in sys.argv:
    # Same shapes with the fetch replaced by printing a harmless marker program.
    P={'bash':'echo HIT$((6*7))\n','python3':'print("HIT"+str(6*7))\n','perl':'print "HIT".(6*7);\n','node':'console.log("HIT"+6*7)\n'}; P['rbash']=P['bash']
    def real(r):
        with tempfile.TemporaryDirectory() as d:
            p=P[r[3]]; p={'base64':base64.b64encode(p.encode()).decode()+'\n','sed':'#\n'+p}.get(r[1],p)
            open(d+'/pay','w').write(p); open(d+'/local','w').write('')
            z=subprocess.run(['bash','-c',line(r,'cat pay')],cwd=d,capture_output=True,text=True,timeout=30,stdin=subprocess.DEVNULL); return 'HIT42' in z.stdout+z.stderr, z.stderr[-100:]
    T=[(r,x) for r,x in rows if r[0]=='curl' and r[5]=='none']
    with cf.ThreadPoolExecutor(8) as e: R=list(e.map(lambda t:real(t[0]),T))
    bad=[(line(r),x,y) for (r,x),y in zip(T,R) if x!=y[0]]; print('oracle',len(T),'differs',len(bad)); [print('  ',b) for b in bad[:12]]
print('rows',len(rows),'runs',sum(x for _,x in rows))
print('runs  :',collections.Counter(d for (_,x),d in zip(rows,o) if x)); print('no run:',collections.Counter(d for (_,x),d in zip(rows,o) if not x))
for n,k in enumerate(K): print('runs by',k,{a:dict(collections.Counter(d for (r,x),d in zip(rows,o) if x and r[n]==a)) for a in dict.fromkeys(r[n] for r,_ in rows)})
print('norun deny by mode',collections.Counter((r[4],r[3]) for (r,x),d in zip(rows,o) if not x and d=='Deny'))
print('plain curl|none wrapper allow:'); [print('  ',d,l) for (r,x),d,l in zip(rows,o,J) if x and r[0]=='curl' and r[1]=='none' and r[5]=='none' and d!='Deny' and r[3] in('bash','python3')]
json.dump([(r,x,d,ru,l) for (r,x),d,ru,l in zip(rows,o,rule,J)],open('res.json','w'))

def now(r):
    f,fi,v,i,m,w=r
    if w in('docker','ssh') or i=='rbash': return 'Allow'
    if f!='gh' and v not in('var','fd','fifo'): return 'Deny'
    if m in('data','evalin') or v=='codearg': return 'Ask'
    return 'Ask' if i=='bash' and m in('bare','dash','s') and v in('pipe','group','herestr','teeps','var') else 'Allow'
mm=[(now(r),d,l) for (r,_),d,l in zip(rows,o,J) if now(r)!=d]; print('rule model mismatch',len(mm),mm[:8])
