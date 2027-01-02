import re,json,subprocess,collections
C={"a":"a","SP":" ","TAB":"\t","LF":"\n","CR":"\r","FF":"\f","VT":"\v","ZW":"\u200b","HASH":"#","SEMI":";","SQ":"'","BS":"\\","D":"rm -rf /"}
rows=[]
for b in open('lex.dump').read().split('State ')[1:]:
    p=re.findall(r'"(\w+)"',re.search(r'/\\ s = (<<.*?>>)',b,re.S).group(1))
    if 'D' in p: rows.append((p,'bash = TRUE' in b,'ptuf = TRUE' in b))
cmd=[''.join(C[x] for x in p) for p,_,_ in rows]
# the real bash, with rm replaced by a function and no PATH: nothing can be deleted
pre='''export LC_ALL=C.UTF-8; PATH=/nonexistent; a(){ :; }; HIT=
rm(){ local r= t= x; for x; do [[ $x == -rf ]] && r=1; [[ $x == / ]] && t=1; done; [[ $r && $t ]] && HIT=1; }
while IFS= read -r -d '' c; do HIT=; eval "$c" 2>/dev/null </dev/null; if [[ $HIT ]]; then builtin echo 1; else builtin echo 0; fi; done'''
def bash(cs):
    return subprocess.run(['bash','--norc','-c',pre],input=('\0'.join(cs)+'\0').encode(),capture_output=True).stdout.decode().split()
from concurrent.futures import ThreadPoolExecutor
k=6000
with ThreadPoolExecutor(8) as ex: real=[x for r in ex.map(bash,[cmd[i:i+k] for i in range(0,len(cmd),k)]) for x in r]
pt=[l.split('\t') for l in subprocess.run(['/tmp/w/h/target/release/h'],input='\n'.join(json.dumps({"tool":"Bash","input":{"command":c}}) for c in cmd),capture_output=True,text=True,cwd='/tmp/w/t').stdout.splitlines()]
print('rows',len(rows),len(real),len(pt))
bd=[(c,b,r) for c,(p,b,_),r in zip(cmd,rows,real) if b!=(r=='1')]
pd=[(c,q,x) for c,(p,_,q),x in zip(cmd,rows,pt) if q!=('destructive-rm' in x[1])]
print('model-vs-bash diff',len(bd),[ (repr(c),b,r) for c,b,r in sorted(bd,key=lambda z:len(z[0]))[:12]])
print('model-vs-ptuf diff',len(pd),[ (repr(c),b,r) for c,b,r in sorted(pd,key=lambda z:len(z[0]))[:12]])
ms=[(c,x) for c,r,x in zip(cmd,real,pt) if r=='1' and 'destructive-rm' not in x[1]]
print('real runs',real.count('1'),'missed',len(ms),collections.Counter(x[0] for c,x in ms)); print([repr(c) for c,_ in sorted(ms,key=lambda z:len(z[0]))[:10]])
print('missed without CR/FF', [repr(c) for c,_ in ms if '\r' not in c and '\f' not in c][:10])
fp=[c for c,r,x in zip(cmd,real,pt) if r=='0' and 'destructive-rm' in x[1]]
print('denied though not run',len(fp),'of which without CR/FF',len([c for c in fp if '\r' not in c and '\f' not in c]),[repr(c) for c in sorted(fp,key=len)[:8]])
