import re,json,subprocess
from concurrent.futures import ThreadPoolExecutor
T={"":"","CR":"\r","FF":"\f","SP":" ","VT":"\v","SPCR":" \r"}; rows=[]
L=lambda s:'x' if s=='x' else s.replace('TAB','\t').replace('CR','\r').replace('FF','\f').replace('VT','\v').replace(' SP','#').replace(' ','').replace('#',' ')
def sees(r,d,d2=False): 
    st=lambda l:l.replace('TAB ','') if (r['dash'] or d2) else l
    return d in (st(r['l1']),st(r['l2']))
for b in open('here.dump').read().split('State ')[1:]:
    r={k:v.strip('"') for k,v in re.findall(r'/\\ (\w+) = (.*)',b)}; r['dash']=r['dash']=='TRUE'; r['quoted']=r['quoted']=='TRUE'; rows.append(r)
q=lambda r:"'E'" if r['quoted'] else 'E'
C=[f"cat <<{'-' if r['dash'] else ''}{q(r)}{T[r['tl']]}\n{L(r['l1'])}\n{L(r['l2'])}\nRM\n{L(r['l3'])}\n" for r in rows]
bd={"CR":"E CR","FF":"E FF","VT":"E VT"}
pre="cat(){ :; }; E(){ :; }; "
def real(c): return b'HIT' in subprocess.run(['/bin/bash','--norc','-c',pre+c.replace('RM','builtin echo HIT')],capture_output=True,env={'PATH':'/nonexistent','LC_ALL':'C.UTF-8'}).stdout
with ThreadPoolExecutor(8) as ex: R=list(ex.map(real,C))
o=subprocess.run(['/tmp/w/h/target/release/h'],input='\n'.join(json.dumps({"tool":"Bash","input":{"command":c.replace('RM','rm -rf /')}}) for c in C),capture_output=True,text=True,cwd='/tmp/w/t').stdout.splitlines()
P=['destructive' in x for x in o]
b=[(c,x) for c,r,x in zip(C,rows,R) if sees(r,bd.get(r['tl'],'E'))!=x]; p=[(c,x) for c,r,x in zip(C,rows,P) if sees(r,'E VT' if r['tl']=='VT' else 'E',True)!=x]
print('rows',len(rows),'bash diff',len(b),b[:4],'ptuf diff',len(p),p[:6]); m=[c for c,x,y in zip(C,R,P) if x and not y]; print('runs',sum(R),'missed',len(m),m[:2])
