import re,json,subprocess,collections,os
from concurrent.futures import ThreadPoolExecutor
C={"a":"a","SP":" ","LF":"\n","HASH":"#","SEMI":";","SQ":"'","DQ":'"',"SUB":"$(","BT":"`","CLOSE":")","ANSI":"$'","COND":"[[ ","ENDC":" ]]","HERE":"<<E","E":"E","BS":"\\","AND":"&&","OUT":">","D":"rm -rf /"}
rows=[p for p in (re.findall(r'"(\w+)"',b) for b in open('lex2.dump').read().split('State ')[1:]) if 'D' in p and 'C' in p]
J='/tmp/w/h/target/release/h'
def judge(cs): return ['destructive-rm' in l for l in subprocess.run([J],input='\n'.join(json.dumps({"tool":"Bash","input":{"command":c}}) for c in cs),capture_output=True,text=True,cwd='/tmp/w/t').stdout.splitlines()]
mk=lambda ch:[''.join(ch if x=='C' else C[x] for x in p) for p in rows]
v={k:mk(ch) for k,ch in {'CR':'\r','FF':'\f','VT':'\v'}.items()}
with ThreadPoolExecutor(3) as ex: d=dict(zip(v,ex.map(judge,v.values())))
print('rows',len(rows),{k:sum(x) for k,x in d.items()})
# bash reads CR, FF and VT the same way, so ptuf should judge them the same way
pre='''export LC_ALL=C.UTF-8; PATH=/nonexistent; a(){ :; }; E(){ :; }; cd /tmp/w/scratch
rm(){ local r= t= x; for x; do [[ $x == -rf ]] && r=1; [[ $x == / ]] && t=1; done; [[ $r && $t ]] && : > /tmp/w/hit/$BASHPID; }
'''
import shutil
for p in('/tmp/w/scratch','/tmp/w/hit'): shutil.rmtree(p,ignore_errors=True); os.makedirs(p)
def real(c,i):
    f=f'/tmp/w/hit/{i}'; q=pre.replace('/tmp/w/hit/$BASHPID',f)+c
    try: subprocess.run(['/bin/bash','--norc','-c',q],capture_output=True,stdin=subprocess.DEVNULL,timeout=5)
    except subprocess.TimeoutExpired: return False
    return os.path.exists(f)
for k in('CR','FF'):
    L=[(p,c) for p,c,x,y in zip(rows,v[k],d[k],d['VT']) if not x and y]
    with ThreadPoolExecutor(8) as ex: R=list(ex.map(lambda t:real(t[1][1],f'{k}{t[0]}'),enumerate(L)))
    M=[(p,c) for (p,c),r in zip(L,R) if r]; print(k,'allowed but VT denied',len(L),'really runs',len(M))
    shape=lambda p:'#' if any(p[i]=='C' and p[i+1]=='HASH' for i in range(len(p)-1)) else 'heredoc' if 'HERE' in p else 'other'
    print(collections.Counter(shape(p) for p,_ in M)); print('other:',[repr(c) for p,c in M if shape(p)=='other'][:15]); print('heredoc:',[repr(c) for p,c in M if shape(p)=='heredoc'][:4])
    N=[(p,c) for p,c,x,y in zip(rows,v[k],d[k],d['VT']) if not x and not y]
    if k=='CR':
        S=N[::max(1,len(N)//12000)]
        with ThreadPoolExecutor(8) as ex: R=list(ex.map(lambda t:real(t[1][1],f'n{t[0]}'),enumerate(S)))
        Q=[c for (p,c),r in zip(S,R) if r]; print('missed with VT too: sample',len(S),'of',len(N),'really run',len(Q),[repr(c) for c in sorted(Q,key=len)[:14]])
