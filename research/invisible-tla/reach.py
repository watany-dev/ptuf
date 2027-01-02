import re,json,subprocess,os,collections,shutil
from concurrent.futures import ThreadPoolExecutor
R='/dev/shm/inv/r'; shutil.rmtree(R,ignore_errors=True); os.makedirs(R+'/d'); Z='head\na\u200bb\n'
for n in ['z.txt','z','z.bin','z.a','z.TXT.BIN']:
    for p in (R,R+'/d'): open(p+'/'+n,'w').write(Z)
# the cd forms read only the copy in d/; hide it from the hook's directory
os.makedirs(R+'/e')
for n in ['z.txt','z','z.bin','z.a','z.TXT.BIN']: open(R+'/e/y'+n,'w').write(Z)
def word(f,n):
    return {"plain":('',n),"dquote":('',f'"{n}"'),"dot":('',f'./{n}'),"star":('',f'd/{n}*' if n!='z' else 'd/z'),"quest":('',f'd/?{n[1:]}'),"brace":('',f'{{{n},{n}}}'),"var":(f'F={n}; ','$F'),"subst":('',f'$(echo {n})'),"tildeplus":('',f'~+/{n}'),"abs":('',f'{R}/{n}'),"cdthen":('cd d; ',n),"cdup":('cd e; ',f'y{n}')}[f]
CMD={"cat":"cat","grep":"grep a","sed":"sed -n p","head":"head -n 9","rg":"rg a","tee":"tee","dd":"dd status=none","perl":"/usr/bin/env perl -pe1","xxd":"xxd","cut":"cut -c1-","grepr":"grep -r a","nodiff":"git diff --no-index /dev/null","strings":"strings -n1"}
def line(f,v,c,n):
    pre,w=word(f,n); C=CMD[c]
    b={"arg":f"{C} {w}","stdin":f"{C} < {w}","pipe":f"cat {w} | {C}","xargs":f"echo {w} | xargs {C}","findexec":f"find . -maxdepth 1 -name {w} -exec {C} {{}} +","dollarin":f'echo "$(< {w})"',"mapfile":f'mapfile -t A < {w}; echo "${{A[@]}}"',"whileread":f'while read -r l; do echo "$l"; done < {w}',"procsub":f"{C} <(cat {w})","herestr":f'{C} <<< "$(cat {w})"',"bashc":f"bash -c '{C} {w}'"}[v]
    return pre+b
rows=[]
for b in open('reach.dump').read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = "([^"]*)"'%k,b).group(1); rows.append((g('form'),g('via'),g('cmd'),g('name')))
cmd=[line(*r) for r in rows]
def run(c):
    x=subprocess.run(['/bin/bash','--norc','-c',c],cwd=R,capture_output=True,stdin=subprocess.DEVNULL,timeout=10,env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C.UTF-8','HOME':'/nonexistent'}); return b'\xe2\x80\x8b' in x.stdout
with ThreadPoolExecutor(8) as ex: real=list(ex.map(run,cmd))
o=subprocess.run(['/tmp/w/h/target/release/h'],input='\n'.join(json.dumps({"tool":"Bash","input":{"command":c}}) for c in cmd),capture_output=True,text=True,cwd=R).stdout.splitlines()
inv=['invisible' in x for x in o]; stop=[not x.startswith(('Allow','Monitor')) for x in o]
P={"cat","grep","sed","head","cut","strings","grepr"}; B={"z.bin","z.a","z.TXT.BIN"}
def mshown(r): return not(r[0]=='brace' and (r[1] in('stdin','dollarin','mapfile','whileread') or r[2]=='nodiff')) and not(r[0]=='var' and r[1]=='bashc' and r[2] not in('rg','grepr')) and (r[2] not in('xxd','strings') or r[1] in('dollarin','mapfile','whileread'))
def masked(r): return (r[0]=="star" and r[3]=="z" or r[0] in("plain","dquote","dot","brace","var","abs","cdthen")) and r[3] not in B and ((r[1] in("arg","bashc","xargs") and r[2] in P) or r[1] in("pipe","procsub","herestr"))
d1=[(c,r) for c,q,r in zip(cmd,rows,real) if mshown(q)!=r]; d2=[(c,x) for c,q,x in zip(cmd,rows,inv) if masked(q)!=x]
print('rows',len(rows)); print('model-vs-bash',len(d1)); [print('  ',x) for x in d1[:14]]; print('model-vs-ptuf',len(d2)); [print('  ',x) for x in d2[:14]]
ms=[(q,c) for q,c,r,x in zip(rows,cmd,real,stop) if r and not x]
print('real shown',sum(real),'not stopped',len(ms))
for i,n in enumerate(['form','via','cmd','name']): print(n,collections.Counter(q[i] for q,_ in ms))
base=dict(form='plain',via='arg',cmd='cat',name='z.txt')
for q,c in ms:
    if sum(a!=b for a,b in zip(q,base.values()))==1: print('1-step miss:',c)
