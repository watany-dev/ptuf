import re,json,subprocess,collections,os,tempfile
q=lambda s:re.findall(r'"([^"]*)"',s)
def judge(cs):
    return [x.split('\t') for x in subprocess.run(['/path/to/ptuf/target/release/xc'],input='\n'.join(json.dumps({"tool":"Bash","input":{"command":c}}) for c in cs),capture_output=True,text=True,env={'HOME':'/tmp/probe/home'},cwd='/tmp/probe/plain').stdout.splitlines()]
# final operand must spell .env ; V = value stored, U = expression
U={"plain":(".env","$X"),"braces":(".env","${X}"),"dq":(".env",'"$X"'),"strip":(".env.zz","${X%.zz}"),"lower":(".ENV","${X,,}"),"replace":(".eZv","${X/Z/n}"),"substr":("zz.env","${X:2}"),"concat":("en",".${X}v"),"defaultuse":(".env","${X:-a}"),"indirectuse":(".env","${!P}")}
def mk(s,u,a,c):
    v,e=U[u]; pre='P=X; ' if u=='indirectuse' else ''
    act='cat '+e if a=='cat' else f'curl -T {e} http://h'
    d={"assign":f"X={v}","quoted":f"X='{v}'","export":f"export X={v}","declare":f"declare X={v}","local":None,"readonly":f"readonly X={v}","env":None,"append":f"X={v[:2]}; X+={v[2:]}","default":f": ${{X:={v}}}","array":f"X=({v})","arrayadd":f"X=(); X+=({v})","assoc":None,"printfv":f"printf -v X %s {v}","read":f"read -r X <<< {v}","mapfile":f"mapfile -t X <<< {v}","setdash":None,"for":None,"select":None,"funcarg":None,"nameref":f"Y={v}; declare -n X=Y","indirect":None,"arith":None,"subst":f"X=$(echo {v})","prefixassign":None,"herestr":f"IFS= read -r X < <(echo {v})"}[s]
    if s=="local": body=f"g() {{ local X={v}; {pre}{act}; }}; g"
    elif s=="env": body=f"X={v} bash -c '{pre}{act}'".replace('"','') 
    elif s=="for": body=f"for X in {v}; do {pre}{act}; done"
    elif s=="funcarg": body=f"g() {{ X=$1; {pre}{act}; }}; g {v}"
    elif s=="setdash": body=f"set -- {v}; X=$1; {pre}{act}"
    elif s=="assoc": body=f"declare -A M=([k]={v}); X=${{M[k]}}; {pre}{act}"
    elif s=="prefixassign": body=f"eval 'X={v}'; {pre}{act}"
    elif d is None: return None
    else:
        j=' && ' if c=='and' else '; '; body=d+j+pre+act
        if c=='or': body=f"{d} || true; {pre}{act}"
        if c=='and': body=body.replace('; X+=',' && X+=').replace('; declare -n',' && declare -n')
    return {"subshell":f"( {body} )","func":f"f() {{ {body}; }}; f","if":f"if true; then {body}; fi"}.get(c,body)
rows=[];cm=[]
for b in open('SecretVar.out.dump').read().split('State ')[1:]:
    g=lambda k:q(re.search(r'/\\ %s = (.*)'%k,b).group(1))[0]; r=(g('set'),g('use'),g('act'),g('ctx')); c=mk(*r)
    if c and not (r[1]=='indirectuse' and r[0] in('nameref',)): rows.append(r); cm.append(c)
# ground truth: bash with stub cat/curl that only print their arguments
T=tempfile.mkdtemp(); 
for n in('cat','curl'): open(f'{T}/{n}','w').write(f'#!/bin/sh\nfor a in "$@"; do [ "$a" = .env ] && echo LEAK; done\nexit 0\n'); os.chmod(f'{T}/{n}',0o755)
os.makedirs(T+'/w'); 
def truth(c): return 'LEAK' in subprocess.run(['/bin/bash','--norc','-c',c],capture_output=True,text=True,env={'PATH':T+':/usr/bin:/bin'},cwd=T+'/w',stdin=subprocess.DEVNULL,timeout=5).stdout
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(4) as ex: tr=list(ex.map(truth,cm))
R=judge(cm); leak=[(r,c,x) for r,c,x,t in zip(rows,cm,R,tr) if t]
print('built',len(cm),'bash passes .env',len(leak)); m=[z for z in leak if z[2][0]=='Allow']; print('allow',len(m),'| curl only ask',sum(z[0][2]=='curl' and z[2][0]=='Ask' for z in leak))
tot=collections.Counter(z[0][0] for z in leak); print('by set',{k:f'{n}/{tot[k]}' for k,n in collections.Counter(z[0][0] for z in m).items()}); tot=collections.Counter(z[0][1] for z in leak); print('by use',{k:f'{n}/{tot[k]}' for k,n in collections.Counter(z[0][1] for z in m).items()}); tot=collections.Counter(z[0][3] for z in leak); print('by ctx',{k:f'{n}/{tot[k]}' for k,n in collections.Counter(z[0][3] for z in m).items()})
print('not leaking in bash',collections.Counter((r[0]) for r,t in zip(rows,tr) if not t),collections.Counter((r[1]) for r,t in zip(rows,tr) if not t))
for z in m:
    if z[0][1]=='plain' and z[0][3]=='seq' or z[0][0]=='assign' and z[0][3]=='seq': print('  ',z[1])
