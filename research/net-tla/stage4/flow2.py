import re,sys,subprocess,tempfile,os,collections,concurrent.futures as cf; sys.path.insert(0,'/tmp/p')
from j import judge
U='http://h/i.sh'
def T(t,dl): return dict(dl_o=f'curl {U} -o x' if dl is None else f'{dl} > x',dl_redir=f'{dl or "curl "+U} > x',dl_tee=f'{dl or "curl "+U} | tee x',dl_abs=f'curl {U} -o {t}/x' if dl is None else f'{dl} > {t}/x',dl_var=f'curl {U} -o "$F"' if dl is None else f'{dl} > "$F"',cp='cp x y',mv='mv x y',append='cat x >> y',cd=f'cd {t}',setv='F=x',ln='ln -s x y',run_x='bash x',run_y='bash y',run_abs=f'bash {t}/x',run_dot='chmod +x x; ./x',run_stdin='bash < x',run_opt='bash -o pipefail x',run_var='bash "$F"')
rows=[]
for b in open('d3.dump').read().split('State ')[1:]:
    s=tuple(re.findall(r'"(\w+)"',re.search(r'seq = (<<.*?>>)',b,re.S)[1]))
    if s: rows.append((s,'/\\ ran = TRUE' in b,'/\\ stop = TRUE' in b))
def now(s):
    d=set();e=set();v=False
    for x in s:
        f='x' if v else '$F'
        d|={'dl_o':{'x'},'dl_redir':{'x'},'dl_abs':{'/t/x'},'dl_var':{f}}.get(x,set()); e|={'run_x':{'x'},'run_dot':{'x'},'run_y':{'y'},'run_abs':{'/t/x'},'run_var':{f}}.get(x,set()); v|=x=='setv'
    return bool(d&e)
M=T('/t',None); o=judge(['; '.join(M[x] for x in s) for s,*_ in rows])
mm=[(s,x) for (s,*_),x in zip(rows,o) if now(s)!=(x[0]!='Allow')]; print('rows',len(rows),'rule mismatch',len(mm),mm[:4])
def real(s):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(d+'/w'); os.mkdir(d+'/t'); open(d+'/pay','w').write('#!/bin/bash\necho HIT$((6*7))\n')
        m=T(d+'/t',f'cat {d}/pay'); z=subprocess.run(['bash','-c','; '.join(m[x] for x in s)],cwd=d+'/w',capture_output=True,text=True,stdin=subprocess.DEVNULL,timeout=20,env={'PATH':'/usr/bin:/bin'}); return 'HIT42' in z.stdout
with cf.ThreadPoolExecutor(12) as e: R=list(e.map(lambda r:real(r[0]),rows))
b=[(s,r,x) for (s,r,_),x in zip(rows,R) if r!=x]; print('bash oracle differs',len(b),b[:8])
print('ran',sum(r for _,r,_ in rows),'allow now',sum(r and x[0]=='Allow' for (_,r,_),x in zip(rows,o)),'| new misses',sum(r and not n for _,r,n in rows),'false stop now',sum((not r) and x[0]!='Allow' for (_,r,_),x in zip(rows,o)),'new',sum(n and not r for _,r,n in rows),[s for s,r,n in rows if n and not r][:5])
