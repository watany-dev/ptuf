#!/usr/bin/env python3
"""cmp.py NAME [repo...]: run w/NAME.jsonl through both, write w/NAME.REPO.{loose,strict}"""
import sys,subprocess,json,os
from collections import Counter,defaultdict
W='/tmp/rg/w/'; R={'Allow':0,'Monitor':1,'Ask':2,'Deny':3,'PANIC':9}
OLD=os.environ.get('OLD','/tmp/rg/t-old/release/examples/drv'); NEW=os.environ.get('NEW','/tmp/rg/t-new/release/examples/drv')
def run(name,repo):
    ps=[]
    for v,b in(('old',OLD),('new',NEW)):
        ps.append(subprocess.Popen([b,f'/home/tester/{repo}',W+name+'.jsonl',W+f'{name}.{repo}.{v}','2'],cwd=f'/home/tester/{repo}',env={'HOME':'/home/tester','PATH':'/usr/bin:/bin','USER':'tester'}))
    for p in ps: assert p.wait()==0
    ins=open(W+name+'.jsonl').read().split('\n')[:-1]
    o=[l.split('\t') for l in open(W+f'{name}.{repo}.old').read().split('\n')[:-1]]
    n=[l.split('\t') for l in open(W+f'{name}.{repo}.new').read().split('\n')[:-1]]
    assert len(ins)==len(o)==len(n),(len(ins),len(o),len(n))
    c=Counter(); L=open(W+f'{name}.{repo}.loose','w'); S=open(W+f'{name}.{repo}.strict','w'); g=defaultdict(list)
    slow=[]
    for i,a,b in zip(ins,o,n):
        c[a[0],b[0]]+=1
        if b[0]=='PANIC' or int(b[2])>200000 and int(b[2])>5*int(a[2]): slow.append((b[0],int(a[2]),int(b[2]),i[:200]))
        if R[b[0]]==R[a[0]]: continue
        d=json.loads(i); t=d['tool_input'].get('command') if d['tool_name']=='Bash' and len(d['tool_input'])==1 else i
        row=json.dumps([a[0],b[0],a[1],b[1],t],ensure_ascii=False)
        if R[b[0]]<R[a[0]]: L.write(row+'\n'); g[a[0],b[0],a[1],b[1]].append(t)
        else: S.write(row+'\n')
    print('==',name,repo,len(ins),dict((f'{k[0]}>{k[1]}',v) for k,v in sorted(c.items())))
    for k,v in sorted(g.items(),key=lambda x:-len(x[1])): print('  LOOSE',*k,len(v))
    for s in slow[:8]: print('  SLOW/PANIC',s)
if __name__=='__main__':
    for r in sys.argv[2:] or ['proj','full']: run(sys.argv[1],r)
