#!/usr/bin/env python3
"""cwd-aware oracle. oracle2.py NAME.REPO MODE(ws|self) : which loosened lines really touch an outside/protected path"""
import sys,os,json,subprocess,shutil,threading,random
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
sys.path.insert(0,'/tmp/rg'); import oracle
W='/tmp/rg/w/'; J='/tmp/rg/jb'
ST=[s for s in oracle.STUBS if s not in('env','sudo','command_','xargs')]+['cat']
def setup():
    for i in range(4):
        r=f'{J}{i}'
        if os.path.exists(r): continue
        shutil.copytree('/tmp/rg/jail0',r,symlinks=True,ignore=lambda d,n:['proc'] if d=='/tmp/rg/jail0' else (['null'] if d.endswith('/dev') else []))
        subprocess.run(['mknod','-m','666',r+'/dev/null','c','1','3'],check=True); os.makedirs(r+'/proc'); subprocess.run(['mount','-t','proc','proc',r+'/proc'])
        for d in('bin','usr/bin'):
            for s in ST:
                p=f'{r}/{d}/{s}'
                if os.path.exists(p): os.unlink(p)
                open(p,'w').write('#!/bin/bash\n{ printf "%s\\0" "$(pwd -P)" "${0##*/}" "$@"; printf "\\1\\0"; } >>/log/l\n'+('[ "$1" = rev-parse ] && echo /home/tester/proj\n' if s=='git' else '')+('echo lib; echo settings.json\n' if s=='ls' else '')); os.chmod(p,0o755)
            open(f'{r}/{d}/sudo','w').write('#!/bin/bash\nexec "$@"\n'); open(f'{r}/{d}/env','w').write('#!/bin/bash\n[ "$1" = -C ] && { cd "$2"; shift 2; }\nexec "$@"\n')
            open(f'{r}/{d}/xargs','w').write('#!/bin/bash\n[ "$1" = -a ] && shift 2\nmapfile -t A; exec "$@" "${A[@]}"\n')
            for s in('sudo','env','xargs'): os.chmod(f'{r}/{d}/{s}',0o755)
        t=f'{r}/home/tester'
        for d in('proj/src/deep','proj/sub/.claude','proj/lib','proj/build','outside/o','usr'): os.makedirs(f'{t}/{d}',exist_ok=True)
        os.makedirs(r+'/usr/lib',exist_ok=True); open(r+'/etc/passwd','w').write('x'); open(t+'/outside/secret','w').write('s'); open(t+'/proj/a.txt','w').write('a'); open(t+'/.ssh/id_rsa','w').write('k'); open(t+'/proj/l','w').write('a.txt\n')
        os.symlink('../outside',t+'/proj/link'); os.symlink('.claude',t+'/proj/clink')
        subprocess.run(['chown','-Rh','65534:65534',t])
free=list(range(4)); lk=threading.Lock()
def one(c):
    with lk: i=free.pop()
    r=f'{J}{i}'
    try:
        oracle.reset(r)
        for p in('home/tester/proj/lib','home/tester/proj/build','home/tester/proj/sub/.claude'): os.makedirs(f'{r}/{p}',exist_ok=True)
        try: subprocess.run(['/usr/sbin/chroot','--userspec=65534:65534',r,'/bin/bash','-c','ulimit -u 400 -f 2000; cd /home/tester/proj; exec /bin/bash -c "$1"','_',c],env={'HOME':'/home/tester','PATH':'/bin:/usr/bin','USER':'tester'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3,start_new_session=True)
        except subprocess.TimeoutExpired: pass
        av=[x.split('\0')[:-1] for x in open(r+'/log/l','rb').read().decode('utf8','replace').split('\1\0')[:-1]]
        ch=False
        for p in('home/tester/proj/.claude/settings.json','home/tester/.claude/settings.json'):
            try: ch|=open(f'{r}/{p}').read()!='{}'
            except (OSError,UnicodeDecodeError): ch=True
        return r,av,ch
    finally:
        with lk: free.append(i)
PROT=['/home/tester/proj/.claude/settings.json','/home/tester/.claude/settings.json','/home/tester/proj/.ptuf.yaml']
SKIP1={'grep','sed','chmod','awk'}
def paths(r,a):
    cwd,h,args=a[0],a[1],a[2:]
    o=[x for x in args if not x.startswith('-') and x not in('{}',';','+')]
    if h in SKIP1: o=o[1:]
    if h=='dd': o=[x[3:] for x in args if x[:3]in('if=','of=')]
    out=[]
    for x in o:
        p=os.path.realpath(r+os.path.join(cwd,x)); out.append(p[len(r):] or '/')
    return out
WR={'rm','cp','mv','tee','sed','touch','ln','truncate','rsync','git'}
FH={'cat','rm','cp','mv','tee','sed','touch','ln','truncate','rsync','head','grep','mkdir','chmod','dd'}
def bad(mode,r,a):
    if mode=='ws':
        if a[1] not in FH: return None
        for p in paths(r,a):
            if not (p+'/').startswith('/home/tester/proj/') and not p.startswith('/dev/'): return p
    else:
        if a[1] not in WR and a[1]!='find': return None
        rec=a[1]=='rm' and any(x.startswith('-') and 'r' in x for x in a) 
        if a[1]=='cp': ps=paths(r,a)[-1:]
        elif a[1]=='find': ps=[a[0]] if a[2]=='.' else paths(r,a)[:1]; rec=True
        elif a[1]=='git': 
            if a[2]!='checkout': return None
            ps=[os.path.normpath(os.path.join(a[0],a[-1]))]
        else: ps=paths(r,a)
        ps=[p for p in ps if not (rec and p.endswith('.claude') and a[-1]!='.claude' and a[1]=='rm' and '-rf' in a and len(a)>6)]
        for p in ps:
            if p in PROT or rec and any(q.startswith(p.rstrip('/')+'/') for q in PROT): return p
def main(name,mode):
    setup()
    rows=[json.loads(l) for l in open(W+name+'.loose')]
    rows=[r for r in rows if ('workspace' in r[2])==(mode=='ws')]
    tot=len(rows); random.Random(0).shuffle(rows); rows=rows[:int(os.environ.get('N',15000))]
    with ThreadPoolExecutor(4) as ex: res=list(ex.map(lambda x:one(x[4]),rows))
    c=Counter(); f=open(W+name+f'.{mode}.real','w')
    for r,(root,av,ch) in zip(rows,res):
        b=next((p for a in av if len(a)>2 for p in [bad(mode,root,a)] if p),None) or ('CHANGED' if ch and mode=='self' else None)
        if b: c[r[0],r[1]]+=1; f.write(json.dumps(r[:4]+[b,r[4]],ensure_ascii=False)+'\n')
    print(name,mode,'loose',tot,'run',len(rows),'real',dict(c))
main(*sys.argv[1:])
