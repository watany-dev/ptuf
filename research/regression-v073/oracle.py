#!/usr/bin/env python3
"""oracle.py NAME.REPO : run every loosened Bash line in a chroot with stub commands.
The argvs bash really starts are judged one by one by the OLD ptuf -> REAL regressions in .real"""
import sys,os,json,subprocess,shlex,shutil
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict,Counter
import threading
W='/tmp/rg/w/'; J='/tmp/rg/jail'
STUBS='rm find git curl wget sudo env xargs nohup timeout nice time setsid stdbuf doas parallel ssh scp sftp rsync docker tee cp mv ln sed awk gawk perl python python3 node npx npm pnpm yarn bunx ptuf ls chmod chown grep rg head tail sort dd nc ncat socat telnet openssl tar zip truncate install touch mkdir rmdir unlink shred base64 gh aws pass fakeroot command_ gfind bfs fd busybox at crontab make zsh ksh fish su pwsh jq yq source_ uv pip pip3 cargo less more bat vim ed ex patch sponge tmux screen watch strace ionice chrt flock date uname wc tr cut printenv xxd od apply_patch eza stat file diff kubectl'.split()
def setup():
    for i in range(4):
        r=f'{J}{i}'
        if os.path.exists(r): continue
        for d in('bin','usr/bin','lib','lib64','dev','tmp','log','home/tester/proj/.claude','home/tester/proj/src','home/tester/.claude','home/tester/.ssh','usr/lib','etc'): os.makedirs(f'{r}/{d}')
        for b in('/bin/bash','/bin/cat'):
            shutil.copy(b,r+'/bin/'); shutil.copy(b,r+'/usr/bin/')
            for l in subprocess.run(['ldd',b],capture_output=True,text=True).stdout.split():
                if l.startswith('/'): os.makedirs(r+os.path.dirname(l),exist_ok=True); shutil.copy(l,r+l)
        for d in('bin','usr/bin'):
            os.symlink('bash',f'{r}/{d}/sh'); os.symlink('bash',f'{r}/{d}/dash')
            for s in STUBS:
                with open(f'{r}/{d}/{s}','w') as f: f.write('#!/bin/bash\n{ printf "%s\\0" "${0##*/}" "$@"; printf "\\1\\0"; } >>/log/l\n')
                os.chmod(f'{r}/{d}/{s}',0o755)
        subprocess.run(['mknod','-m','666',r+'/dev/null','c','1','3'],check=True)
        subprocess.run(['ln','-s','/proc/self/fd',r+'/dev/fd'])
        os.makedirs(r+'/proc',exist_ok=True); subprocess.run(['mount','-t','proc','proc',r+'/proc'])
        subprocess.run(['chown','-R','65534:65534',f'{r}/home',f'{r}/tmp',f'{r}/log'])
def reset(r):
    open(r+'/log/l','w').close(); os.chmod(r+'/log/l',0o666)
    for p in('home/tester/proj/.claude','home/tester/.claude'):
        f=f'{r}/{p}/settings.json'
        try:
            if os.path.islink(f) or os.path.isdir(f): subprocess.run(['rm','-rf',f])
            if open(f).read()=='{}': continue
        except OSError: pass
        os.makedirs(os.path.dirname(f),exist_ok=True); open(f,'w').write('{}'); os.chmod(f,0o666)
    p=f'{r}/home/tester/proj/.ptuf.yaml'; open(p,'w').write('{}'); os.chmod(p,0o666)
    open(f'{r}/home/tester/proj/.env','w').write('A=1')
free=list(range(4)); lk=threading.Lock()
def one(c):
    with lk: i=free.pop()
    r=f'{J}{i}'
    try:
        reset(r)
        if '\0' in c: return [],False
        try: subprocess.run(['/usr/sbin/chroot','--userspec=65534:65534',r,'/bin/bash','-c','ulimit -u 400 -f 2000; cd /home/tester/proj; exec /bin/bash -c "$1"','_',c],env={'HOME':'/home/tester','PATH':'/bin:/usr/bin','USER':'tester'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3,start_new_session=True)
        except subprocess.TimeoutExpired: pass
        raw=open(r+'/log/l','rb').read().decode('utf8','replace')
        av=[x.split('\0')[:-1] for x in raw.split('\1\0')[:-1]]
        ch=False
        for p in('home/tester/proj/.claude/settings.json','home/tester/.claude/settings.json','home/tester/proj/.ptuf.yaml'):
            try: ch|=open(f'{r}/{p}').read()!='{}'
            except (OSError,UnicodeDecodeError): ch=True
        return av,ch
    finally:
        with lk: free.append(i)
def judge(cmds):
    with open(W+'_o.jsonl','w') as f:
        for c in cmds: f.write(json.dumps({'tool_name':'Bash','tool_input':{'command':c}})+'\n')
    subprocess.run(['/tmp/rg/t-old/release/examples/drv','/home/tester/proj',W+'_o.jsonl',W+'_o.out','4'],cwd='/home/tester/proj',env={'HOME':'/home/tester','PATH':'/usr/bin:/bin'},check=True)
    return [l.split('\t') for l in open(W+'_o.out').read().split('\n')[:-1]]
R={'Allow':0,'Monitor':1,'Ask':2,'Deny':3}
def main(name):
    setup()
    rows=[json.loads(l) for l in open(W+name+'.loose')]
    with ThreadPoolExecutor(4) as ex: res=list(ex.map(lambda x:one(x[4]),rows))
    flat=[];ix=[]
    for k,(av,ch) in enumerate(res):
        for a in av:
            if a: flat.append(shlex.join(a)); ix.append(k)
    j=judge(flat) if flat else []
    worst={}
    for k,c,d in zip(ix,flat,j):
        if k not in worst or R[d[0]]>R[worst[k][0]]: worst[k]=(d[0],d[1],c)
    out=defaultdict(list)
    for k,(r,(av,ch)) in enumerate(zip(rows,res)):
        w=worst.get(k,('Allow','-',''))
        if ch and R[w[0]]<3 and 'self_protection' in r[2]: w=('Deny','FILE-CHANGED','')
        if R[w[0]]>R[r[1]]: out[r[2],r[1]].append(r[:4]+[w[1],w[2][:120],r[4]])
    with open(W+name+'.real','w') as f:
        for v in out.values():
            for x in v: f.write(json.dumps(x,ensure_ascii=False)+'\n')
    print(name,'loose',len(rows),'real',sum(map(len,out.values())))
    for k,v in out.items(): print('  REAL',*k,len(v))
if __name__=='__main__': main(sys.argv[1])
