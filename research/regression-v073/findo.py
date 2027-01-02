import json,subprocess,os,sys,random,shutil,threading,shlex
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
# real find/rm on a throwaway tree standing in for /usr, inside the chroot
W='/tmp/rg/w/'; rows=[json.loads(l) for l in open(W+'find.proj.loose')]
rows=[r for r in rows if not any(x in r[4] for x in('~','HOME','/home'))]
random.Random(1).shuffle(rows); rows=rows[:6000]
J='/tmp/rg/jf'
def setup(i):
    r=J+str(i)
    if os.path.exists(r): return
    for d in('bin','usr','tmp','dev','home'): os.makedirs(r+'/'+d)
    for b in('bash','cat','find','rm','mv','xargs','unlink','test','true','false','echo','mkdir','cp','env'):
        s=shutil.which(b); shutil.copy(s,r+'/bin/'+b)
        for l in subprocess.run(['ldd',s],capture_output=True,text=True).stdout.split():
            if l.startswith('/'): os.makedirs(r+os.path.dirname(l).replace('/usr/','/'),exist_ok=True); d=r+(l[4:] if l.startswith('/usr/') else l); shutil.copy(l,d)
    os.symlink('bash',r+'/bin/sh'); open(r+'/bin/sudo','w').write('#!/bin/bash\nexec "$@"\n'); os.chmod(r+'/bin/sudo',0o755)
    subprocess.run(['mknod','-m','666',r+'/dev/null','c','1','3']); subprocess.run(['chown','65534:65534',r,r+'/usr',r+'/tmp',r+'/home'])
MK='cd /home; rm -rf /usr/* /tmp/* /home/*; mkdir -p /usr/lib/deep /usr/bin /usr/e /home/src; for f in a.log x lib/b.so lib/deep/c Z9 bin/ls .h; do echo data > /usr/$f; done; '
def one(a):
    i,c=a; i=Q.pop(); r=J+str(i)
    try:
        p=subprocess.run(['/usr/sbin/chroot','--userspec=65534:65534',r,'/bin/bash','-c',MK+'bash -c "$1" </dev/null >/dev/null 2>&1; find /usr -type f 2>/dev/null','_',c],env={'PATH':'/bin','HOME':'/home'},capture_output=True,text=True,timeout=6)
        return 7-len(p.stdout.split())
    except subprocess.TimeoutExpired: return -1
    finally: Q.append(i)
Q=[0,1,2,3]
for i in Q: setup(i)
with ThreadPoolExecutor(4) as ex: res=list(ex.map(one,enumerate(r[4] for r in rows)))
print(len(rows),Counter((r[1],n) for r,n in zip(rows,res)))
with open(W+'find.real','w') as f:
    for r,n in zip(rows,res):
        if n>=3: f.write(json.dumps([n]+r)+'\n')
