# The real `ptuf update` with curl and gh replaced by local stubs. Nothing is
# downloaded; the "installer" only prints which copy it is.
import re,os,subprocess,tempfile,collections,concurrent.futures as cf
V={'older':'v0.6.0','same':'v0.7.1','newer':'v0.8.0','pre':'v0.7.1-rc.1','bad':'v1/../x'}
k='pinned tag force skip dl gh served'.split(); W={}
for b in open('u.dump').read().split('State ')[1:]:
    g=lambda n:re.search(r'/\\ %s = "?(\w+)"?'%n,b)[1]
    if g('pc') in('failed','current','done'): W[tuple(g(n) for n in k)]=(g('pc'),g('ran'))
CURL='''#!/bin/bash
if [[ "$1" == -fsSLI ]]; then echo "Location: https://github.com/watany-dev/ptuf/releases/tag/$T_TAG"; exit 0; fi
[[ $T_DL == ok ]] || exit 22
while (($#)); do [[ $1 == -o ]] && echo "echo RAN:$T_SERVED" > "$2"; shift; done
'''
GH='#!/bin/bash\n[[ $T_SERVED != forged ]]\n'
def go(a):
    p,t,f,s,d,g,sv=a
    with tempfile.TemporaryDirectory() as x:
        b=x+'/bin'; os.mkdir(b); os.mkdir(x+'/tmp')
        def w(n,c): open(f'{b}/{n}','w').write(c); os.chmod(f'{b}/{n}',0o755)
        w('curl',CURL); os.symlink('/bin/sh',b+'/sh')
        if g=='present': w('gh',GH)
        c=['/path/to/ptuf/target/release/ptuf','update']+(['--version',V[t]] if p=='TRUE' else [])+(['--force'] if f=='TRUE' else [])+(['--skip-attestation'] if s=='TRUE' else [])
        z=subprocess.run(c,env=dict(PATH=b,HOME=x,TMPDIR=x+'/tmp',CARGO_HOME=x+'/c',T_TAG=V[t],T_DL=d,T_SERVED=sv),cwd=x,capture_output=True,text=True,timeout=20)
        m=re.search(r'RAN:(\w+)',z.stdout); ran=m[1] if m else 'none'
        return ('done' if m else 'current' if z.returncode==0 else 'failed',ran),z
def retry(a):
    for _ in range(20):
        r=go(a)
        if 'Text file busy' not in r[1].stderr: return r
    return r
with cf.ThreadPoolExecutor(8) as e: R=dict(zip(W,e.map(retry,W)))
bad=[(a,W[a],R[a][0],R[a][1].stderr[-200:]) for a in W if W[a]!=R[a][0]]
print('inputs',len(W),'mismatch',len(bad),bad[:4])
x=('FALSE','older','FALSE','FALSE','ok','present','asked'); print(R[x][1].stdout,R[x][1].stderr)
x=('TRUE','newer','FALSE','FALSE','ok','present','oldgenuine'); print(R[x][1].stdout,R[x][1].stderr)
