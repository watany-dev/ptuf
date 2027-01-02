"""Fixture + batch judge. No judged command is ever run."""
import json,os,subprocess,tempfile
from concurrent.futures import ThreadPoolExecutor
CFG='version: 1\npacks:\n  core.workspace:\n    enabled: true\n'+''.join(f'  {p}:\n    enabled: false\n' for p in ('core.git','core.secrets','core.filesystem','core.engine','core.network'))
class Fx:
    def __init__(s,files=(),dirs=(),links=()):
        s.R=os.path.realpath(tempfile.mkdtemp(dir='/tmp/w',prefix='fx'))
        for d in ('ws','out','home',*dirs): os.makedirs(s.j(d),exist_ok=True)
        for f in files: os.makedirs(os.path.dirname(s.j(f)),exist_ok=True); open(s.j(f),'w').write('x\n')
        for l,t in links: os.symlink(t.replace('@',s.R),s.j(l))
        subprocess.run(['git','init','-q',s.j('ws')],check=True)
        open(s.j('ws/.ptuf.yaml'),'w').write(CFG)
    def j(s,*a): return os.path.join(s.R,*a)
    def judge(s,cases): # (dir, tool, input)
        n=4; L=[json.dumps({'dir':s.j(d),'tool':t,'input':i}) for d,t,i in cases]
        env=dict(os.environ,HOME=s.j('home'))
        def go(k):
            r=subprocess.run(['/tmp/w/batch/target/release/batch'],input='\n'.join(L[k::n]),env=env,capture_output=True,text=True)
            assert r.returncode==0,r.stderr[-500:]
            return [l.split('\t') for l in r.stdout.splitlines()]
        out=[None]*len(L)
        with ThreadPoolExecutor(n) as ex:
            for k,res in enumerate(ex.map(go,range(n))): out[k::n]=res
        return out
