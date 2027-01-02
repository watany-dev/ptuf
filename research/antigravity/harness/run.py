import json,subprocess,os,glob,sys,time
R='/tmp/ag'
def rc(cmd): return ["run_command",{"CommandLine":cmd,"WaitMsBeforeAsync":5000,"toolSummary":"Probe"}]
def setup(reply=None,cmd=None,timeout=5,matcher="*",where='global',extra=None):
    for f in (R+'/home/.gemini/config/hooks.json',R+'/ws/.agents/hooks.json'):
        if os.path.exists(f): os.remove(f)
    if reply is not None: open(R+'/reply','w').write(reply)
    h={"probe":{"PreToolUse":[{"matcher":matcher,"hooks":[{"type":"command","command":cmd or R+'/srv/hook.sh',"timeout":timeout}]}]}}
    if extra: h.update(extra)
    p=R+('/home/.gemini/config/hooks.json' if where=='global' else '/ws/.agents/hooks.json')
    os.makedirs(os.path.dirname(p),exist_ok=True); json.dump(h,open(p,'w'))
def run(calls,flags=(),settings=None,T=60):
    json.dump(calls,open(R+'/scn.json','w'))
    for f in ('hook.log',): 
        if os.path.exists(R+'/'+f): os.remove(R+'/'+f)
    for f in glob.glob(R+'/ws/*'): 
        if os.path.isfile(f): os.remove(f)
    json.dump({"modelProvider":"gemini",**(settings or {})},open(R+'/home/.gemini/antigravity-cli/settings.json','w'))
    off=os.path.getsize(R+'/req.log'); t=time.time()
    p=subprocess.run([R+'/srv/agy.sh','--no-server','-p','go','--output-format','json','--log-file',R+'/agy.log',*flags],capture_output=True,text=True,env={**os.environ,'T':str(T)},stdin=subprocess.DEVNULL)
    dt=time.time()-t
    f=open(R+'/req.log');f.seek(off);L=[l for l in f if l.startswith('POST')]
    res=[]
    if L:
        r=json.loads(L[-1].split(' ',2)[2])
        res=[json.dumps(x['functionResponse']['response'])[:400] for c in r['contents'] for x in c.get('parts',[]) if 'functionResponse' in x]
    hl=open(R+'/hook.log').read() if os.path.exists(R+'/hook.log') else ''
    return dict(rc=p.returncode,dt=round(dt,1),hooks=hl.count('--- cwd'),ran=sorted(os.path.basename(x) for x in glob.glob(R+'/ws/*')),res=res,out=p.stdout[:200],err=p.stderr[:300]),hl
def show(name,*a,**k):
    r,h=run(*a,**k); print('##',name); print('  hooks=%d files=%s rc=%d %ss'%(r['hooks'],r['ran'],r['rc'],r['dt'])); [print('  ->',x) for x in r['res']]; 
    if r['err']: print('  err',r['err'])
    return h
