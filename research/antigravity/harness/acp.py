import sys; sys.path.insert(0,'/tmp/ag/srv')
from run import *
import select
def acp(name,dec,flags=(),settings=None):
    setup(json.dumps({"decision":dec,"reason":"PTUFREASON"})); json.dump([rc('echo hi > ran')],open(R+'/scn.json','w'))
    json.dump({"modelProvider":"gemini",**(settings or {})},open(R+'/home/.gemini/antigravity-cli/settings.json','w'))
    for f in glob.glob(R+'/ws/*'): os.path.isfile(f) and os.remove(f)
    p=subprocess.Popen([R+'/srv/agy.sh','acp',*flags],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1,env={**os.environ,'T':'14'})
    def send(o): p.stdin.write(json.dumps({"jsonrpc":"2.0",**o})+'\n'); p.stdin.flush()
    perms=[];errs=[]
    try:
        send({"id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}})
        for l in p.stdout:
            m=json.loads(l)
            if 'error' in m: errs.append(m['error'])
            if m.get('id')==1 and 'result' in m: send({"id":2,"method":"session/new","params":{"cwd":R+"/ws","mcpServers":[]}})
            elif m.get('id')==2 and 'result' in m: sid=m['result']['sessionId']; send({"id":3,"method":"session/prompt","params":{"sessionId":sid,"prompt":[{"type":"text","text":"go"}]}})
            elif m.get('method')=='session/request_permission':
                perms.append(m['params']); o=[x for x in m['params']['options'] if x['kind'].startswith('reject')][0]
                send({"id":m['id'],"result":{"outcome":{"outcome":"selected","optionId":o['optionId']}}})
            elif m.get('id')==3 or 'error' in m: break
    except Exception as e: errs.append(repr(e))
    time.sleep(.3); ran=os.path.exists(R+'/ws/ran'); p.terminate()
    print('##',name,'prompts=%d ran=%s'%(len(perms),ran), [ (x['name'],x['kind']) for q in perms for x in q['options']], 'reason' if 'PTUFREASON' in json.dumps(perms) else '', errs[:2])
S='--dangerously-skip-permissions'; W={"permissions":{"allow":["command(*)"]}}
acp('allow + skip','allow',[S]); acp('allow + always-proceed','allow',settings={"toolPermission":"always-proceed"}); acp('allow + saved *','allow',settings=W)
