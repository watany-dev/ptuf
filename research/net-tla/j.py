import json,subprocess
def judge(cmds,tool="Bash"):
    inp='\n'.join(json.dumps({"tool":tool,"input":{"command":c}}) for c in cmds)
    o=subprocess.run(['/tmp/h/target/release/xc'],input=inp,capture_output=True,text=True,cwd='/tmp/p',env={'HOME':'/home/u'})
    r=[tuple(x.split('\t')) for x in o.stdout.splitlines()]
    assert len(r)==len(cmds),o.stderr[-500:]
    return r
