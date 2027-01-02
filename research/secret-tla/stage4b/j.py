import json,subprocess,sys
def judge(cs,tool=None):
    i='\n'.join(json.dumps({"tool":"Bash","input":{"command":c}} if isinstance(c,str) else c) for c in cs)
    return [x.split('\t') for x in subprocess.run(['/path/to/ptuf/target/release/xc'],input=i,capture_output=True,text=True,env={'HOME':'/tmp/probe/home'},cwd='/tmp/probe/plain').stdout.splitlines()]
if __name__=='__main__':
    L=[l.rstrip('\n') for l in sys.stdin if l.strip()]
    for c,r in zip(L,judge(L)): print(f"{r[0]:5} {r[1][13:] if len(r)>1 else '':28} | {c}")
