import sys,json,subprocess
# chk.py repo < lines(json strings or raw, \n escapes ok)
repo=sys.argv[1]; cs=[l.rstrip('\n').encode().decode('unicode_escape').encode('latin1').decode('utf8') for l in sys.stdin if l.strip()]
open('/tmp/rg/w/_c.jsonl','w').write(''.join(json.dumps({'tool_name':'Bash','tool_input':{'command':c}})+'\n' for c in cs))
r=[]
for v in('old','new'):
    subprocess.run([f'/tmp/rg/t-{v}/release/examples/drv',f'/home/tester/{repo}','/tmp/rg/w/_c.jsonl','/tmp/rg/w/_c.'+v,'1'],cwd=f'/home/tester/{repo}',env={'HOME':'/home/tester','PATH':'/usr/bin:/bin'},check=True)
    r.append([l.split('\t') for l in open('/tmp/rg/w/_c.'+v).read().split('\n')])
for c,a,b in zip(cs,*r): print(('** ' if a[0]!=b[0] else '   ')+f'{a[0]:6}{b[0]:6}{b[1].split(".")[-1]:28}{c!r}')
