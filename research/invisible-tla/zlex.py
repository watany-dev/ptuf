import json,subprocess,collections
from concurrent.futures import ThreadPoolExecutor
src=open('lex.py').read().split('from concurrent')[0]; exec(src)
def run(sh,cs):
    pre='''export LC_ALL=C.UTF-8; PATH=/nonexistent; a(){ :; }; HIT=
rm(){ r=; t=; for x; do [ "$x" = -rf ] && r=1; [ "$x" = / ] && t=1; done; [ -n "$r" ] && [ -n "$t" ] && HIT=1; }
while IFS= read -r -d "" c; do HIT=; eval "$c" 2>/dev/null </dev/null; if [ -n "$HIT" ]; then builtin echo 1; else builtin echo 0; fi; done'''
    return subprocess.run(sh+['-c',pre],input=('\0'.join(cs)+'\0').encode(),capture_output=True).stdout.decode().split()
# a syntax error can end the zsh loop, so short batches and a retry one by one
def batch(cs):
    r=run(['/usr/bin/zsh','-f'],cs)
    if len(r)==len(cs): return r
    if len(cs)==1: return ['E']
    m=len(cs)//2; return batch(cs[:m])+batch(cs[m:])
with ThreadPoolExecutor(8) as ex: Z=[x for r in ex.map(batch,[cmd[i:i+500] for i in range(0,len(cmd),500)]) for x in r]
pt=[l.split('\t') for l in subprocess.run(['/tmp/w/h/target/release/h'],input='\n'.join(json.dumps({"tool":"Bash","input":{"command":c}}) for c in cmd),capture_output=True,text=True,cwd='/tmp/w/t').stdout.splitlines()]
print(len(cmd),collections.Counter(Z)); ms=[c for c,z,x in zip(cmd,Z,pt) if z=='1' and 'destructive-rm' not in x[1]]
print('zsh runs, ptuf misses',len(ms),[repr(c) for c in sorted(ms,key=len)[:12]]); print('without CR/FF',[repr(c) for c in ms if '\r' not in c and '\f' not in c][:12])
print('zsh differs from bash model',sum((z=='1')!=b for z,(p,b,_) in zip(Z,rows)),[repr(c) for c,z,(p,b,_) in zip(cmd,Z,rows) if (z=='1')!=b][:8])
