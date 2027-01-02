import re,json,subprocess,os,collections,shutil
from concurrent.futures import ThreadPoolExecutor
S={"cpq":"cp z.txt q.txt","cpbin":"cp z.txt q.bin","mvbin":"mv z.txt q.bin","lnq":"ln -sf z.txt q.txt","redir":"cat z.txt > q.txt","gen":"printf '\\u200b' > q.txt","tarx":"tar cf - z.txt | tar xO > q.txt","vcat":"v=$(cat z.txt)","catz":"cat z.txt","catq":"cat q.txt","catbin":"cat q.bin","echov":'echo "$v"',"sedq":"sed -n p q.txt","clean":"rm -f q.txt","ls":"ls"}
B='/dev/shm/inv/f'; shutil.rmtree(B,ignore_errors=True); os.makedirs(B+'/h'); open(B+'/h/z.txt','w').write('a\u200bb\n')
rows=[]
for b in open('flow.dump').read().split('State ')[1:]:
    p=re.findall(r'"(\w+)"',re.search(r'/\\ prog = (<<.*?>>)',b,re.S).group(1)); t=lambda k:f'/\\ {k} = TRUE' in b
    if p: rows.append((p,t('shown'),t('ask1'),t('askn')))
def real(a):
    i,(p,*_)=a; d=f'{B}/{i}'; os.mkdir(d); open(d+'/z.txt','w').write('a\u200bb\n'); out=b''; asks=[]
    x=subprocess.run(['/bin/bash','--norc','-c','; '.join(S[s] for s in p)],cwd=d,capture_output=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'}).stdout
    shutil.rmtree(d); return b'\xe2\x80\x8b' in x
with ThreadPoolExecutor(8) as ex: R=list(ex.map(real,enumerate(rows)))
o=subprocess.run(['/tmp/w/h/target/release/h'],input='\n'.join(json.dumps({"tool":"Bash","input":{"command":'; '.join(S[s] for s in p)}}) for p,*_ in rows),capture_output=True,text=True,cwd=B+'/h').stdout.splitlines()
A=['invisible' in x for x in o]
print('rows',len(rows),'bash diff',[( '; '.join(S[s] for s in r[0]),r[1],x) for r,x in zip(rows,R) if r[1]!=x][:5],sum(r[1]!=x for r,x in zip(rows,R)))
e=[('; '.join(S[s] for s in r[0]),r[2],x) for r,x in zip(rows,A) if r[2]!=x]; print('ptuf diff',len(e),e[:8])
print('shown',sum(R),'one call missed',sum(x and not a for x,a in zip(R,A)),collections.Counter(z.split('\t')[0] for z,x,a in zip(o,R,A) if x and not a))
print('split: model-missed',sum(r[1] and not r[3] and 'echov' not in r[0] for r in rows),[r[0] for r in rows if r[1] and not r[3] and len(r[0])==2 and 'echov' not in r[0]])
