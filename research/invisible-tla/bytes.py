import re,json,subprocess,os,collections
d='/dev/shm/inv/b'; os.makedirs(d,exist_ok=True); rows=[]
for i,b in enumerate(open('bytes.dump').read().split('State ')[1:]):
    g=lambda k:re.search(r'/\\ %s = "?(\w+)'%k,b).group(1)
    n,x,t,p,e=int(g('nul')),int(g('bad')),int(g('txt')),g('pos'),g('enc')
    if e=='utf8':
        T=b'A'*t+b'\0'*n+b'\xff'*x; Z='\u200b'.encode(); k={'first':0,'mid':t//2,'last':len(T)}[p]; data=T[:k]+Z+T[k:]
    else:
        k={'first':0,'mid':t//2,'last':t}[p]; data=('A'*k+'\u200b'+'A'*(t-k)).encode('utf-16-'+e[-2:]); data=(b'\xff\xfe' if e=='utf16le' else b'\xfe\xff')+data
    f=f'{d}/{i}.txt'; open(f,'wb').write(data)
    junk=n+x if e=='utf8' else t+2; ln=len(data)
    rows.append((f,(n,x,t,p,e),not(junk>=8 and junk*10>=ln)))
o=subprocess.run(['/tmp/w/h/target/release/h'],input='\n'.join(json.dumps({"tool":"Read","input":{"file_path":f}}) for f,_,_ in rows),capture_output=True,text=True).stdout.splitlines()
A=['invisible' in x for x in o]
df=[(r[1],r[2],a) for r,a in zip(rows,A) if r[2]!=a]
print('bytes rows',len(rows),'model diff',len(df),df[:6]); print('not asked',A.count(False),collections.Counter(r[1][4] for r,a in zip(rows,A) if not a))
print('min junk miss',min((r[1] for r,a in zip(rows,A) if not a and r[1][4]=='utf8' and r[1][2]>=60),key=lambda q:q[0]+q[1]))
import shutil; shutil.rmtree(d)
