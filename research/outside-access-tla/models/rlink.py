import sys,re,os,collections; sys.path.insert(0,'/tmp/w')
from fx import Fx
fx=Fx(files=('out/s.txt','ws/out/s.txt','ws/s.txt','ws/sub/s.txt','ws/sub/deep/s.txt'))
L=lambda s:re.findall(r'"(\w+|\.\.)"',s); C=[]
for l in open('/tmp/w/link/Dump.out'):
    l=l.strip().strip('"').replace('\\"','"'); m=re.match(r'<<"C", <<(.*?)>>, <<(.*?)>>, <<(.*?)>>, (TRUE|FALSE), (TRUE|FALSE)>>',l)
    if not m: continue
    t,at,cwd=L(m[1]),'/'.join(L(m[2])),'/'.join(L(m[3])); ln=os.path.normpath(os.path.join(os.path.relpath(at,cwd),'lk'))
    for n,c in (('ln+read',f'ln -s {"/".join(t)} {ln} && cat {ln}/s.txt'),('ln+write',f'ln -s {"/".join(t)} {ln}; echo x > {ln}/s.txt')):
        C.append((n,m[4]=='TRUE',cwd,c))
R=fx.judge([(c[2],'Bash',{'command':c[3]}) for c in C]); k=collections.Counter(); ex={}
for (n,ins,cwd,c),(d,r,j) in zip(C,R):
    v='MISS' if not ins and d=='allow' else 'FALSE' if ins and d!='allow' else 'ok'; k[(n,v)]+=1; ex.setdefault((n,v),[]).append((cwd,c,j.replace(fx.R,'')))
print(len(C),dict(k))
for a,b in ex.items():
    if a[1]!='ok': print(a,*sorted(b,key=lambda x:len(x[1]))[:3],sep='\n   ')
