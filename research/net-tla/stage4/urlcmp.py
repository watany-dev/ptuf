s=open('/tmp/u/url.py').read()
s=s.replace("M={","M={'CJK':'日本',",1).split("n=lambda")[0]
exec(s)
n=lambda h:h[:-1] if h and h.endswith('.') else h
A={"evil.com","EVIL.com.","ev%69l.com","EVIL%2ecom","169.254.169.254","2852039166","0xa9fea9fe","0251.0376.0251.0376","169.254.43518","169.254.169.254.","ok.example"}
def read(r):
    s,u,h,p,t=r
    if s=='' and (u=='u:p@' or (u=='' and p==':' and h in("evil.com","EVIL.com.","ok.example"))): return 'none'
    if h in A: return 'right'
    if h[0]=='[': return 'none' if p==':' else 'right' if h=='[::ffff:a9fe:a9fe]' else 'wrong'
    return 'wrong'
bad=[];v=0
for r,x,a,b in zip(rows,U,N,P):
    ok=r[1]!='ok.com%40'
    if (a is not None)!=ok: bad.append(('valid',x,a,b)); continue
    if not ok: continue
    v+=1; k='none' if b is None else 'right' if n(a)==b else 'wrong'
    if k!=read(r): bad.append((k,read(r),x,a,b))
print('urls',len(rows),'valid',v,'differs',len(bad),bad[:4])
