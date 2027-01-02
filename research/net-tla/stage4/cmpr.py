import json,sys; sys.path.insert(0,'/tmp/p')
from j import judge
CX={"-o x","-ox","-sSo x","--output x"};CB={"--output=x","--out x"};CR={"-O","-sO"};WS={"-O x","-Ox","--output-document=x"};WX=WS|{"-qO x","-qOx","--output-doc=x"};WP={"-P d","-Pd","--directory-prefix=d"}
def saved(t,o,l):
    if t=='curl':
        if set(o)&CB: return ''
        p='d/' if '--output-dir d' in o else ''; s=[x for x in o if x in CX|CR]
        return p+('x' if s[0] in CX else 'i.sh') if s else p+'i.sh' if l and '--remote-name-all' in o else ''
    return 'x' if set(o)&WX else 'd/i.sh' if set(o)&WP else 'i.sh'
def rec(t,o,sc):
    e=({'x'} if set(o)&(CX|{'--output=x'}) else set()) if t=='curl' else ({'x'} if set(o)&WS else set())|({'log'} if '-o log' in o else set())
    return e or ({'i.sh'} if sc and (t=='wget' or set(o)&CR) else set())
D=json.load(open('real.json')); b=[(r,f,saved(r[0],r[1],r[2])) for r,f in D if (f[0] if f else '')!=saved(r[0],r[1],r[2])]; print('saved model vs real tool',len(D),'differs',len(b),b[:6])
q=[]
for (t,o,l,s),_ in D:
    u=('http://' if s else '')+'h/i.sh'; c=' '.join([t]+([*o,u] if l else [u,*o]))
    for f in('x','i.sh','log','d/x','d/i.sh'): q.append((c+f'; bash {f}',f in rec(t,o,s)))
j=judge([c for c,_ in q]); m=[(c,e,x) for (c,e),x in zip(q,j) if e!=(x[0]!='Allow')]; print('rule model vs ptuf',len(q),'differs',len(m),m[:6])
