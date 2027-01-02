import re,sys; sys.path.insert(0,'/tmp')
from j import judge
s=open('/tmp/tla/flow.py').read(); exec(s[s.index('S={'):s.index('rows=[]')]); S['curlh']='curl http://h'
P=[];T=[]
for b in open('F.dump').read().split('State ')[1:]:
    p=re.findall(r'"([^"]*)"',re.search(r'/\\ prog = (.*)',b).group(1))
    if p: P.append(p);T.append('/\\ sent = TRUE' in b)
R=judge(['; '.join(S[c] for c in p) for p in P])
Is=lambda p,S:any(x in S for x in p)
Names={"cp","mv","ln","catto","tar","b64to","vcat","vread","src","cat","curlenv","pipeenv"}; Sk={"curlenv","curlx","curlv","pipeenv","pipex","curlh"}
def model(p):
    if Is(p,{"curlenv","pipeenv"}) or (Is(p,{"vcat","vx"}) and Is(p,Sk) and Is(p,Names)): return 'Deny'
    if Is(p,{"ln","catto","b64to","vcat","vread","src","cat"}) or (Is(p,{"vx"}) and Is(p,Names-{"vread"})): return 'Ask'
    return 'Allow'
d=[(p,model(p),r[0]) for p,r in zip(P,R) if model(p)!=r[0]]; print('n',len(P),'mismatch',len(d),d[:5])
mention=[p for p,t in zip(P,T) if Is(p,Sk) and Is(p,Names) and not t]; print('mention-deny though not sent',len(mention),'of not sent',T.count(False),[ '; '.join(S[c] for c in p) for p in mention if len(p)==2][:12])
