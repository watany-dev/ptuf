import re,sys,collections; sys.path.insert(0,'/tmp/p')
from j import judge
U='http://h/i.sh'
T=dict(dl_o=f'curl {U} -o x',dl_redir=f'curl {U} > x',dl_tee=f'curl {U} | tee x',dl_abs=f'curl {U} -o /t/x',cp='cp x y',mv='mv x y',append='cat x >> y',cd='cd /t',run_x='bash x',run_y='bash y',run_abs='bash /t/x',run_dot='./x',run_stdin='bash < x',run_pipe='cat x | bash',run_subst='bash -c "$(cat x)"',run_opt='bash -o pipefail x')
rows=[]
for b in open('d4.dump').read().split('State ')[1:]:
    s=re.findall(r'"(\w+)"',re.search(r'seq = (<<.*?>>)',b,re.S).group(1)); rows.append((s,'ran = TRUE' in b))
rows=[r for r in rows if r[0]]
o=judge(['; '.join(T[x] for x in s) for s,_ in rows])
def dec(s):
    S=set(s); d=({'x'} if S&{'dl_o','dl_redir'} else set())|({'/t/x'} if 'dl_abs' in S else set())
    e=({'x'} if S&{'run_x','run_dot'} else set())|({'y'} if 'run_y' in S else set())|({'/t/x'} if 'run_abs' in S else set())
    return 'Ask' if d&e or S&{'run_pipe','run_subst'} else 'Allow'
mm=[(s,x) for (s,_),x in zip(rows,o) if dec(s)!=x[0]]
print('rows',len(rows),'model/impl mismatch',len(mm),mm[:5])
for n in (3,4):
    R=[(s,r,x[0]) for (s,r),x in zip(rows,o) if len(s)<=n]
    print('len<=',n,'total',len(R),'ran',sum(r for _,r,_ in R),'ran&allow',sum(r and d=='Allow' for _,r,d in R),'notran&stop',sum((not r) and d!='Allow' and not set(s)&{'run_pipe','run_subst'} for s,r,d in R))
m=[s for s,r in rows if r and dec(s)=='Allow' and len(s)<=3]
print(collections.Counter(tuple(s) for s in m if len(s)==2).keys()); print([s for s in m if len(s)==3][:0])
fs=[s for (s,r),x in zip(rows,o) if not r and x[0]!='Allow' and len(s)==2 and not set(s)&{'run_pipe','run_subst'}]; print('false',fs)
