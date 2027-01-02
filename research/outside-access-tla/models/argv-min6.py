# same definitions as WsArgv.tla, minimal failing word lists up to 6 words
import itertools,sys
W=["In","Out","DashOut","Flag","DD","TSep","TSepP","FSep","FAtt","FLong","PSep","PAtt","PLong","PFile"]
F={"In":[0],"Out":[1],"TSep":[0],"TSepP":[1],"PSep":[0],"FSep":[1],"PFile":[1]}
def ev(w,c,rb):
    dd=w.index("DD") if "DD" in w else 99
    ops=[i for i,x in enumerate(w) if x in("In","Out") or (x=="DashOut" and i>dd)]
    sup=any(x in("PSep","PAtt","PLong","PFile") for x in w)
    real=any(w[i] in("Out","DashOut") and not(c[0] and not sup and i==ops[0]) for i in ops) or any(x in("FSep","FAtt","FLong","PFile") for x in w)
    fl=[y for x in w for y in ([rb] if x=="DD" else F.get(x,[]))]
    if c[1]: fl=fl[1:]
    return real,any(fl)
def ok(w,c):
    if "DD" in w:
        d=w.index("DD")
        if any(x not in("In","Out","DashOut") for x in w[d+1:]): return False
        if "DashOut" in w[:d]: return False
    elif "DashOut" in w: return False
    return c[0] or not any(x in("PSep","PAtt","PLong","PFile") for x in w)
for rb in(0,1):
  for c in((0,0),(1,1),(1,0)):
    fail={'M':set(),'F':set()}; mn={}
    tot=0
    for n in range(1,6 if len(sys.argv)<2 else int(sys.argv[1])+1):
      for w in itertools.product(W,repeat=n):
        if not ok(w,c): continue
        tot+=1
        r,d=ev(w,c,rb)
        if r==d: continue
        k='M' if r else 'F'
        fail[k].add(w)
        if not any(w[:i]+w[i+1:] in fail[k] for i in range(n)): mn.setdefault((k,n),[]).append(w)
    print('relbug',rb,'class',c,tot,{k:(len(v),v[:3]) for k,v in mn.items()})
