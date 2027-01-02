import sys; sys.path.insert(0,'/tmp/ag/srv')
from run import *
c=[rc('echo hi > ran; pwd')]
S='--dangerously-skip-permissions'
setup('{"decision":"allow"}'); h=show('allow',c); print(h)
show('allow+skip',c,[S])
for d in ('deny','ask','force_ask','auto_approve','bogus'):
    setup(json.dumps({"decision":d,"reason":"R"})); show(d,c); show(d+'+skip',c,[S])
