import sys; sys.path.insert(0,'/tmp/ag/srv')
from run import *
c=[rc('echo hi > ran')]; S='--dangerously-skip-permissions'
P={"permissions":{"allow":["command(echo)"]}}
W={"permissions":{"allow":["command(*)"]}}
for d in ('ask','force_ask','deny_unless_prior_grant','deny'):
    setup(json.dumps({"decision":d,"reason":"R"}))
    show(d+' +saved allow command(echo)',c,settings=P)
    show(d+' +saved allow command(*)',c,settings=W)
    show(d+' +toolPermission always-proceed',c,settings={"toolPermission":"always-proceed"})
    show(d+' +mode auto',c,['--mode','auto'])
print("==== failures (skip-permissions)")
for n,cmd in [('exit1','echo \'{"decision":"deny"}\'; exit 1'),('exit2 stderr','echo no >&2; exit 2'),('empty stdout exit0','true'),('bad json','echo nope'),('missing binary','/nonexistent/ptuf hook antigravity'),('SIGKILL','kill -9 $$'),
  ('missing+fallback','/nonexistent/ptuf hook antigravity || printf \'%s\' \'{"decision":"deny","reason":"fb"}\''),
  ('partial stdout then fallback','sh -c \'printf "{";exit 1\' || printf \'%s\' \'{"decision":"deny","reason":"fb"}\''),
  ('deny+junk before','echo log; echo \'{"decision":"deny","reason":"x"}\''),
  ('deny ok + stderr','echo warn >&2; echo \'{"decision":"deny","reason":"x"}\''),
  ('stdin unread deny','echo \'{"decision":"deny","reason":"x"}\'')]:
    setup(cmd=cmd); show(n,c,[S])
setup(cmd="sleep 20; echo '{\"decision\":\"deny\"}'",timeout=2); show('timeout 2s',c,[S])
setup(cmd="timeout 1 sleep 20 || echo '{\"decision\":\"deny\",\"reason\":\"tmo-fb\"}'",timeout=5); show('inner timeout fallback',c,[S])
