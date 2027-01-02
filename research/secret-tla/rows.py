import re
for b in open('/tmp/tla/out.dump').read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = (.*)'%k,b).group(1)
    L=lambda s:re.findall(r'"([^"]*)"',s)
    print('/'.join(L(g('cwd'))) or '.', ('~/' if L(g('start'))[0] else './')+'/'.join(L(g('segs'))), int(g('bad')=='TRUE'), int(g('hit')=='TRUE'))
