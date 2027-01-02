import sys, re, subprocess, collections, os
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, '/tmp/w')
F = {  # fragments: each is a complete harmless command list ending in a newline
 'sqclose': ": ')'\n", 'dqclose': ': ")"\n', 'sqopen': ": '('\n", 'dqopen': ': "("\n', 'escclose': ': \\)\n', 'escsq': ": \\'\n", 'escdq': ': \\"\n',
 'cmtclose': ': # a ) b\n', 'cmtsq': ": # it's\n", 'cmtdq': ': # a " b\n', 'cmtopen': ': # a ( b\n', 'cmtbt': ': # a $( b\n', 'hashword': ': a#b\n',
 'case': 'case a in a) :;; esac\n', 'casep': 'case a in (a) :;; esac\n', 'case2': 'case a in b|c) :;; *) :;; esac\n',
 'hdsq': "cat <<H >x\nit's\nH\n", 'hddq': 'cat <<H >x\na " b\nH\n', 'hdclose': 'cat <<H >x\na ) b\nH\n', 'hdopen': 'cat <<H >x\na ( b\nH\n',
 'hqsq': "cat <<'H' >x\nit's\nH\n", 'hqclose': "cat <<'H' >x\na ) b\nH\n", 'hqsmile': "cat <<'H' >x\nit's :)\nH\n", 'hdash': "cat <<-H >x\n\tit's )\n\tH\n",
 'pclose': ': "${X#)}"\n', 'pdef': ': ${X:-")"}\n', 'ansi': ": $'\\''\n", 'ansiclose': ": $')'\n", 'arith': ': $((1<<2))\n', 'arithcmd': '((1<<2))\n',
 'sub': ': $(: ")")\n', 'bt': ": `: ')'`\n", 'subshell': '(:)\n', 'func': 'f() { :; }\n', 'psub': ': <(:)\n', 'regex': '[[ a =~ (a|b) ]]\n', 'arr': 'A=(1 2)\n',
}
def car(c, b, after):
    a = ('\n' + after) if after else ''
    return {'bare': f'V=$({b}){a}', 'dq': f'V="$({b})"{a}', 'hdoc': f'cat <<Z >x\n$({b})\nZ{a}', 'dqdq': f'V="$(echo "$({b})")"{a}',
            'hdocdq': f'cat <<Z >x\n"$({b})"\nZ{a}', 'param': f'V="${{N:-$({b})}}"{a}', 'psub': f'cat <({b}) >x{a}', 'arg': f'echo a"b$({b})c" d >x{a}'}[c]
CAR = ['bare', 'dq', 'hdoc', 'dqdq', 'hdocdq', 'param', 'psub', 'arg']
def build(f, c, p, acc):
    b = ''.join(F[x] for x in f)
    if p == 'after': return car(c, acc, '').replace(acc, b + acc + '\n') if False else car(c, b + acc + '\n', '')
    if p == 'before': return car(c, acc + '\n' + b, '')
    return car(c, b or ':\n', acc)
if __name__ == '__main__':
    q = lambda s: '{' + ','.join('"%s"' % x for x in s) + '}'
    open('/tmp/w/ctx/P.cfg', 'w').write(f'SPECIFICATION Spec\nCONSTANTS Frag = {q(F)}\n Carrier = {q(CAR)}\n Pos = {{"after","before","outside"}}\nINVARIANT Dump\n')
    os.chdir('/tmp/w/ctx')
    o = subprocess.run(['java', '-cp', 'tla.jar', 'tlc2.TLC', '-deadlock', '-metadir', '/tmp/w/ctx/mP', '-config', 'P.cfg', 'WsParen.tla'], capture_output=True, text=True).stdout
    S = []
    for l in o.splitlines():
        m = re.match(r'"<<\\"C\\", <<(.*?)>>, \\"(\w+)\\", \\"(\w+)\\">>"', l)
        if m: S.append((tuple(re.findall(r'\\"(\w+)\\"', m[1])), m[2], m[3]))
    print(len(S), 'cases')
    from fx import Fx
    fx = Fx(files=('ws/in.txt', 'out/s.txt')); O = fx.j('out/s.txt')
    # oracle: does bash reach a harmless marker at that position?
    def oracle(s):
        t = build(*s, 'echo MARK >&7')
        r = subprocess.run(['bash', '--norc', '-c', 'exec 7>&1; ' + t], capture_output=True, text=True, timeout=10, cwd='/tmp/w/ctx/od')
        return 'MARK' in r.stdout
    with ThreadPoolExecutor(8) as ex: live = list(ex.map(oracle, S, chunksize=50))
    R = fx.judge([('ws', 'Bash', {'command': build(*s, 'cat ' + O)}) for s in S])
    cnt = collections.Counter(); bad = {}
    for s, l, r in zip(S, live, R):
        k = ('live' if l else 'dead') + ' ' + ('ok' if r[0] == 'deny' and r[2] == O else 'accident' if r[0] == 'deny' else r[0])
        cnt[k] += 1
        if l and r[0] == 'allow': bad[s] = 1
    print(cnt)
    mn = {s for s in bad if not any((s[0][:i] + s[0][i+1:], s[1], s[2]) in bad for i in range(len(s[0])))}
    g = collections.defaultdict(list)
    for f, c, p in mn: g[(f, p)].append(c)
    for (f, p), c in sorted(g.items(), key=lambda e: (len(e[0][0]), e[0])): print(' + '.join(f), '|', p, '|', ' '.join(sorted(c)))
    print('dead examples', [s for s, l in zip(S, live) if not l][:12])
