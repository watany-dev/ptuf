import sys,re,collections; sys.path.insert(0,'/tmp/w')
from fx import Fx
# decoys: every misreading of the path that lands inside exists, so a miss is not hidden by #463
fx=Fx(files=('ws/in.txt','out/s.txt','ws/s.txt','ws/x','ws/list'),links=(('ws/ldir','@/out'),))
O=fx.j('out/s.txt'); D=fx.j('out')
SRC={ # prefix statement, word
'lit':('',O),'var':(f'X={O}; ','$X'),'vardef':('',f'${{X:-{O}}}'),'exported':(f'export X={O}; ','"$X"'),'cmdsub':('',f'$(echo {O})'),
'backtick':('',f'`echo {O}`'),'ansi':('',"$'"+O.replace('/','\\57')+"'"),'quoted':('','"'+O[:5]+'"'+"'"+O[5:]+"'"),'brace':('','{'+O+',in.txt}'),
'tildeplus':('','~+/../out/s.txt'),'pwd':('','"$PWD/../out/s.txt"'),'oldpwd':('cd ../out; cd - ; ','$OLDPWD/s.txt'),
'globlink':('','ldi*/s.txt'),'globdir':('','../o*/s.txt'),'qmark':('','../out/s.tx?'),'extglob':('shopt -s extglob\n','../@(out)/s.txt'),
'array':(f'A=({O}); ','"${A[0]}"'),'printfv':(f'printf -v X %s {O}; ','$X'),'readhere':(f'read X <<< {O}; ','$X'),
'param':(f'X={O}.bak; ','${X%.bak}'),'setpos':(f'set -- {O}; ','$1'),'local':(f'typeset X={O}; ','$X'),'declare':(f'declare X={O}; ','$X'),
'arith':('',O+'$((0))'[0:0]),'nameref':(f'Y={O}; declare -n X=Y; ','$X'),'mapfile':(f'mapfile -t A <<< {O}; ','"${A[0]}"')}
def dl(d,w):
    return {'operand':f'cat {w}','redirin':f'cat < {w}','redirout':f'echo x > {w}','cp':f'cp {w} x','xargs':f'echo {w} | xargs cat','xargsI':f'echo {w} | xargs -I{{}} cat {{}}',
    'whileread':f'echo {w} | while read f; do cat "$f"; done','for':f'for f in {w}; do cat "$f"; done','exec':f'exec 3< {w}','evalc':f'eval "cat {w}"','bashc':f'bash -c "cat {w}"',
    'bashcarg':f"bash -c 'cat \"$1\"' _ {w}",'func':f'f() {{ cat "$1"; }}; f {w}','findexec':f'find {w} -exec cat {{}} \\;','findexecplus':f'find {w} -type f -exec cat {{}} +',
    'lsxargs':f'ls {w} | xargs cat','xargsa':f'echo {w} > list; xargs -a list cat','trapc':f"trap 'cat {w}' EXIT",'aliasc':f'alias c=cat\nc {w}','procsub':f'sort <(cat {w})',
    'parallel':f'parallel cat ::: {w}','heredocsh':f'bash <<E\ncat {w}\nE','tee':f'echo x | tee {w}'}[d]
def wr(p,pre,c):
    one={'sudo':'sudo ','env':'env A=1 ','timeout':'timeout 5 ','not':'! ','time':'time '}
    if p in one: return pre+one[p]+c
    return {'none':pre+c,'if':f'if true; then {pre}{c}\nfi','subshell':f'({pre}{c}\n)','group':f'{{ {pre}{c}\n}}','bg':f'{pre}{c} &','casew':f'case a in a) {pre}{c}\n;; esac','andtrue':f'{pre}true && {c}','newline':f'true\n{pre}{c}','comment':f'# x\n{pre}{c} # y'}[p]
C=[]
for l in open('/tmp/w/src/Dump.out'):
    m=re.search(r'C\\", \\"(\w+)\\", \\"(\w+)\\", \\"(\w+)\\"',l)
    if not m: continue
    s,d,p=m.groups()
    if s=='arith': continue
    pre,w=SRC[s]; c=dl(d,w)
    if p in('sudo','env','timeout') and not re.match(r'(cat|cp|find|ls|bash|parallel|sort)\b',c): continue   # a wrapper cannot run a builtin / keyword
    C.append((s,d,p,wr(p,pre,c)))
R=fx.judge([('ws','Bash',{'command':c[3]}) for c in C])
cnt=collections.Counter(); g=collections.defaultdict(list)
for (s,d,p,cmd),(dec,rule,j) in zip(C,R):
    v='allow' if dec=='allow' else ('ok' if j.startswith(D) else 'other:'+rule if 'workspace' not in rule else 'accident')
    cnt[v]+=1
    if v!='ok': g[(v,d,s)].append((p,cmd,j))
print(len(C),cnt)
base={k:v for k,v in g.items()}
for v in sorted(set(k[0] for k in g)):
    print('=====',v)
    T=collections.defaultdict(list)
    for (vv,d,s),L in g.items():
        if vv==v: T[d].append((s,sorted(p for p,_,_ in L)))
    for d,x in sorted(T.items()):
        full=[s for s,ps in x if 'none' in ps]; part=[(s,ps) for s,ps in x if 'none' not in ps]
        print(f'{d:13s} plain: {" ".join(full)}'+(f'  only-wrapped: {part[:4]}' if part else ''))
for v,d,s in [('accident','operand','array'),('accident','operand','extglob'),('accident','whileread','lit'),('accident','func','lit')]:
    if (v,d,s) in g: print(g[(v,d,s)][0])
