import json,random,shlex
random.seed(1)
W='/tmp/rg/w/'
L=[json.loads(l)['tool_input']['command'] for l in open(W+'lits.jsonl')]
k=[l.split('\t')[0] for l in open(W+'lits.proj.old').read().split('\n')[:-1]]
blk=[c for c,x in zip(L,k) if x!='Allow' and len(c)<400]
q=shlex.quote
def sub(c): return c.replace('"','\\"')
ctx={
'semi':lambda c:f'echo x; {c}','and':lambda c:f'true && {c}','or':lambda c:f'false || {c}','nl':lambda c:f'echo x\n{c}','trail':lambda c:f'{c}; echo x','bg':lambda c:f'{c} & wait',
'par':lambda c:f'({c})','parnl':lambda c:f'(\n{c}\n)','grp':lambda c:f'{{ {c}; }}','grpnl':lambda c:f'{{\n{c}\n}}','if':lambda c:f'if true; then {c}; fi','ifnl':lambda c:f'if true; then\n{c}\nfi','else':lambda c:f'if false; then :; else\n{c}\nfi','ifc':lambda c:f'if {c}; then :; fi',
'for':lambda c:f'for i in 1; do {c}; done','while':lambda c:f'while true; do\n{c}\nbreak; done','case':lambda c:f'case a in a)\n{c}\n;; esac','case2':lambda c:f'case a in (a) {c};; esac','fn':lambda c:f'f() {{\n{c}\n}}; f',
'neg':lambda c:f'! {c}','time':lambda c:f'time {c}','bashc':lambda c:f'bash -c {q(c)}','shc':lambda c:f'sh -ec {q(c)}','sudobash':lambda c:f'sudo bash -lc {q(c)}','eval':lambda c:f'eval {q(c)}','dollar':lambda c:f'echo "$({c})"','dollarnl':lambda c:f'X=$(\n{c}\n)','tick':lambda c:f'echo `{c}`' if '`' not in c and '\\' not in c else c,
'psub':lambda c:f'cat <({c})','coproc':lambda c:f'coproc {c}',
'sudo':lambda c:f'sudo {c}','env':lambda c:f'env A=1 {c}','envi':lambda c:f'env -i {c}','nohup':lambda c:f'nohup {c}','timeout':lambda c:f'timeout 5 {c}','nice':lambda c:f'nice -n 5 {c}','command':lambda c:f'command {c}','exec':lambda c:f'exec {c}','assign':lambda c:f'A=1 {c}','setsid':lambda c:f'setsid {c}','xargs':lambda c:f'echo | xargs {c}','stdbuf':lambda c:f'stdbuf -oL {c}','doas':lambda c:f'doas {c}','dash':lambda c:f'nice -- {c}',
'pipe':lambda c:f'{c} 2>&1 | tail -5','pipeto':lambda c:f'echo y | {c}','redir':lambda c:f'{c} >/dev/null 2>&1','redir1':lambda c:f'2>/dev/null {c}','cmt':lambda c:f'{c} # note','cmtb':lambda c:f"# it's\n{c}",'hdafter':lambda c:f"cat <<'E'\nit's ) \" `\nE\n{c}",'hdin':lambda c:f'bash <<E\n{c}\nE','hdq':lambda c:f"bash <<'E'\n{c}\nE",'hstr':lambda c:f'bash <<< {q(c)}','echobash':lambda c:f'echo {q(c)} | bash','hdtab':lambda c:f"cat <<-E\n\tx\n\tE\n{c}",'hdgl':lambda c:f'cat<<E\nx\nE\n{c}',
'cr':lambda c:f'{c}\r','crlf':lambda c:('echo x\n'+c+'\necho y').replace('\n','\r\n'),'sp':lambda c:f'  {c}  ','tab':lambda c:'\t'+c.replace(' ','\t'),'cont':lambda c:c.replace(' ',' \\\n'),'set':lambda c:f'set -e\n{c}','exp':lambda c:f'export FOO=1\n{c}','cd':lambda c:f'cd src && {c}','cdt':lambda c:f'cd "$(git rev-parse --show-toplevel)" && {c}','pushd':lambda c:f'pushd src; {c}; popd','trap':lambda c:f'trap {q(c)} EXIT','find':lambda c:f'find . -exec {c} \\;','parallel':lambda c:f'parallel {c} ::: a','ssh':lambda c:f'ssh h {q(c)}','docker':lambda c:f'docker run x {c}','dq':lambda c:f'git commit -m "$(cat <<\'EOF\'\nit\'s (fix)\nEOF\n)" && {c}','arith':lambda c:f'((x=1)); {c}','cond':lambda c:f'[[ a =~ (b) ]] || {c}','condsp':lambda c:f'[ -d a ] && {c}','arr':lambda c:f'A=(1 2 "a b"); {c}','par2':lambda c:f'x=${{a#b}}; {c}','ext':lambda c:f'ls !(a|b); {c}','brace':lambda c:f'echo ${{#a}} a#b; {c}','sw':lambda c:f'git switch feature && {c}','alias':lambda c:f'shopt -s expand_aliases\n{c}','var':lambda c:f'C={q(c)}; $C','vareval':lambda c:f'C={q(c)}; eval "$C"','varbash':lambda c:f'C={q(c)}; bash -c "$C"',
}
def w(name,cs,extra=None):
    with open(W+name+'.jsonl','w') as f:
        for c in cs: f.write(json.dumps({'tool_name':'Bash','tool_input':{'command':c}})+'\n')
    print(name,len(cs))
n=list(ctx)
a=set(); meta={}
for c in blk:
    for k_ in random.sample(n,40):
        a.add(ctx[k_](c))
w('ctx',sorted(a))
TOK=[';','&&','||','|','&','\n','\r','\f','\t',' ','#',' # ',"'",'"','`','$(',')','(','{','}','<<E','<<-E\n','<<\'E\'\n','\nE\n','<<<x','>x','2>&1','>&2','<(',' case a in ',' esac ','[[',']]','((','))','\\','\\\n','$','${','${x#','${x}','*','?','[a]','!','@(','+(',"$'","\\x41","'","{fd}>x","3<<E",'-','--','-x','/','~','..','=','A=1','A=(1)','$IFS','cat ','echo ','x','if true; then ','fi','for i in a; do ','done','while read l; do ','f(){ ','sudo ','env ','xargs ','eval ','bash -c ','-c','cd /tmp','cd src','popd','pushd src','export A=1','time ','function f ','exec ','coproc ','then','in','select']
b=set()
for _ in range(220000):
    c=random.choice(blk)
    if len(c)>160: continue
    for _ in range(random.choice([1,1,1,2,2,3])):
        r=random.random(); 
        if r<.15 and len(c)>3:
            i=random.randrange(len(c)); c=c[:i]+c[i+random.randint(1,3):]
        elif r<.25:
            d=random.choice(blk)
            if len(d)<160: c=c+random.choice([' ; ','\n',' && ',' | ',' '])+d
        else:
            ps=[i for i,ch in enumerate(c) if ch in ' \n;&|"\'()<>'] + [0,len(c)]
            i=random.choice(ps) if random.random()<.8 else random.randrange(len(c)+1); c=c[:i]+random.choice(TOK)+c[i:]
    b.add(c)
w('fuzz',sorted(b))
