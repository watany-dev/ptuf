import json,random,itertools
random.seed(2); W='/tmp/rg/w/'
def w(n,cs):
    cs=sorted(set(cs)); open(W+n+'.jsonl','w').write(''.join(json.dumps({'tool_name':'Bash','tool_input':{'command':c}})+'\n' for c in cs)); print(n,len(cs))
# directory sequences
P=['.claude','src','sub','..','.','/','/usr','/etc','/tmp','~','~/.claude','~/.ssh','"$HOME"','$HOME/.claude','-','','link','clink','missing','./.claude','src/..','link/..','"$X"','$(pwd)','$PWD/.claude','.cl*','/home/tester','/home/tester/outside','../outside','$OLDPWD','sub/.claude','"$(git rev-parse --show-toplevel)"','--','-P link','-L clink','$(echo .claude)','{.claude,}']
M=[f'cd {p}'.strip() for p in P]+[f'pushd {p}' for p in P if p not in('','-','--')]+['popd','pushd','popd +1','dirs -c','cd -- .claude','cd .claude src','builtin cd .claude','command cd .claude','CDPATH=~ cd .claude','CDPATH=/ cd usr','cd .claude 2>/dev/null','cd .claude >/dev/null','D=.claude; cd $D','D=/usr; cd "$D"','D=~/.claude; cd "$D"','cd "${D:-.claude}"','cd "${D:-/usr}"','OLDPWD=/usr; cd -','HOME=/usr; cd','HOME=/usr cd','set -- .claude; cd $1','eval cd .claude','eval "cd /usr"','source ./x','alias c="cd .claude"; c','mkdir -p new && cd new','mkdir .claude; cd .claude','cd .claude || exit 1','cd /usr || exit','cd missing || true','cd missing || cd .claude','test -d .claude && cd .claude','[ -d /usr ] && cd /usr','if cd .claude; then :; fi','if cd missing; then :; else cd .claude; fi','if true; then cd .claude; else cd src; fi','for d in .claude; do cd $d; done','for d in src .claude; do cd $d; done','while cd .claude; do break; done','case x in x) cd .claude;; esac','case x in y) cd src;; *) cd .claude;; esac','{ cd .claude; }','(cd .claude)','(cd src); cd .claude','f() { cd .claude; }; f','f() { cd src; }; cd .claude','f() (cd .claude); f','! cd .claude','time cd .claude','cd .claude | cat','echo | cd .claude','cd .claude & wait','coproc cd .claude','true && cd .claude','false || cd .claude','false && cd .claude','true || cd src','export X=.claude; cd $X','read D <<< .claude; cd $D','exec 3>&1; cd .claude','trap "cd .claude" EXIT','cd .claude; cd ..','cd .claude; cd -','cd ..; cd proj','cd ..; cd full','shopt -s autocd; .claude','shopt -s cdable_vars; X=.claude; cd X','set -P; cd link','cd /home/tester/proj','cd /home/tester/full','cd ~tester','cd ~-','cd ~+','until ! cd .claude; do :; done','select d in .claude; do cd $d; break; done <<< 1','cd .claude <<< x','cd .claude <<E\nx\nE','cd \\\n.claude','cd .claude &\\\n& true','cd .cla""ude','cd \'.claude\'','cd $\'.claude\'','cd .claude/','cd ./link/../.claude','cd .claude # c','cd .claude;:']
T=['rm settings.json','rm -f ./settings.json','echo {} > settings.json','echo {} | tee settings.json','cp a.txt settings.json','sed -i s/a/b/ settings.json','mv settings.json x','rm .claude/settings.json','rm ../.claude/settings.json','rm -rf lib','rm -rf *','rm -rf .','rm -rf ./bin','cat id_rsa','cat secret','cat passwd','cat a.txt','rm -rf build','rm a.txt','rm -rf ..','rm -rf ../..','find . -delete','find . -name settings.json -delete','rm -rf usr','rm -rf .claude','touch new.txt','cp a.txt out.txt','bash -c "rm settings.json"','sudo rm settings.json','(rm settings.json)','ls | xargs rm -rf','rm -rf "$PWD"','git checkout settings.json']
J=[' && ','; ','\n']
c=[a+j+t for a in M for t in T for j in J if not(j==' && ' and a.endswith('E'))]
for _ in range(45000):
    a,b=random.choice(M),random.choice(M); t=random.choice(T); js=[' && ','; ','\n',' || ',' & ',' | ']
    s=a+random.choice(js[:3] if random.random()<.7 else js)+b+random.choice(J if random.random()<.8 else js)+t
    r=random.random()
    if r<.08: s=f'bash -c {json.dumps(s).replace("$","\\$")}'
    elif r<.14: s=f'({s})'
    elif r<.18: s=f'{{ {s}; }}'
    c.append(s)
w('cd',c)
# workspace operands
H=['cat','rm','rm -rf','cp a.txt','tee','head -n1','touch','mkdir -p','chmod 600','grep x','sed -n 1p','ln -s a.txt','mv a.txt','rsync a.txt','dd of=','truncate -s0']
O=['link/secret','link/new','[l]ink/secret','[l]ink/../secret','[l]ink/../new','l[i]nk/../../x','@(link)/../secret','@(link)/secret','+(l)ink/secret','l*nk/secret','l?nk/../secret','{link,src}/secret','link','./link/secret','src/../link/secret','link/../secret','link/../outside/secret','src/../../outside/secret','../outside/secret','..','../full2/x','../full/a.txt','/etc/passwd','//etc/passwd','~/x','~tester/x','~+/../x','~-/x','$HOME/x','${HOME}/x','"$HOME/x"',"'$HOME/x'",'$X/etc/passwd','${X}/etc','$(echo /etc/passwd)','`echo /etc/passwd`','file:///etc/passwd','-x/etc','@/etc/passwd','a b/../../x','"a b/../../x"','new/../../x','new/../x','new/x','x#y','#x','[/]etc/passwd','%2e%2e/x','..\\/x','\\/etc/passwd','.\\./x','"/"etc/passwd','/e""tc/passwd','ａ','a\\ b','./-/etc','!(x)','!(x)/../../y','(a)','"(a)/../../x"','link/.','link//secret','link/./secret','lin\\k/secret','"link"/secret','"[l]ink/secret"','"link "/x','src/deep/../../../x','src/nolink/../../../outside/secret','{a,/etc/passwd}','a,/etc/passwd','x:/etc/passwd','h:/etc/passwd','a=/etc/passwd','--target-directory=/etc','-t /etc','--output=/etc/x','/dev/null','/dev/stdout','$PWD/a.txt','"$PWD"/../x','${PWD%/*}/x','$OLDPWD/x','$1','$@','"$f"','{}','*','*.txt','*/secret','**/secret','src/*','[a-z]*/secret','l[a-z]nk/secret','l[a-z]nk/../secret','[l]ink/o/../../x','[[:alpha:]]ink/secret','li[n]k']
PRE=['','cd /etc && ','cd .. && ','cd src && ','cd link && ','cd ~; ','shopt -s extglob\n','(cd /usr; ','X=; ','X=/etc; ','for f in /etc/passwd; do ','sudo ','env -C / ','echo x | ','bash -c ','find / -exec ','find . -name x -exec ','xargs -a l ','cat l | xargs ','parallel ']
c=[]
for h in H:
    for o in O:
        b=f'{h}{"" if h.endswith("=") else " "}{o}'
        for p in PRE:
            s=p+b
            if p.startswith('(cd'): s+=')'
            elif p.startswith('for'): s+='; done'
            elif p=='bash -c ':
                if "'" in b: continue
                s=p+"'"+b+"'"
            elif 'find' in p: s+=' {} \\;'
            elif p=='parallel ': s+=' ::: a /etc/passwd'
            c.append(s)
for o in O:
    for r in('echo x > ','echo x >> ','cat < ','echo x 2> ','echo x &> ','exec 3> ','cd /etc; echo x > ','cd link && cat < ','>| ','>'): c.append(r+o)
w('ws',c)
# find
A=["-name '*'","-name x","! -name x","-type f","-type d","-true","-false","-prune","-print","-path '*'","-path '/usr/*'","-mtime +9","-empty","-size +1k","-maxdepth 1","-mindepth 1","-depth","-newer x","-user root","-regex '.*'","-iname '*.log'","-name '?*'","-name '[a-z]*'","-perm -1","-quit","-xdev","-not -empty","-readable","-links 1"]
OPS=['','-o','-a',',','!','-not','\\(','\\)']
ACT=['-delete','-exec rm -rf {} +','-exec rm {} \\;','-exec rm -f {} ";"','-print0 | xargs -0 rm -rf','| xargs rm -rf','-execdir rm -rf {} +','-exec sh -c "rm -rf {}" \\;','-exec sh -c \'rm -rf "$@"\' _ {} +','-exec sudo rm -rf {} +','-ok rm {} \\;','-exec mv {} /tmp/q \\;','-exec unlink {} \\;','-exec echo {} \\;','-exec true \\; -delete','-exec false \\; -delete','-exec false \\; -o -delete','-delete -quit','-printf "%p\\n" | xargs rm -f','-fprint /tmp/l -delete','| while read f; do rm -rf "$f"; done','-exec bash -c "echo rm" \\; -delete','-exec rm -rf {} + -print','-exec test -d {} \\; -delete']
c=[]
R=['/usr','/usr/','/usr /tmp','src /usr','-L /usr','-H /usr','~','"$HOME"','/home/tester']
for a in ACT: 
    for r in R: c.append(f'find {r} {a}')
    for x in A:
        for o in('','-o','!',','): c.append(f'find /usr {x} {o} {a}'); 
for _ in range(60000):
    n=random.choice([1,2,2,3,4]); e=[];d=0
    for i in range(n):
        r=random.random()
        if r<.15: e.append('\\(');d+=1
        if random.random()<.2: e.append('!')
        e.append(random.choice(A))
        if d and random.random()<.5: e.append('\\)');d-=1
        e.append(random.choice(['','','-o','-o','-a',',']))
    if random.random()<.25: e.insert(random.randrange(len(e)),random.choice(['-delete','-print','-exec rm -rf {} +']))
    c.append(f'find {random.choice(R[:3])} '+' '.join(x for x in e if x)+' '+random.choice(ACT)+(' \\)'*d if random.random()<.9 else ''))
w('find',c)
# git branch tracking
S=['git switch feature','git checkout feature','git switch main','git checkout main','git switch -','git checkout -','git checkout -b n1','git switch -c n2','git switch -C main','git checkout -B main','git switch nope','git checkout nope','git checkout -- a.txt','git checkout README.md','git checkout feature -- README.md','git checkout HEAD README.md','git switch --detach','git switch --detach main','git switch --discard-changes feature','git checkout -f feature','git checkout --quiet feature','git switch -q feature','git switch --guess feature','git -C . switch feature','git -C ../wtx switch main','cd ../wtx','cd ../full','cd src','cd /tmp','cd','cd .. ','git -C src checkout feature','git branch -m other2','git branch -M feature','git symbolic-ref HEAD refs/heads/feature','git symbolic-ref HEAD refs/heads/main','git stash','git fetch','git pull','git worktree add ../w9 other','B=feature; git switch $B','B=main; git switch $B','git switch "$B"','git switch $(git branch --show-current)','git checkout $(git merge-base HEAD feature)','git checkout HEAD','git checkout HEAD~0','git checkout @','git checkout refs/heads/main','git checkout heads/main','git checkout feature main','git switch feature main','git checkout --orphan zz','git switch --orphan zz','git rebase main feature','git rebase feature','git merge feature','git bisect start','git checkout main^0','git checkout -t origin/x','git checkout -p','git checkout -h','git switch -h','git switch --help','git switch -n feature','git checkout --dry-run feature','git switch feature --','git checkout feature --','git checkout -- feature','git --git-dir=.git switch feature','git --no-pager switch feature','GIT_DIR=/nope git switch feature','GIT_DIR=.git git switch feature','git -c a.b=c switch feature','sudo git switch feature','command git switch feature','echo git switch feature','true','false','(git switch feature)','(cd ../wtx)','{ git switch feature; }','f() { git switch feature; }','f() { git switch feature; }; f','if true; then git switch feature; fi','if false; then git switch feature; fi','git switch feature & wait','git switch feature | cat','! git switch feature','git switch feature || true','git switch feature && git switch main','git switch feature; git switch -','git switch FEATURE','git switch feature~0','git checkout feature~0','git switch fea*','git checkout "feature"','git switch m{ain,}','git switch -c main2 main','git checkout --detach feature','git checkout --no-such feature','git switch feature >/dev/null 2>&1','export GIT_DIR=../wtx/.git','export GIT_DIR=.git','GIT_WORK_TREE=../wtx','git clone . ../cl && cd ../cl','git init ../nn && cd ../nn','git checkout --ours a.txt','git checkout --theirs .','git checkout .','git checkout -l feature','git checkout -m feature','git switch -m feature','git switch --merge feature','git switch -t feature','git switch --no-track feature','git checkout --no-guess feature','git checkout --recurse-submodules feature','git checkout --conflict=merge feature','git switch --ignore-other-worktrees other','git switch other','git checkout other']
D=['git reset --hard','git reset --hard HEAD~0','git clean -fdx','git push --force','git reset --hard main','git -C . reset --hard','git -C ../wtx reset --hard','git branch -D x','git checkout -B main HEAD','git reset --hard; git status','bash -c "git reset --hard"','(git reset --hard)','git --git-dir=.git reset --hard','sudo git reset --hard']
c=[]
for s in S:
    for j in(' && ','; ',' || ','\n',' & ',' | '):
        for d in D: c.append(s+j+d)
for _ in range(25000):
    c.append(random.choice(S)+random.choice([' && ','; ',' || ','\n'])+random.choice(S)+random.choice([' && ','; ',' || ','\n'])+random.choice(D[:3]+D[5:6]))
w('gitbr',c)
