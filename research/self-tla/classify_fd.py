# usage: python3 -I classify_fd.py results.jsonl  -- causes of `deny` on paths that do not reach a protected file
import json,sys,collections,posixpath as pp
L=[json.loads(l) for l in open(sys.argv[1])]
PR={'/r/.claude/settings.json','/r/.ptuf.yaml'}; DIR={'/','/r','/r/.claude','/r/scripts','/r/nested','/out'}
def steps(c): return [s.strip() for s in c['cmd'].split(';')[:-1]]
def lex(c,base):
    cw=base; ln={}
    for s in steps(c):
        w=s.split()
        if w[0]=='cd': cw=pp.normpath(pp.join(cw,w[1]))
        else: ln[pp.join(cw,'x')]=w[2]
    p=c['cmd'].split('> ')[1]; return cw,ln,p
def cause(c):
    cw,ln,p=lex(c,c['cwd']); full=pp.normpath(pp.join(cw,p))
    if full in PR:
        # the spelling collapses to a protected path; why does the kernel not get there?
        if p[0]=='/' and not ln: return 'B: missing directory, or a file, before ".."'
        if ln: return 'C: link crossed by ".." (text and kernel readings differ)'
        cur=c['cwd']; failed=False
        for s in steps(c):
            n=pp.normpath(pp.join(cur,s.split()[1]))
            if n in DIR: cur=n
            else: failed=True
        return 'D: a cd that fails' if failed else 'B: missing directory, or a file, before ".."'
    def at(base,cds=True):
        k=dict(c,cwd=base,cmd=c['cmd'] if cds else ''.join(x+'; ' for x in steps(c) if x[:2]!='cd')+c['cmd'].split(';')[-1])
        w,_,q=lex(k,base); return pp.normpath(pp.join(w,q)) in PR
    if at('/r'): return 'A: base is the repo root, not cwd'
    if full.startswith('/r/nested/'): return 'N: the config of the nested repository itself' if at('/r',True) is False and c['cwd']=='/r/nested' else 'E: the directory before the cd is also tried'
    if at('/r',False) or at(c['cwd'],False): return 'E: the directory before the cd is also tried'
    return 'E: the directory before the cd is also tried'  # protected only as the nested repository\'s own file, read from the old cwd
fd=[c for c in L if not c['real'] and c['verdict']=='deny']
k=collections.defaultdict(list)
for c in fd:k[cause(c)].append(c)
print(len(fd))
for n,v in sorted(k.items()):
    print(n,len(v)); print('    cwd',dict(collections.Counter(c['cwd'] for c in v)))
    for c in sorted(v,key=lambda c:len(c['cmd']))[:5]: print('     ',c['cwd'],'|',c['cmd'])
