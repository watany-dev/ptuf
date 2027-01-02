# usage: python3 -I tool.py <ptuf> <TLC dump>   judge only, nothing is executed
import re,json,subprocess,os,sys,tempfile,collections
from concurrent.futures import ThreadPoolExecutor
B,D=sys.argv[1:3]; T=tempfile.mkdtemp(); R=T+'/r'; H=T+'/home'
for d in (R+'/.git',R+'/.claude',H+'/.claude'): os.makedirs(d)
open(R+'/.claude/settings.json','w').write('{}'); open(R+'/.ptuf.yaml','w').write('')
env={k:v for k,v in os.environ.items() if not k.startswith('XDG_')}; env['HOME']=H
S=[]
for b in re.split(r'State \d+:',open(D).read())[1:]:
    g=lambda k:re.search(r'/\\ %s = (.*)'%k,b).group(1)
    S.append((re.findall(r'"([^"]*)"',g('tool')),)+tuple(g(k).strip('"') for k in('form','target','decoy','kind')))
def build(s):
    (ag,t,key),form,tgt,dec,kind=s
    rel={'config':'.ptuf.yaml','settings':'.claude/settings.json'}[tgt]; A=R+'/'+rel
    if kind=='file':
        v={'abs':A,'rel':rel,'dot':'./x/../'+rel,'home':'~/.claude/settings.json','uri':'file://'+A,'array':[A],'nested':A,'padded':A+' '}[form]
        i={'edits':[{key:v}]} if form=='nested' else {key:v}
        i['content']='x'
        if dec!='none': i[dec]=R+'/README.md'
    elif kind=='shell':
        c='rm '+rel; v={'string':c,'argv':['bash','-lc',c],'list':[c]}[form]; i={key:v}
        if dec!='none': i[dec]='true'
    else:
        h={'Update':f'*** Update File: {rel}\n@@\n-a\n+b','Add':f'*** Add File: {rel}\n+b','Delete':f'*** Delete File: {rel}','Move':f'*** Update File: a\n*** Move to: {rel}\n@@\n-a\n+b','second':f'*** Add File: a\n+b\n*** Delete File: {rel}','crlf':f'*** Delete File: {rel}','indent':f'  *** Delete File: {rel}','raw':f'*** Delete File: {rel}'}[form]
        p=f'*** Begin Patch\n{h}\n*** End Patch\n'
        if form=='crlf': p=p.replace('\n','\r\n')
        i=p if form=='raw' else {key:p}
    hook='opencode' if ag=='opencode-v1' else ag
    if ag=='copilot': P={'toolName':t,'toolArgs':json.dumps(i) if not isinstance(i,str) else i,'cwd':R}
    elif ag=='cline': P={'hookName':'tool_call','tool_call':{'id':'1','name':t,'input':i},'workspaceRoots':[R]}
    else: P={'hook_event_name':'preToolUse' if ag in('cursor','kiro-v2') else 'PreToolUse','cwd':R,'tool_name':t,'tool_input':i}
    return hook,P
def j(s):
    h,P=build(s); r=subprocess.run([B,'hook',h],input=json.dumps(P),cwd=R,env=env,capture_output=True,text=True); o=r.stdout+r.stderr
    if re.search(r'"(decision|permissionDecision|permission)": ?"ask"',r.stdout): return 'ask'
    if r.returncode==2 or re.search(r'"(decision|permissionDecision|permission)": ?"(deny|block)"|"cancel": ?true|"block": ?true',r.stdout): return 'deny' if 'self_protection' in o else 'deny-other'
    return 'allow'
if __name__=='__main__':
    with ThreadPoolExecutor(os.cpu_count()) as ex: V=list(ex.map(j,S))
    print(len(S),collections.Counter(V))
    for k in('file','shell','patch'):
        print('==',k); t=collections.defaultdict(lambda:collections.defaultdict(set)); n=collections.Counter()
        for s,v in zip(S,V):
            if s[4]==k and v!='deny': t[' '.join(s[0]),v][s[1]].add(s[3]); n[' '.join(s[0]),v]+=1
        for a in sorted(t): print('  ',a,n[a],{f:'/'.join(sorted(d)) for f,d in sorted(t[a].items())})
        al={' '.join(s[0]) for s in S if s[4]==k}; print('   clean:',sorted(al-{a for a,_ in t}))
