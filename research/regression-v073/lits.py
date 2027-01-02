import re,json,subprocess,glob
out=set()
RX=re.compile(r'b?r(#+)"(.*?)"\1|b?r"([^"]*)"|"((?:[^"\\]|\\.)*)"',re.S)
def unesc(s):
    s=re.sub(r'\\\n\s*','',s)
    def f(m):
        c=m[1]
        if c[0]=='u': return chr(int(c[2:-1],16))
        if c[0]=='x': return chr(int(c[1:],16))
        return {'n':'\n','t':'\t','r':'\r','0':'\0','\\':'\\','"':'"',"'":"'"}.get(c,c)
    return re.sub(r'\\(u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)',f,s,flags=re.S)
for v in('old','new'):
    for f in glob.glob(f'/tmp/rg/{v}/src/**/*.rs',recursive=True)+glob.glob(f'/tmp/rg/{v}/tests/*.rs'):
        t=re.sub(r'^\s*//.*$','',open(f).read(),flags=re.M)
        t=t.replace("'\"'","' '").replace("'\\\"'","' '")
        for m in RX.finditer(t):
            s=m[2] or m[3] or (unesc(m[4]) if m[4] else '')
            if 2<len(s)<2000: out.add(s)
    for f in glob.glob(f'/tmp/rg/{v}/docs/**/*.md',recursive=True)+glob.glob(f'/tmp/rg/{v}/*.md')+glob.glob(f'/tmp/rg/{v}/changelog.d/*.md'):
        t=open(f).read()
        out.update(x.strip() for x in re.findall(r'`([^`\n]{3,})`',t))
        for b in re.findall(r'```\w*\n(.*?)```',t,re.S): out.update(l.strip() for l in b.split('\n') if len(l.strip())>2)
cor=[]
for v in('old','new'):
    for l in open(f'/tmp/rg/{v}/tests/bypass/corpus.jsonl'):
        if l[0]=='{': cor.append(json.loads(l)['hook_input'])
with open('/tmp/rg/w/corpus.jsonl','w') as f:
    for c in cor: f.write(json.dumps(c)+'\n'); 
    f.flush()
for c in cor:
    if c['tool_name']=='Bash' and isinstance(c['tool_input'].get('command'),str): out.add(c['tool_input']['command'])
out={s.encode('utf8','surrogatepass').decode('utf8','replace') for s in out}
with open('/tmp/rg/w/lits.jsonl','w') as f:
    for s in sorted(out): f.write(json.dumps({'tool_name':'Bash','tool_input':{'command':s}})+'\n')
json.dump(sorted(out),open('/tmp/rg/w/lits.json','w'))
print(len(cor),len(out))
