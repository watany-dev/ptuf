import re,json,subprocess,os,collections
B='/path/to/ptuf/target/release/ptuf'; D='/dev/shm/inv/t'; os.makedirs(D+'/d',exist_ok=True)
for f in ('z.txt','z.bin','d/z.txt'): open(f'{D}/{f}','w').write('a\u200bb\n')
T={"claude-code":{"read":("Read","file_path"),"edit":("Edit","file_path"),"grep":("Grep","path","glob")},
"copilot":{"read":("view","path"),"edit":("edit","path"),"grep":("grep","path","glob")},
"kiro-v2":{"read":("fs_read","path"),"edit":("fs_write","path"),"grep":("grep","path","include")},
"kiro-v3":{"read":("read_file","path"),"edit":("str_replace","path"),"grep":("grep_search","path","includePattern")},
"cline":{"read":("read_file","path"),"edit":("replace_in_file","path"),"grep":("search_files","path","file_pattern")},
"cursor":{"read":("Read","file_path"),"edit":("Edit","file_path"),"grep":("Grep","path","glob")},
"pi":{"read":("read","path"),"edit":("edit","path"),"grep":("grep","path","glob")},
"opencode-v2":{"read":("read","filePath"),"edit":("edit","filePath"),"grep":("grep","path","include")}}
F={"file":D+"/z.txt","dir":D+"/d","fileuri":f"file://{D}/z.txt","pcturi":f"file://{D}/%7a.txt","binext":D+"/z.bin"}
def call(a,tool,i):
    p={"copilot":{"toolName":tool,"toolArgs":json.dumps(i)},"cline":{"hookName":"PreToolUse","preToolUse":{"toolName":tool,"parameters":i}},"cursor":{"hook_event_name":"preToolUse","tool_name":tool,"tool_input":i}}.get(a,{"tool_name":tool,"tool_input":i})
    x=subprocess.run([B,'hook',a],input=json.dumps(p),capture_output=True,text=True,cwd=D,env={'HOME':'/nonexistent','PATH':'/usr/bin:/bin'}); s=x.stdout+x.stderr
    return 'INVALID' if 'invalid-payload' in s else 'ask' if 'invisible-chars' in s else 'other:'+s[:80] if 'core.' in s else 'allow'
rows=[]
for b in open('tool.dump').read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = "([\w-]+)"'%k,b).group(1); rows.append((g('agent'),g('op'),g('target')))
out=collections.defaultdict(dict); diff=[]
for a,op,t in sorted(rows):
    if op=='mcp': tool,i='mcp__fs__read_file',{("uri" if 'uri' in t else "path"):F[t]}
    else:
        x=T[a][op]; tool=x[0]; i={} if t in('omitted','glob') else {x[1]:F[t]}
        if op=='grep': i['pattern']='a'
        if t=='glob': i[x[2]]='z.*'
        if op=='edit': i.update({"old_string":"a","new_string":"b","content":"b","diff":"x"})
    r=call(a,tool,i); out[(op,t)][a]=r
    shown=not(op!='mcp' and 'uri' in t); m= t=='file' and not(op=='grep' and a in('copilot','kiro-v2')) and not (op=='edit' and a=='kiro-v2')
    if m!=(r=='ask'): diff.append((a,op,t,r))
print('rows',len(rows),'diff',diff)
for k,v in sorted(out.items()): print(k,{x:y for x,y in v.items() if y!='allow'} or 'all allow')
# ranges in a file over 8 MiB: the reader's own range key, string or number
U=b'a'*63+b'\n'; n=10*1024*1024//64; k=5*1024*1024//64
open(D+'/big.txt','wb').write(U*k+'a\u200bb\n'.encode()+U*(n-k)); L=k+1; f=D+'/big.txt'
for a,tool,i in [("claude-code","Read",{"file_path":f,"offset":L,"limit":5}),("claude-code","Read",{"file_path":f,"offset":str(L),"limit":5}),("copilot","view",{"path":f,"view_range":[L,L+5]}),("kiro-v2","fs_read",{"operations":[{"path":f,"mode":"Line","start_line":L,"end_line":L+5}]}),("kiro-v3","read_file",{"path":f,"start_line":L,"end_line":L+5}),("cline","read_file",{"path":f,"start_line":L,"end_line":L+5}),("cursor","Read",{"file_path":f,"offset":L}),("pi","read",{"path":f,"offset":L}),("opencode-v2","read",{"filePath":f,"offset":L}),("claude-code","Read",{"file_path":f,"offset":-(n-k)-1}),("claude-code","Read",{"file_path":f})]: print(a,{x:y for x,y in i.items() if 'ath' not in x},call(a,tool,i))
