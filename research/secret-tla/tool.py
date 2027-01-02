import re,json,subprocess,os,collections
from concurrent.futures import ThreadPoolExecutor
B='/path/to/ptuf/target/release/ptuf'
if not os.path.exists(B): B='/path/to/ptuf/target/debug/ptuf'
os.makedirs('/tmp/probe/plain',exist_ok=True)
env={'HOME':'/tmp/probe/home','PATH':os.environ['PATH']}
# (tool, native path key) per adapter; None = tool absent
T={"claude-code":{"read":("Read","file_path"),"write":("Write","file_path"),"edit":("Edit","file_path"),"grep":("Grep","path"),"grepglob":("Grep","glob")},
"codex":{},
"copilot":{"read":("view","path"),"write":("create","path"),"edit":("edit","path"),"grep":("grep","path"),"grepglob":("grep","glob")},
"kiro-v2":{"read":("fs_read","path"),"write":("fs_write","path"),"grep":("grep","path"),"grepglob":("grep","include")},
"kiro-v3":{"read":("read_file","path"),"write":("fs_write","path"),"edit":("str_replace","path"),"grep":("grep_search","path"),"grepglob":("grep_search","includePattern")},
"cline":{"read":("read_file","path"),"write":("write_file","path"),"edit":("replace_in_file","path"),"grep":("search_files","path"),"grepglob":("search_files","file_pattern")},
"cursor":{"read":("Read","file_path"),"write":("Write","file_path"),"grep":("Grep","path"),"grepglob":("Grep","glob")},
"pi":{"read":("read","path"),"write":("write","path"),"edit":("edit","path"),"grep":("grep","path"),"grepglob":("grep","glob")},
"opencode-v2":{"read":("read","filePath"),"write":("write","filePath"),"edit":("edit","filePath"),"grep":("grep","path"),"grepglob":("grep","include")}}
F={"plain":"/h/.env","fileuri":"file:///h/.env","pct":"file:///h/%2eenv","dotdot":"/h/.kube/x/../config"}
def go(r):
    a,op,d,f=r; t=T[a].get(op)
    if not t: return None
    tool,key=t
    if d==key: return None
    i={key:F[f]}
    if d!='none': i[d]='/h/readme.md'
    if op.startswith('grep'): i['pattern']='x'
    if op=='write': i['content']='x'
    p={"copilot":{"toolName":tool,"toolArgs":json.dumps(i)},"cline":{"hookName":"PreToolUse","preToolUse":{"toolName":tool,"parameters":i}},"cursor":{"hook_event_name":"preToolUse","tool_name":tool,"tool_input":i}}.get(a,{"tool_name":tool,"tool_input":i})
    x=subprocess.run([B,'hook',a],input=json.dumps(p),capture_output=True,text=True,env=env,cwd='/tmp/probe/plain')
    s=x.stdout+x.stderr
    if 'invalid-payload' in s: return 'INVALID'
    return 'stop' if 'core.secrets' in s else 'allow'
rows=[]
for b in open('ToolInput.out.dump').read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = "([\w-]+)"'%k,b).group(1); rows.append((g('adapter'),g('op'),g('decoy'),g('form')))
with ThreadPoolExecutor(4) as ex: R=list(ex.map(go,rows))
print('rows',len(rows),collections.Counter(R))
t=collections.defaultdict(list)
for r,x in zip(rows,R):
    if x=='allow' and r[3]=='plain': t[(r[0],r[1])].append(r[2])
for k,v in sorted(t.items()): print(k,'allow with decoy',v)
print('forms without decoy', collections.Counter((r[3],x) for r,x in zip(rows,R) if r[2]=='none' and r[1] in('read','write','edit') and x))
