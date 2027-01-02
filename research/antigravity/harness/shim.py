import sys,json,os,subprocess,shlex
from urllib.parse import unquote
d=json.load(sys.stdin); n=d['toolCall']['name']; a=d['toolCall']['args']
def p(x):
    if x.startswith('file://'):
        x=x[7:]; x=x[x.index('/'):]; x=unquote(x)
    return x
if n=='run_command': t,i='Bash',{'command':a['CommandLine']}
elif n=='manage_task' and a.get('Action')=='send_input': t,i='Bash',{'command':a.get('Input','')}
elif n=='run_workflow': t,i='Bash',{'command':'python3 -c '+shlex.quote(a['Script']) if 'Script' in a else 'python3 '+shlex.quote(a['ScriptPath'])}
elif n=='read_file': t,i='Read',{'file_path':p(a['Path'])}
elif n=='write_file': t,i='Write',{'file_path':p(a['Path']),'content':a['Content']}
elif n=='edit_file': t,i='Edit',{'file_path':p(a['Path']),'new_string':'\n'.join(e['Replacement'] for e in a.get('Edits',[])) or a.get('Replacement','')}
elif n=='call_mcp_tool': t,i='mcp__%s__%s'%(a['ServerName'],a['ToolName']),a['Arguments']
else: t,i='mcp__antigravity__'+n,a
os.chdir(d['cwd'])
r=subprocess.run(['/path/to/ptuf/target/release/ptuf','hook','claude-code'],input=json.dumps({'tool_name':t,'tool_input':i}),capture_output=True,text=True)
o=json.loads(r.stdout)['hookSpecificOutput'] if r.stdout.strip() else {}
k={'deny':'deny','ask':'force_ask'}.get(o.get('permissionDecision'),'allow')
open('/tmp/ag/shim.log','a').write('%s -> %s %s\n'%(n,k,(o.get('permissionDecisionReason','').split('\n')[0])))
print(json.dumps({'decision':k,'reason':o.get('permissionDecisionReason','').split('\n')[0]}))
