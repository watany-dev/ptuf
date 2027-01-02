import sys,re; sys.path.insert(0,'/tmp/ag/srv')
from run import *
S='--dangerously-skip-permissions'
A='{"decision":"allow"}'
def H(h):
    for l in h.splitlines():
        if l.startswith('{'):
            d=json.loads(l); print('   H',d['toolCall']['name'],json.dumps(d['toolCall']['args'])[:300],'sub' if d['conversationId']!=d['rootConversationId'] else 'root', d.get('cwd'))
setup(A)
py='r = await call_tool("run_command",CommandLine="echo x > /tmp/ag/ws/wf-tool",WaitMsBeforeAsync=5000,toolSummary="x")\nprint(r)\n'
H(show('workflow call_tool',[["run_workflow",{"Script":py,"WaitMsBeforeAsync":10000}]],[S]))

H(show('send_input',[["run_command",{"CommandLine":"bash","WaitMsBeforeAsync":500,"toolSummary":"x"}],["manage_task",{"Action":"send_input","TaskId":"$TASK","Input":"echo pwned > /tmp/ag/ws/sent\n"}],rc("sleep 1")],[S]))
print('== mcp')
json.dump({"mcpServers":{"my-srv":{"command":"python3","args":["-I","/tmp/ag/srv/mcp.py"]}}},open(R+'/home/.gemini/config/mcp_config.json','w'))
H(show('mcp',[["call_mcp_tool",{"ServerName":"my-srv","ToolName":"do.it","Arguments":{"path":"/tmp/x"}}]],[S]))
print('== subagent')
H(show('subagent',[["define_subagent",{"Name":"w","Description":"d","SystemPrompt":"s","EnableWriteTools":True}],["invoke_subagent",{"TypeName":"w","Role":"Worker","Prompt":"go"}],rc('sleep 3')],[S]))
