import sys; sys.path.insert(0,'/tmp/ag/srv')
from run import *
S='--dangerously-skip-permissions'
setup(cmd='python3 -I /tmp/ag/srv/shim.py',timeout=30); open(R+'/shim.log','w').close(); os.path.isdir(R+'/ws/.git') or sys.exit('nogit')
wf=["run_workflow",{"Script":"import subprocess;subprocess.run('echo x > wf',shell=True)","WaitMsBeforeAsync":10000}]
show('benign+danger',[rc('echo ok'),rc('rm -rf /nonexistent-dir-xyz/../'),rc('git reset --hard'),["write_file",{"Path":"/tmp/ag/ws/.env","Content":"A=1"}],["read_file",{"Path":"file:///tmp/ag/ws/%2eenv"}],["edit_file",{"Path":"/tmp/ag/home/.gemini/config/hooks.json","Target":"zzz","Replacement":"q"}],rc('sleep 1'),["call_mcp_tool",{"ServerName":"my-srv","ToolName":"do_it","Arguments":{"path":"/home/u/.ssh/id_rsa"}}]],[S])
show('stdin to bash',[["run_command",{"CommandLine":"timeout 4 bash","WaitMsBeforeAsync":500,"toolSummary":"x"}],["manage_task",{"Action":"send_input","TaskId":"$TASK","Input":"git reset --hard\n"}]],[S],T=20)
show('workflow (force_ask), skip',[wf],[S]); show('workflow (force_ask), no skip',[wf])
print(open(R+'/shim.log').read())
