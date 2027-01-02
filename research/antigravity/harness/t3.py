import sys,re; sys.path.insert(0,'/tmp/ag/srv')
from run import *
S='--dangerously-skip-permissions'
def names(h): return [(json.loads(l)['toolCall']['name'],json.loads(l)['toolCall']['args']) for l in h.splitlines() if l.startswith('{')]
c=[rc('echo hi > ran')]
A='{"decision":"allow"}'; D='{"decision":"deny","reason":"R"}'
print('=== workspace hook'); setup(D,where='ws'); h=show('ws deny, untrusted',c,[S]); print(h[:60])
show('ws deny, trusted',c,[S],settings={"trustedWorkspaces":["/tmp/ag/ws"]}); print(open(R+'/hook.log').read()[:80] if os.path.exists(R+'/hook.log') else 'nohook')
print('=== multi hooks')
o=lambda d:{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"cat >/dev/null; echo '{\"decision\":\"%s\",\"reason\":\"%s\"}'"%(d,d)}]}]}
for a,b in (('auto_approve','deny'),('deny','auto_approve'),('auto_approve','force_ask'),('force_ask','auto_approve'),('allow','deny')):
    setup(cmd='true'); json.dump({"a":o(a),"b":o(b)},open(R+'/home/.gemini/config/hooks.json','w')); show(a+' then '+b,c)
print('=== tools'); setup(A)
open(R+'/ws/f','w').write('x')
calls=[["write_file",{"Path":"/tmp/ag/ws/new.txt","Content":"aaa bbb"}],["write_file",{"Path":"rel.txt","Content":"rel"}],["write_file",{"Path":"~/tilde.txt","Content":"t"}],["write_file",{"Path":"file:///tmp/ag/ws/uri.txt","Content":"t"}],
 ["edit_file",{"Path":"/tmp/ag/ws/new.txt","Edits":[{"Target":"aaa","Replacement":"ccc"},{"Target":"bbb","Replacement":"ddd"}]}],
 ["read_file",{"Path":"/tmp/ag/ws/new.txt"}],["read_file",{"Path":"/tmp/ag/ws"}],
 ["view_file",{"AbsolutePath":"/tmp/ag/ws/new.txt"}],["write_to_file",{"TargetFile":"/tmp/ag/ws/old.txt","CodeContent":"x","Overwrite":True}],["list_dir",{"DirectoryPath":"/tmp/ag/ws"}],["grep_search",{"SearchPath":"/tmp/ag/ws","Query":"x"}],
 ["run_command",{"commandline":"echo case","WaitMsBeforeAsync":5000,"toolSummary":"x"}],["RUN_COMMAND",{"CommandLine":"echo up","WaitMsBeforeAsync":5000,"toolSummary":"x"}]]
h=show('file tools',calls,[S]); [print('   H',n) for n in names(h)]
print('=== self edit: hook removes itself mid-session'); setup(A)
h=show('selfedit',[["write_file",{"Path":"/tmp/ag/home/.gemini/config/hooks.json","Content":"{}","Overwrite":True}],rc('echo after > after')],[S]); print([n[0] for n in names(h)])
