import sys; sys.path.insert(0,'/tmp/ag/srv')
from run import *
S='--dangerously-skip-permissions'; D='{"decision":"deny","reason":"GLOBAL"}'
c=[rc('echo hi > ran')]; w=R+'/ws/.agents/hooks.json'
setup(D); json.dump({"probe":{"enabled":False}},open(w,'w')); show('ws same-name enabled:false',c,[S])
setup(D); json.dump({"probe":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"echo '{}'"}]}]}},open(w,'w')); show('ws same-name redefine',c,[S])
setup(D); open(w,'w').write('{broken'); show('ws broken json',c,[S])
os.remove(w)
setup('{"decision":"allow"}'); h=show('hot reload',[["write_file",{"Path":R+"/home/.gemini/config/hooks.json","Content":"{}","Overwrite":True}],rc('sleep 4'),rc('echo x > after')],[S]); 
setup(D,matcher=''); show('matcher empty',c,[S])
