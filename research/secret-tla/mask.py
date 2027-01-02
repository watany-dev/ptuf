import re,json,subprocess,collections
P={"bare":"SEC1","sq":"'SEC2 SEC3'","dq":'"SEC4 SEC5"',"dqesc":'"SEC6\\"SEC7"',"escsp":"SEC8\\ SEC9","escsemi":"SECa\\;SECb","ansi":"$'SECc\\'SECd'"}
C={"env":"API_TOKEN={} cmd","export":"export API_TOKEN={}","flag":"cmd --password {}","flageq":"cmd --password={}","curl":"curl -u u:{} http://h","mysql":"mysql -p{}","login":"docker login -p {}","npm":"npm config set //r/:_authToken {}","url":"git clone https://u:{}@h/r"}
rows=[]
for b in open('/tmp/tla/MaskWord.out.dump').read().split('State ')[1:]:
    c=re.search(r'carrier = "(\w+)"',b).group(1); w=re.findall(r'"(\w+)"',re.search(r'word = (.*)',b).group(1)); rows.append((c,tuple(w)))
words={w for _,w in rows}
s=''.join(f"set -- {''.join(P[p] for p in w)}; [ $# = 1 ] || echo bad\n" for w in words); print('words',len(words),'not one shell word:',subprocess.run(['bash'],input=s,capture_output=True,text=True).stdout.count('bad'))
cmds=[C[c].format(''.join(P[p] for p in w)) for c,w in rows]
import os
L='/tmp/tla/mask.jsonl'
if os.path.exists(L): os.remove(L)
r=subprocess.run(['/path/to/ptuf/target/release/mask',L],input='\n'.join(map(json.dumps,cmds)),capture_output=True,text=True,env={'HOME':'/tmp/probe/home'}); print(r.stderr[:300])
o=[json.loads(x)['commandRedacted'] for x in open(L)]
leak=[(c,w,x) for (c,w),x in zip(rows,o) if 'SEC' in x]; print('rows',len(rows),len(o),'leak',len(leak),collections.Counter(c for c,_,_ in leak),'empty',o.count(''))
for c,w,x in leak:
    if len(w)==1: print(c,w,C[c].format(P[w[0]]),'=>',x)
