import json,subprocess,os
U='http://169.254.169.254/'
S={'url':{'url':U},'uri':{'uri':U},'urls[]':{'urls':[U]},'url[]':{'url':[U]},'nested':{'request':{'url':U}},'ok+uri':{'url':'http://ok.example/','uri':U},'json-string':None}
A={'claude-code':('WebFetch',lambda t,i:{'hook_event_name':'PreToolUse','tool_name':t,'tool_input':i}),
'copilot':('web_fetch',lambda t,i:{'toolName':t,'toolArgs':json.dumps(i)}),
'kiro-v2':('web_fetch',lambda t,i:{'hook_event_name':'preToolUse','tool_name':t,'tool_input':i}),
'kiro-v3':('web_fetch',lambda t,i:{'hook_event_name':'PreToolUse','tool_name':t,'tool_input':i}),
'cline':('fetch_web_content',lambda t,i:{'hookName':'PreToolUse','preToolUse':{'toolName':t,'parameters':i}}),
'cursor':('WebFetch',lambda t,i:{'hook_event_name':'preToolUse','tool_name':t,'tool_input':i}),
'pi':('web_fetch',lambda t,i:{'tool_name':t,'tool_input':i}),
'opencode':('webfetch',lambda t,i:{'tool_name':t,'tool_input':i})}
for a,(t,f) in A.items():
    r=[]
    for k,v in S.items():
        if v is None: continue
        p=subprocess.run(['/path/to/ptuf/target/debug/ptuf','hook',a],input=json.dumps(f(t,v)),cwd='/tmp/s4/w',capture_output=True,text=True,env={'HOME':'/tmp/s4/w/h','PATH':'/usr/bin:/bin'})
        o=p.stdout+p.stderr; r.append(f"{k}={'STOP' if 'cloud-metadata' in o or 'metadata services' in o else 'allow' if p.returncode==0 and not p.stderr else o.strip()[:90]}")
    print(a,*r,sep=' | ')
