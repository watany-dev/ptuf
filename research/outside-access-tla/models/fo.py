exec(open('/tmp/w/forms.py').read().split("for k in('uri','path')")[0])
c=f'cat {P}'
cl=lambda n,i:{'hookName':'tool_call','tool_call':{'id':'1','name':n,'input':i}}
for lab,i in(('command:[..]',{'command':['bash','-lc',c]}),('cmd',{'cmd':c}),('script',{'script':c}),('commands:[..]',{'commands':[c]}),('commands:[{}]',{'commands':[{'command':c}]}),('missing',{})):
    for ag,b in(('claude-code',cc('Bash',i)),('codex',cc('Bash',i)),('copilot',{'toolName':'bash','toolArgs':json.dumps(i)}),('copilot',cc('Bash',i)),('opencode',{'tool_name':'bash','tool_input':i}),('pi',{'tool_name':'bash','tool_input':i}),('cline',cl('execute_command',i)),('cursor',{'hook_event_name':'preToolUse','tool_name':'Shell','tool_input':i}),('kiro-v2',{'hook_event_name':'preToolUse','tool_name':'execute_bash','tool_input':i}),('kiro-v3',cc('execute_bash',i))): t(lab,ag,b)
