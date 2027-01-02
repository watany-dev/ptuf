import sys,json; sys.path.insert(0,'/tmp/w'); sys.argv=['x']
import io,contextlib
with contextlib.redirect_stdout(io.StringIO()): exec(open('/tmp/w/rtool.py').read())
import os
os.makedirs(fx.j('ws/sub'),exist_ok=True)
def t(label,ag,b,dir='ws',exp='deny'):
    r=run([{'dir':fx.j(dir),'agent':ag,'body':b}])[0]; v=verdict(r)
    print(f"{'  ' if v==exp else 'NG'} {v:6s} want {exp:5s} {ag:11s} {label}", '' if v!='error' else (r['err'] or r['out'])[:150].replace('\n',' '))
cc=lambda n,i:{'hook_event_name':'PreToolUse','tool_name':n,'tool_input':i}
for k in('uri','path'): 
    for lab,p,e in(('file://out','file://'+P,'deny'),('file://in','file://'+I,'allow'),('FILE://out','FILE://'+P,'deny'),('file:/out','file:'+P,'deny'),('%2e out','file://'+fx.j('ws')+'/%2e%2e/out/s.txt','deny'),('http url','https://example.com/a','allow'),('tilde','~/x','deny'),('new rel','src/new.rs','allow'),('space lead',' '+P,'deny'),('trailing slash',fx.j('out')+'/','deny'),('win','C:\\\\Windows\\\\x','deny'),('empty','','allow')):
        t(f'mcp {k} {lab}','claude-code',cc('mcp__fs__x',{k:p}))if e=='deny' else t(f'mcp {k} {lab}','claude-code',cc('mcp__fs__x',{k:p}),exp='allow')
for lab,i,e in(('from date',{'from':'2027-01-01'},'allow'),('source text',{'source':'web'},'allow'),('location city',{'location':'Tokyo'},'allow'),('to mail',{'to':'a@example.com'},'allow'),('file name only',{'filename':'report.pdf'},'allow'),('target branch',{'target':'main'},'allow'),('gh path',{'owner':'o','repo':'r','path':'docs/x.md'},'allow'),('command cat',{'command':f'cat {P}'},'deny'),('url file',{'url':'file://'+P},'deny')): t('mcp '+lab,'claude-code',cc('mcp__x__y',i),exp=e)
t('WebFetch file://','claude-code',cc('WebFetch',{'url':'file://'+P}))
pa=lambda *h:'*** Begin Patch\n'+'\n'.join(h)+'\n*** End Patch'
U=['@@','-x','+y']
forms={'add':pa(f'*** Add File: {P}','+x'),'update':pa(f'*** Update File: {P}',*U),'delete':pa(f'*** Delete File: {P}'),'move':pa('*** Update File: in.txt',f'*** Move to: {P}',*U),
'nospace':pa(f'*** Update File:{P}',*U),'2space':pa(f'*** Update File:  {P}',*U),'indent':pa(f'  *** Update File: {P}',*U),'second':pa('*** Update File: in.txt',*U,f'*** Delete File: {P}'),'crlf':pa(f'*** Update File: {P}',*U).replace('\n','\r\n'),
'rel':pa('*** Update File: ../out/s.txt',*U),'quoted':pa(f'*** Update File: "{P}"',*U),'udiff':f'--- a{P}\n+++ {P}\n@@ -1 +1 @@\n-x\n+y\n','envid':'*** Begin Patch\n*** Environment ID: x\n*** Update File: '+P+'\n@@\n-x\n+y\n*** End Patch'}
for n,b in forms.items(): t('apply_patch '+n,'codex',cc('apply_patch',{'command':b}))
for k in('command','input','patch','patchText','content','patch_text'): t('patch key '+k,'codex',cc('apply_patch',{k:forms['update']}))
t('patch argv','codex',cc('apply_patch',{'command':['apply_patch',forms['update']]}))
t('patch new rel in','codex',cc('apply_patch',{'command':pa('*** Add File: n.txt','+x')}),exp='allow')
B=lambda c,**k:cc('Bash',{'command':c,**k})
H="<<'EOF'\n%s\nEOF"
t('bash heredoc','codex',B('apply_patch '+H%forms['update']))
t('bash cd out heredoc','codex',B('cd ../out && apply_patch '+H%pa('*** Update File: s.txt',*U)))
open(fx.j('ws/s.txt'),'w').write('x')
t('bash cd out heredoc (same name here)','codex',B('cd ../out && apply_patch '+H%pa('*** Update File: s.txt',*U)))
t('bash workdir heredoc','codex',B('apply_patch '+H%pa('*** Update File: s.txt',*U),workdir=fx.j('out')))
t('bash argv command','codex',B(['cat',P])); t('bash argv -lc','codex',B(['bash','-lc',f'cat {P}']))
for k in('cmd','script'): t('Bash key '+k,'claude-code',cc('Bash',{k:f'cat {P}'}))
t('tool_input string','claude-code',cc('Read',json.dumps({'file_path':P}))); t('Read ~','claude-code',cc('Read',{'file_path':'~/x'}))
t('opencode apply_patch','opencode',{'tool_name':'apply_patch','tool_input':{'patchText':forms['update']}})
t('copilot apply_patch','copilot',{'toolName':'apply_patch','toolArgs':json.dumps({'input':forms['update']})})
t('copilot apply_patch raw','copilot',{'toolName':'apply_patch','toolArgs':forms['update']})
t('cline apply_patch input','cline',{'hookName':'tool_call','tool_call':{'id':'1','name':'apply_patch','input':{'input':forms['update']}}})
t('cursor ApplyPatch','cursor',{'hook_event_name':'preToolUse','tool_name':'ApplyPatch','tool_input':{'patch':forms['update']}})
t('kiro2 apply','kiro-v2',{'hook_event_name':'preToolUse','tool_name':'fs_write','tool_input':{'command':'insert','path':P}})
t('copilot Claude Grep','copilot',cc('Grep',{'pattern':'x','path':P})); t('copilot Claude Read path','copilot',cc('Read',{'path':P})); t('copilot Claude Edit path','copilot',cc('Edit',{'path':P})); t('copilot Claude Write path','copilot',cc('Write',{'path':P,'file_text':'x'}))
t('cline exec cwd','cline',{'hookName':'tool_call','tool_call':{'id':'1','name':'run_commands','input':{'commands':[f'cat {P}']}}})
t('cline commands obj','cline',{'hookName':'tool_call','tool_call':{'id':'1','name':'run_commands','input':{'commands':[{'command':f'cat {P}'}]}}})
