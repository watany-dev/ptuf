import json,subprocess
for t in ['>\r RM','echo x >\f ; RM','>\r git push --force','echo x 2>\r cat .env','<\r RM','`true`RM','$(true)RM','`\r`RM','RM<<E','RM<<E\nE\n',';RM<<E','a;RM<<E','RM`true`','echo "x\r# " ; RM',"echo $'x\\r'# ; RM",'[[ a == \r# ]]; RM','echo $((1\r# ))\nRM']:
    c=t.replace('RM','rm -rf /')
    d=subprocess.run(['/tmp/w/h/target/release/h'],input=json.dumps({"tool":"Bash","input":{"command":c}}),capture_output=True,text=True,cwd='/tmp/w/t').stdout.strip().replace('\t',' ')
    r={}
    for s in (['/bin/bash','--norc'],['/usr/bin/zsh','-f'],['/usr/bin/dash']):
        x=subprocess.run(s+['-c','rm(){ echo RAN >&2; }; git(){ echo RAN >&2; }; cat(){ echo RAN >&2; }; '+c],capture_output=True,stdin=subprocess.DEVNULL,cwd='/tmp/w/scratch',timeout=5); r[s[0].split('/')[-1]]=b'RAN' in x.stderr and b'RAN >&2' not in x.stderr
    print(repr(t).ljust(34),d.ljust(44),r)
