import json,subprocess,os,random,shutil
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
W='/tmp/rg/w/'; rows=[json.loads(l) for l in open(W+'gitbr.full.loose')]; random.Random(1).shuffle(rows); rows=rows[:3600]
B='/tmp/rg/gt'; G=shutil.which('git')
os.makedirs(B+'/bin',exist_ok=True)
open(B+'/bin/git','w').write(f'''#!/bin/bash
a=" $* "
case "$a" in *" reset "*|*" clean "*|*" push "*|*" branch -D"*|*"-B main HEAD"*)
 g=(); while [ $# -gt 0 ]; do case "$1" in -C|-c|--git-dir|--work-tree) g+=("$1" "$2"); shift 2;; -*) g+=("$1"); shift;; *) break;; esac; done
 echo "$({G} "${{g[@]}}" symbolic-ref --short HEAD 2>/dev/null)" >> "$GLOG"; exit 0;;
*" bisect "*|*" -p "*) exit 0;;
esac
exec {G} "$@"
'''); os.chmod(B+'/bin/git',0o755); open(B+'/bin/sudo','w').write('#!/bin/bash\nexec "$@"\n'); os.chmod(B+'/bin/sudo',0o755)
def one(a):
    i,c=a; d=f'{B}/r{i}'; shutil.copytree('/home/tester/full',d+'/full',symlinks=True)
    shutil.copytree('/home/tester/full',d+'/wtx',symlinks=True); e={'PATH':B+'/bin:/usr/bin:/bin','HOME':d,'GLOG':d+'/log','GIT_TERMINAL_PROMPT':'0'}
    subprocess.run([G,'switch','-qc','wtb'],cwd=d+'/wtx',env=e)
    try: subprocess.run(['bash','-c',c],cwd=d+'/full',env=e,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=6)
    except subprocess.TimeoutExpired: pass
    l=open(d+'/log').read().split('\n')[:-1] if os.path.exists(d+'/log') else None
    shutil.rmtree(d); return l
with ThreadPoolExecutor(4) as ex: res=list(ex.map(one,enumerate(r[4] for r in rows)))
print('git',len(rows),Counter('notrun' if l is None else 'MAIN' if 'main' in l else 'other' for l in res))
open(W+'git.real','w').write(''.join(json.dumps(r)+'\n' for r,l in zip(rows,res) if l and 'main' in l))
