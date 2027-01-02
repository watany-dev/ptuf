# Oracle: the real curl/wget fetch a harmless file from 127.0.0.1 into an empty dir.
# ptuf then judges "<same fetch>; bash <file it wrote>"; that line is never run.
import re,sys,os,tempfile,subprocess,threading,http.server,collections,shlex,concurrent.futures as cf
sys.path.insert(0,'/tmp/p')
from j import judge
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s): s.send_response(200); s.send_header('Content-Length','3'); s.end_headers(); s.wfile.write(b'hi\n')
    def log_message(*a): pass
srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),H); threading.Thread(target=srv.serve_forever,daemon=True).start()
P=srv.server_port
rows=[]
for b in open('f.dump').read().split('State ')[1:]:
    rows.append((re.search(r'tool = "(\w+)"',b)[1],re.findall(r'"([^"]+)"',re.search(r'opts = (<<.*?>>)',b,re.S)[1]),'last = TRUE' in b,'scheme = TRUE' in b))
env={'PATH':os.environ['PATH'],'HOME':'/nonexistent','no_proxy':'*'}
def line(r,host):
    t,o,l,s=r; u=('http://' if s else '')+host+'/i.sh'
    return ' '.join([t]+([*o,u] if l else [u,*o]))
def real(r):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(d+'/d')
        subprocess.run(shlex.split(line(r,f'127.0.0.1:{P}')),cwd=d,env=env,capture_output=True,timeout=20)
        return sorted(os.path.relpath(os.path.join(a,f),d) for a,_,fs in os.walk(d) for f in fs if open(os.path.join(a,f)).read()=='hi\n')
with cf.ThreadPoolExecutor(8) as e: R=list(e.map(real,rows))
json_out=[(r,f) for r,f in zip(rows,R)]; import json; json.dump(json_out,open("real.json","w"))
q=[(r,f,line(r,'h')+f'; bash {f}') for r,fs in zip(rows,R) for f in fs]
o=judge([c for *_,c in q])
print('option lists',len(rows),'write a file',len(q))
for t in('curl','wget'):
    k=[(r,f,c,x[0]) for (r,f,c),x in zip(q,o) if r[0]==t]; a=[z for z in k if z[3]=='Allow']
    print(t,'writes',len(k),'allow',len(a),collections.Counter(z[3] for z in k))
    print('  single-option allow with scheme:',[z[2] for z in a if z[0][3] and len(z[0][1])<=1 and z[0][2]])
    print('  no scheme allow',sum(not z[0][3] for z in a),'scheme allow',sum(z[0][3] for z in a))
# wrong name: ptuf stops a run of a file this fetch never wrote
neg=[(r,n,line(r,'h')+f'; bash {n}') for r,fs in zip(rows,R) for n in('x','i.sh','log','d/x','d/i.sh') if n not in fs]
on=judge([c for *_,c in neg]); b=[c for (_,_,c),x in zip(neg,on) if x[0]!='Allow']; print('stops for a file not written',len(b),'of',len(neg),b[:6])
