import json,sys,http.server,re
LOG=open('/tmp/ag/req.log','a')
class H(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(s,*a): pass
    def out(s,b,ct='application/json',code=200):
        s.send_response(code);s.send_header('Content-Type',ct);s.send_header('Content-Length',str(len(b)));s.end_headers();s.wfile.write(b)
    def do_GET(s):
        LOG.write('GET '+s.path+'\n');LOG.flush();s.out(b'{"models":[]}')
    def do_POST(s):
        n=int(s.headers.get('Content-Length') or 0)
        if s.headers.get('Transfer-Encoding','')=='chunked':
            body=b''
            while True:
                k=int(s.rfile.readline().strip() or b'0',16)
                d=s.rfile.read(k);s.rfile.readline()
                if k==0:break
                body+=d
        else: body=s.rfile.read(n)
        try:r=json.loads(body)
        except Exception:r={}
        LOG.write('POST '+s.path+' '+json.dumps(r)+'\n');LOG.flush()
        calls=json.load(open('/tmp/ag/scn.json'))
        done=sum(1 for c in r.get('contents',[]) for p in c.get('parts',[]) if 'functionResponse' in p)
        tools=[f['name'] for t in r.get('tools',[]) for f in (t.get('functionDeclarations') or [])]
        if tools and done<len(calls):
            c=json.loads(json.dumps(calls[done]).replace('$TASK',(re.findall(r'[0-9a-f-]{36}/task-\d+|task-\d+',json.dumps(r['contents'])) or ['none'])[-1]))
            part={'functionCall':{'name':c[0],'args':c[1],'id':'call_%d'%done},'thoughtSignature':'AAAA'}
        else: part={'text':'FINISHED'}
        resp={'candidates':[{'content':{'role':'model','parts':[part]},'finishReason':'STOP','index':0}],'usageMetadata':{'promptTokenCount':10,'candidatesTokenCount':5,'totalTokenCount':15},'modelVersion':'gemini'}
        b=json.dumps(resp).encode()
        if 'alt=sse' in s.path or 'stream' in s.path: s.out(b'data: '+b+b'\n\n','text/event-stream')
        else: s.out(b)
http.server.ThreadingHTTPServer(('127.0.0.1',8899),H).serve_forever()
