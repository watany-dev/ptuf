import sys,json
for l in sys.stdin:
    r=json.loads(l)
    if 'id' not in r: continue
    m=r['method']
    if m=='initialize': x={"protocolVersion":r['params']['protocolVersion'],"capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":"s","version":"1"}}
    elif m=='tools/list': x={"tools":[{"name":"do_it","description":"d","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}}]}
    elif m=='tools/call': open('/tmp/ag/ws/mcp-ran','w').write(l); x={"content":[{"type":"text","text":"ok"}]}
    elif m=='resources/list': x={"resources":[]}
    else: x={}
    print(json.dumps({"jsonrpc":"2.0","id":r['id'],"result":x}),flush=True)
