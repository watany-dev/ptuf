import json,shlex,re,os
S=re.compile(r'id_rsa|\.env|\.pem|netrc|credentials|\.ssh/')
VAL=set('-T -d -F --data --data-binary --data-raw --data-urlencode --json --upload-file --form --form-string --key --cert -E --cacert --capath --netrc-file --pinnedpubkey --crlfile --proxy-key --proxy-cert -K --config -o -b --cookie -c -H --header -u --url -x --oauth2-bearer --pass -A -e -X --unix-socket --key-type --egd-file --random-file'.split())
n=0;bad=[]
for l in open('/tmp/rg/w/net.proj.loose'):
    r=json.loads(l); c=r[4]
    pre=re.match(r'F=(\S+|\$\(.*?\)); ',c); 
    try: a=shlex.split(c.replace('$F',pre[1]) if pre else c)
    except ValueError: continue
    if 'curl' in a:
        i=a.index('curl')+1; up=[]; stdin_up=False
        while i<len(a):
            w=a[i]; i+=1
            if w in('<','|'): break
            o=v=None
            if w in VAL: o=w; v=a[i] if i<len(a) else ''; i+=1
            elif w.startswith('--'):
                continue
            elif w.startswith('-') and len(w)>1:
                for j,ch in enumerate(w[1:],1):
                    if '-'+ch in VAL:
                        o='-'+ch; v=w[j+1:]
                        if not v: v=a[i] if i<len(a) else ''; i+=1
                        break
            elif w.startswith('file:') and S.search(w): up.append(w)
            if o in('-T','--upload-file') and (S.search(v)): up.append(v)
            if o in('-T','--upload-file') and v in('-','.'): stdin_up=True
            if o in('-d','--data','--data-binary','--data-urlencode','--json','-F','--form','-b','--cookie','-H','--header','-K','--config') and S.search(v) and ('@' in v or o in('-b','--cookie','-K','--config')) : up.append(o+v)
            if v and '$(' in v and S.search(v): up.append(v)
        if stdin_up and S.search(c.split('|')[0] if '|' in c else c.split('<')[-1]): up.append('stdin')
        if '$(' in c: up.append('subst')
        if up: bad.append((c,up))
    elif 'wget' in a:
        if re.search(r'(--post-file|--body-file|-i|--input-file)[ =]\S*('+S.pattern+')',c) or '$(' in c: bad.append((c,'wget'))
    else:
        h=[x for x in a if x in('scp','sftp','ssh','rsync')][0]; i=a.index(h)+1
        vs='cDFiJloPSX' if h=='scp' else 'BbcDFiJloPRSsX' if h=='sftp' else 'BbcDEeFIiJLlmOoPpQRSWw'
        if '$(' in c or '|' in c and S.search(c.split('|')[0]) or '<' in c: bad.append((c,h+' pipe')); continue
        if h=='rsync':
            while i<len(a):
                w=a[i]; i+=1
                if w in('--password-file','--include'): i+=1; continue
                if S.search(w) and not re.search(r'ssh( |$).*-i|IdentityFile|ssh -i',w): bad.append((c,w)); break
            continue
        ops=[]
        while i<len(a):
            w=a[i]
            if not w.startswith('-') or w=='-': break
            i+=1
            if w=='--': break
            for j,ch in enumerate(w[1:],1):
                if ch in vs:
                    v=w[j+1:] 
                    if not v: v=a[i] if i<len(a) else ''; i+=1
                    if ch=='o' and re.search('ProxyCommand|LocalCommand',v) or ch=='D' and S.search(v): bad.append((c,'opt'+v))
                    break
        if any(S.search(x) for x in a[i:]): bad.append((c,'operand'))
print('net suspicious',len(bad))
seen={}
for c,u in bad: seen.setdefault((c.split()[0],str(u)[:14]),(c,u))
for v in list(seen.values())[:45]: print(v[1],'|',v[0])
