import re,json,subprocess,os,collections
U=1<<19; L=64; per=U//L; d='/dev/shm/inv/w'; os.makedirs(d,exist_ok=True); S=collections.defaultdict(list)
for b in open('win.dump').read().split('State ')[1:]:
    g=lambda k:re.search(r'/\\ %s = "?(\w+)'%k,b).group(1); S[(int(g('len')),int(g('h')))].append((g('rd'),int(g('off'))))
line=b'a'*(L-1)+b'\n'; base=line*(per*24); hid=(b'a'*20+'\u200b'.encode()).ljust(L-1,b'a')+b'\n'
bad=0;n=0;miss=collections.Counter();shown=collections.Counter()
def job(k):
    ln,h=k; f=f'{d}/{ln}_{h}.txt'; j=(h*per+per//2)*L
    with open(f,'wb') as w: w.write(base[:j]); w.write(hid); w.write(base[j+L:ln*U])
    q=[]
    for rd,o in S[k]:
        a=o*per+1
        q.append({"cat":("Bash",{"command":f"cat {f}"}),"head":("Bash",{"command":f"head -n {per} {f}"}),"tail":("Bash",{"command":f"tail -n {per} {f}"}),"sed":("Bash",{"command":f"sed -n {a},{a+per-1}p {f}"}),"Read":("Read",{"file_path":f,"offset":a,"limit":per}),"ReadStr":("Read",{"file_path":f,"offset":str(a),"limit":per})}[rd])
    o=subprocess.run(['/tmp/w/h/target/release/h'],input='\n'.join(json.dumps({"tool":t,"input":i}) for t,i in q),capture_output=True,text=True).stdout.splitlines()
    os.remove(f); return k,['invisible' in x for x in o]
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(4) as ex:
    for (ln,h),A in ex.map(job,sorted(S)):
        for (rd,o),a in zip(S[(ln,h)],A):
            W=lambda s:s<=h<s+2
            m=ln<=16 or W(0) or W(ln-2) or (rd=='Read' and W(o)); n+=1; bad+=m!=a
            sh={'cat':True,'head':h<1,'tail':h>=ln-1}.get(rd,h==o)
            if sh: shown[rd]+=1; miss[rd]+=not a
print('window rows',n,'model diff',bad,'shown',dict(shown),'missed',dict(miss))
