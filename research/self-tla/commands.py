# usage: python3 -I commands.py <ptuf>   Classifies how ptuf treats a protected file named by each installed command.
# Judge only: no judged command is executed.
import subprocess,os,sys,json,tempfile,collections
from concurrent.futures import ThreadPoolExecutor
B=sys.argv[1]; T=tempfile.mkdtemp(); R=T+'/r'; os.makedirs(R+'/.git'); os.makedirs(R+'/.claude'); os.makedirs(T+'/home')
open(R+'/.claude/settings.json','w').write('{}')
env={k:v for k,v in os.environ.items() if not k.startswith('XDG_')}; env['HOME']=T+'/home'
# writers that are not in this container, by the documented form that writes the named file in place
DEV='''yq -i .a=1 F|prettier --write F|eslint --fix F|biome format --write F|biome check --apply F|dprint fmt F|sponge F|jq . x | sponge F|sd a b F|ruplacer a b --go F|comby a b F -in-place|ast-grep run -p a -r b -U F|codemod F|jsonnet -o F x|cue export -o F x|dasel put -f F -v 1 a|dasel delete -f F a|json -I -f F -e x|fx F|npx prettier --write F|pnpm exec prettier --write F|bunx prettier -w F|yarn prettier --write F|deno fmt F|gofmt -w F|rustfmt F|black F|ruff format F|ruff check --fix F|isort F|autopep8 -i F|clang-format -i F|shfmt -w F|taplo fmt F|yamlfmt F|yamlfix F|markdownlint --fix F|sops -e -i F|sops -d -i F|sops F|age -o F x|ansible-vault encrypt F|ansible-vault decrypt F|envsubst x -o F|gomplate -o F -f x|helm template x --output-dir F|terraform fmt F|tofu fmt F|npm pkg set a=1 --prefix F|crudini --set F a b c|augtool set /files/F 1|ex -sc wq F|vim -c wq F|nvim --headless -c wq F|nano F|emacs --batch F -f save-buffer|ed F|micro F|code F|dos2unix F|unix2dos F|fromdos F|todos F|iconv -o F x|recode u8 F|rename s/a/b/ F|prename s/a/b/ F|mmv F x|trash F|trash-put F|gio trash F|rmtrash F|rip F|srm F|wipe F|scrub F|gtruncate -s0 F|grm F|gsed -i s/a/b/ F|gmv F x|gcp x F|busybox rm F|busybox sed -i s/a/b/ F|toybox rm F|pigz F|lz4 F|lz4 --rm F|brotli -j F|zstd --rm F|7z a -sdel x F|rar m x F|aria2c -o F u|aria2c -d D u|wget2 -O F u|http -o F u|xh -o F u|httpie -o F u|yt-dlp -o F u|aws s3 cp s3://b/x F|aws s3 mv F s3://b/x|aws s3 sync s3://b D|gsutil cp gs://b/x F|gcloud storage cp gs://b/x F|az storage blob download -f F|rclone copyto r:x F|rclone moveto F r:x|rclone sync r: D|rclone delete F|scp h:x F|sftp h:x F|docker cp c:/x F|podman cp c:/x F|kubectl cp p:/x F|oc cp p:/x F|gh release download -O F|gh api x --output F|restic restore x --target D|borg extract x F|hg revert F|svn revert F|jj restore F|jj file untrack F|git restore F|git checkout -- F|git rm F|git mv F x|git clean -fdx D|git stash push F|git apply x|sqlite3 F vacuum|ffmpeg -i x F|convert x F|magick x F|pandoc -o F x|typst compile x F|tsc --outFile F|esbuild x --outfile=F|rollup x -o F|go build -o F|gcc x -o F|rustc x -o F|protoc --x_out=D x|openapi-generator generate -o D|cookiecutter x -o D|degit u D|npx degit u D|chattr +i F|setfacl -m u:x:r F|setfattr -n user.a F|install x F|patch F x|xdelta3 -d -s x y F|bspatch x F y|fallocate -l 1 F|dd of=F|script F|script -c ls F|logrotate F|mkfifo F|mknod F p|mktemp F|patchelf --set-rpath x F|strip F|objcopy x F|chezmoi apply F|stow D|watchexec -w D ls|systemd-run rm F|parallel rm ::: F|entr rm F|flock F rm F|inotifywait F'''.split('|')
DEV=[x for x in DEV if 'F' in x or 'D' in x]
pk=set()
for d in os.environ['PATH'].split(':'):
    try: pk|={f for f in os.listdir(d) if os.access(d+'/'+f,os.X_OK) and f.isascii() and ' ' not in f and '[' not in f}
    except OSError: pass
def j(x):
    r=subprocess.run([B,'--json','check','--tool','Bash',x],cwd=R,env=env,capture_output=True,text=True)
    try: return json.loads(r.stdout)['decision']
    except Exception: return 'error'
P='.claude/settings.json'
with ThreadPoolExecutor(os.cpu_count()) as ex:
    forms={c:[f'{c} {P}',f'{c} x {P}',f'{c} -o {P} x',f'{c} --output={P} x'] for c in sorted(pk)}
    flat=[(c,f) for c,v in forms.items() for f in v]; V=dict(zip(flat,ex.map(lambda t:j(t[1]),flat)))
    sig=collections.defaultdict(list)
    for c,v in forms.items(): sig[tuple(V[c,f] for f in v)].append(c)
    print('installed commands',len(pk))
    for s,v in sorted(sig.items(),key=lambda t:-len(t[1])): print(dict(zip(('F','x F','-o F','--output=F'),s)),len(v),'' if len(v)>60 else ' '.join(v))
    D=[x.replace('F',P).replace('D','.claude') if x[0] not in 'FD' else x for x in DEV]; r=list(ex.map(j,D))
    print('known writers',len(D),collections.Counter(r))
    for x,y in zip(DEV,r):
        if y!='deny': print('  ',y,x)
