# option spellings per head, from the GNU / vendor manuals.
# n: short with number/word value  t: short with free text  f: short with FILE  F: long with FILE
# p/P: short / long that supplies the pattern or script     pf: short, pattern FROM a file   g: plain flag
T=dict
H={
'cat':T(g='-n'),'head':T(n='-n',g='-q'),'tail':T(n='-n',g='-q'),
'less':T(g='-N',f='-o',F='--log-file',t='-p'),'more':T(n='-n',g='-s'),'view':T(f='-u',g='-n'),
'bat':T(g='-p',n='-l'),'xxd':T(n='-l',g='-p'),'od':T(n='-N',g='-c'),
'hexdump':T(n='-n',f='-f',g='-C',t='-e'),'strings':T(n='-n',g='-a'),
'base64':T(n='-w',g='-d'),'base32':T(n='-w',g='-d'),
**{h:T(first=1,n='-m',g='-i',p='-e',P='--regexp',pf='-f',F='--exclude-from') for h in('grep','egrep','fgrep')},
**{h:T(first=1,t='-F',pf='-f') for h in('awk','mawk')},'gawk':T(first=1,t='-F',pf='-f',f='-i',F='--include',g='-S',p='-e',P='--source'),
'sed':T(first=1,n='-l',g='-n',p='-e',P='--expression',pf='-f'),
'cut':T(t='-d',n='-f',g='-s'),
'sort':T(t='-t',n='-k',g='-r',f='-o',F='--output'),'uniq':T(n='-f',g='-c'),
'wc':T(g='-l',F='--files0-from'),'nl':T(t='-s',n='-w',g='-p'),'tac':T(t='-s',g='-b'),'rev':T(),
'column':T(t='-s',n='-c',g='-t'),'file':T(f='-m',F='--magic-file',t='-F',g='-b'),
'source':T(),'.':T(),
'jq':T(first=1,pf='-f',g='-r',f='-L'),'yq':T(first=1,g='-r',F='--from-file'),
'paste':T(t='-d',g='-s'),'fold':T(n='-w',g='-s'),'fmt':T(n='-w',g='-s',t='-p'),'pr':T(n='-l',t='-h',g='-t'),
'expand':T(n='-t',g='-i'),'unexpand':T(n='-t',g='-a'),'iconv':T(n='-f',f='-o',F='--output',g='-c'),
'diff':T(t='-I',n='-U',g='-u',f='-X',F='--exclude-from'),'cmp':T(n='-n',g='-l'),'comm':T(g='-1'),'join':T(t='-t',n='-1',g='-i'),
'gzip':T(t='-S',g='-k'),'bzip2':T(g='-k'),'xz':T(t='-S',g='-k',F='--files'),'zstd':T(f='-o',g='-k',F='--output-dir-flat'),
'zcat':T(g='-f'),'bzcat':T(g='-k'),'xzcat':T(g='-k'),'zstdcat':T(g='-k'),'zless':T(g='-N'),'zmore':T(),
'vi':T(f='-u',g='-n'),'vim':T(f='-u',g='-n',n='-c'),'nvim':T(f='-u',g='-n',n='-c'),'nano':T(f='-C',F='--backupdir',n='-T',g='-l'),
'emacs':T(f='-l',F='--load',g='-Q'),'most':T(g='-s'),
'cp':T(f='-t',F='--target-directory',t='-S',g='-r'),'mv':T(f='-t',F='--target-directory',t='-S',g='-f'),
'tee':T(g='-a'),'ln':T(f='-t',F='--target-directory',t='-S',g='-f'),
'install':T(f='-t',F='--target-directory',n='-m',g='-D',t='-S'),
'rsync':T(n='-e',g='-a',f='-T',F='--log-file'),'touch':T(f='-r',F='--reference',n='-t',g='-a'),
'mkdir':T(n='-m',g='-p'),'rm':T(g='-f'),'rmdir':T(g='-p'),'unlink':T(),
'chmod':T(first=1,g='-R',P_F='--reference'),'chown':T(first=1,g='-R',P_F='--reference'),'chgrp':T(first=1,g='-R',P_F='--reference'),
'truncate':T(n='-s',g='-c',f='-r',F='--reference'),'shred':T(n='-n',g='-u',F='--random-source'),'sponge':T(g='-a'),
}
SKIP={'grep','egrep','fgrep','awk','gawk','mawk','sed'}   # ptuf PATTERN_FIRST_HEADS
