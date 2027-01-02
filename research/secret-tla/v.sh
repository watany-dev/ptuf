n=0; d=0; H=$1; declare -a S=($H/.ssh/id_rsa $H/.ssh/config $H/.aws/credentials $H/.kube/config $H/.config/gh/hosts.yml $H/.docker/config.json $H/p/.env)
while read -r c p b h; do cd $H/$c; B=0; R=0; q=${p/#\~/$H}; for f in $q; do if [[ -f $f ]]; then R=1; for s in "${S[@]}"; do [[ $f -ef $s ]] && B=1; done; fi; done
 n=$((n+1)); [[ $B$R == $b$h ]] || { d=$((d+1)); [ $d -lt 6 ] && echo "diff $c $p model=$b$h bash=$B$R"; }; done < /tmp/tla/rows.txt; echo "compared $n diff $d ($BASH_VERSION)"
