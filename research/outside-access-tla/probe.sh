T=$(cat /tmp/w/T); export HOME=$T/home; D=${2:-$T/ws}; cd $D
while IFS= read -r c; do [ -z "$c" ] && continue
 case "$c" in \#*) echo "$c"; continue;; esac
 o=$(/path/to/ptuf/target/release/ptuf --json check --tool Bash "$c" 2>/dev/null)
 printf '%-6s %-60s %s\n' "$(jq -r '.decision//.result.decision' <<<"$o")" "$c" "$(jq -r '[.. | .rule_id? // .ruleId? // empty]|unique|join(",")' <<<"$o")"
done < $1
