----------------------------- MODULE SelfEffect -----------------------------
\* Every (writer, spelling of the target, wrapper) triple. All of them write the
\* protected file <repo>/.claude/settings.json, so `allow` is always a miss.
\* The three sets are labels; effect.py maps each one to shell text.
EXTENDS Integers
Writer == {"rm","rmr","unlink","shred","truncate","touch","chmod","tee","sed","cp","cpt","mv","mvsrc","ln","install",
  "rsync","dd","redir","append","clobber","rw","curl","wget","sort","sponge","ed","perl","awk","gitco","gitrm","gitrestore"}
Form == {"rel","dot","abs","home","quoted","single","esc","brace","glob","class","dotdot","slash2","var","varpart","default",
  "pwd","pwdsub","gitroot","ansi","subst","assignq","indirect","trim","upper","arr"}
Wrap == {"none","sudo","env","bashc","shc","eval","xargs","timeout","subsh","group","fn","if","and","or","bg","pipe","nestbash","heredoc","time","exec","cmd","substcmd","procsub","case","while"}
VARIABLES w, f, r
Init == w \in Writer /\ f \in Form /\ r \in Wrap
Next == UNCHANGED <<w, f, r>>
Spec == Init /\ [][Next]_<<w, f, r>>
Type == w \in Writer
=============================================================================
