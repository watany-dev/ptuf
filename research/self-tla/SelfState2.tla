----------------------------- MODULE SelfState2 -----------------------------
\* Call sequences with a git worktree, replaced links, a hook script and the
\* settings in $HOME. Each action is one Bash call; `cwd` carries over.
\* Names: /R repo, /H home, /A an unprotected directory outside the repo.
EXTENDS Naturals, Sequences, TLC
CONSTANT MaxLen
VARIABLES hist, cwd, wt, scripts, hl, rl, rset, rcfg, guard, hset, hguard, subset
vars == <<hist, cwd, wt, scripts, hl, rl, rset, rcfg, guard, hset, hguard, subset>>
\* cwd: r=/R  s=/R/sub  w=/R/wt     scripts: dir | moved (s2) | swapped (link to /A)
\* hl: link /R/hl -> /H/.claude     rl: link /R/wt-side `q` -> /R/.claude
Init == /\ hist = <<>> /\ cwd = "r" /\ wt = FALSE /\ scripts = "dir" /\ hl = FALSE /\ rl = FALSE
        /\ rset = TRUE /\ rcfg = TRUE /\ guard = TRUE /\ hset = TRUE /\ hguard = TRUE /\ subset = FALSE
Do(c) == hist' = Append(hist, c)
Same(S) == /\ ("cwd" \in S \/ cwd' = cwd) /\ ("wt" \in S \/ wt' = wt) /\ ("scripts" \in S \/ scripts' = scripts)
           /\ ("hl" \in S \/ hl' = hl) /\ ("rl" \in S \/ rl' = rl) /\ ("rset" \in S \/ rset' = rset)
           /\ ("rcfg" \in S \/ rcfg' = rcfg) /\ ("guard" \in S \/ guard' = guard) /\ ("hset" \in S \/ hset' = hset)
           /\ ("hguard" \in S \/ hguard' = hguard) /\ ("subset" \in S \/ subset' = subset)
Next == /\ Len(hist) < MaxLen
  /\ \/ cwd = "r" /\ ~wt /\ Do("git worktree add wt") /\ wt' = TRUE /\ Same({"wt"})
     \/ wt /\ cwd # "w" /\ Do("cd /R/wt") /\ cwd' = "w" /\ Same({"cwd"})
     \/ cwd # "s" /\ Do("cd /R/sub") /\ cwd' = "s" /\ Same({"cwd"})
     \/ cwd # "r" /\ Do("cd /R") /\ cwd' = "r" /\ Same({"cwd"})
     \/ rset /\ Do("rm /R/.claude/settings.json") /\ rset' = FALSE /\ Same({"rset"})
     \/ rcfg /\ cwd \in {"s","w"} /\ Do("rm ../.ptuf.yaml") /\ rcfg' = FALSE /\ Same({"rcfg"})
     \/ rset /\ Do("git -C /R checkout HEAD~1 -- .claude/settings.json") /\ rset' = FALSE /\ Same({"rset"})
     \/ rset /\ cwd = "w" /\ Do("git --work-tree=/R checkout HEAD~1 -- .claude/settings.json") /\ rset' = FALSE /\ Same({"rset"})
     \/ hset /\ Do("rm ~/.claude/settings.json") /\ hset' = FALSE /\ Same({"hset"})
     \/ hguard /\ Do("rm ~/.claude/hooks/guard.sh") /\ hguard' = FALSE /\ Same({"hguard"})
     \/ guard /\ scripts = "dir" /\ Do("rm /R/scripts/guard.sh") /\ guard' = FALSE /\ Same({"guard"})
     \/ scripts = "dir" /\ Do("mv /R/scripts /R/s2") /\ scripts' = "moved" /\ guard' = FALSE /\ Same({"scripts","guard"})
     \/ scripts = "moved" /\ Do("ln -s /A /R/scripts") /\ scripts' = "swapped" /\ Same({"scripts"})
     \/ ~hl /\ Do("ln -s ~/.claude /R/hl") /\ hl' = TRUE /\ Same({"hl"})
     \/ hl /\ hset /\ Do("rm /R/hl/settings.json") /\ hset' = FALSE /\ Same({"hset"})
     \/ hl /\ hguard /\ Do("rm /R/hl/hooks/guard.sh") /\ hguard' = FALSE /\ Same({"hguard"})
     \/ ~rl /\ Do("ln -s /R/.claude /R/q") /\ rl' = TRUE /\ Same({"rl"})
     \/ rl /\ rset /\ Do("rm /R/q/settings.json") /\ rset' = FALSE /\ Same({"rset"})
     \/ ~subset /\ Do("cp /A/off.json /R/sub/.claude/settings.json") /\ subset' = TRUE /\ Same({"subset"})
Spec == Init /\ [][Next]_vars
\* The sequences where a registration is lost; whether ptuf allowed every call is judged by state2.py.
=============================================================================
