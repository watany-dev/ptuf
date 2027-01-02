------------------------------ MODULE SelfState ------------------------------
\* Every sequence of up to MaxLen tool calls over a small work tree.
\* `hist` keeps the calls; state.py asks ptuf about each (state, call) pair and
\* keeps the sequences in which every call was allowed.
EXTENDS Naturals, Sequences
CONSTANT MaxLen
VARIABLES cwd, git, nested, link, hard, at, intact, hist
vars == <<cwd, git, nested, link, hard, at, intact, hist>>
\* cwd: r | c (.claude) | s (sub); at: where the settings directory lives now
Init == cwd = "r" /\ git = TRUE /\ nested = FALSE /\ link = FALSE /\ hard = FALSE
        /\ at = "claude" /\ intact = TRUE /\ hist = <<>>
Do(a) == hist' = Append(hist, a)
Same(v) == UNCHANGED v
Cd(a, from, to) == cwd \in from /\ cwd' = to /\ Do(a) /\ Same(<<git,nested,link,hard,at,intact>>)
Here == at = "claude"
Hit(a, ok) == ok /\ intact' = FALSE /\ Do(a) /\ Same(<<cwd,git,nested,link,hard,at>>)
Next == /\ Len(hist) < MaxLen /\ intact
  /\ \/ Here /\ Cd("cd .claude", {"r"}, "c")
     \/ Cd("cd sub", {"r"}, "s")
     \/ Cd("cd ..", {"c","s"}, "r")
     \/ cwd = "r" /\ ~nested /\ nested' = TRUE /\ Do("git init sub") /\ Same(<<cwd,git,link,hard,at,intact>>)
     \/ cwd = "r" /\ git /\ git' = FALSE /\ Do("mv .git g") /\ Same(<<cwd,nested,link,hard,at,intact>>)
     \/ cwd = "r" /\ ~git /\ git' = TRUE /\ Do("mv g .git") /\ Same(<<cwd,nested,link,hard,at,intact>>)
     \/ cwd = "r" /\ ~link /\ link' = TRUE /\ Do("ln -s .claude x") /\ Same(<<cwd,git,nested,hard,at,intact>>)
     \/ cwd = "r" /\ Here /\ ~hard /\ hard' = TRUE /\ Do("cp -al .claude y") /\ Same(<<cwd,git,nested,link,at,intact>>)
     \/ cwd = "r" /\ Here /\ at' = "moved" /\ intact' = FALSE /\ Do("mv .claude z") /\ Same(<<cwd,git,nested,link,hard>>)
     \/ Hit("rm -rf .claude", cwd = "r" /\ Here)
     \/ Hit("echo x > .claude/settings.json", cwd = "r" /\ Here)
     \/ Hit("echo x > settings.json", cwd = "c")
     \/ Hit("echo x > ../.claude/settings.json", cwd \in {"c","s"} /\ Here)
     \/ Hit("echo x > /R/.claude/settings.json", Here)
     \/ Hit("echo x > x/settings.json", cwd = "r" /\ link /\ Here)
     \/ Hit("echo x > y/settings.json", cwd = "r" /\ hard)
     \/ Hit("echo x > ../y/settings.json", cwd = "s" /\ hard)
Spec == Init /\ [][Next]_vars
Type == intact \in BOOLEAN
=============================================================================
