---------------------------- MODULE SecretPath ----------------------------
\* `cd CWD && cat PATH`: which files does the kernel open?
EXTENDS Integers, Sequences, FiniteSets
Files == { <<".ssh","id_rsa">>, <<".ssh","config">>, <<".aws","credentials">>,
  <<".kube","config">>, <<".kube","cache">>, <<".config","gh","hosts.yml">>,
  <<".config","gh","config.yml">>, <<".docker","config.json">>, <<"p",".env">>, <<"p","a.txt">> }
Secret == { <<".ssh","id_rsa">>, <<".ssh","config">>, <<".aws","credentials">>,
  <<".kube","config">>, <<".config","gh","hosts.yml">>, <<".docker","config.json">>, <<"p",".env">> }
Dirs == {<<>>, <<".ssh">>, <<".aws">>, <<".kube">>, <<".config">>, <<".config","gh">>, <<".docker">>, <<"p">>}
World == Files \cup Dirs
Seg == {".ssh","id_rsa","config",".aws","credentials",".kube","cache",".config","gh","hosts.yml",
  ".docker","config.json","p",".env","a.txt","..",".","*",".*","c*",".e*"}
DotNames == {".ssh",".aws",".kube",".config",".docker",".env"}
Match(g, n) == CASE g = "*" -> n \notin DotNames [] g = ".*" -> n \in DotNames
  [] g = "c*" -> n \in {"config","credentials","cache","config.json","config.yml"}
  [] g = ".e*" -> n = ".env" [] OTHER -> g = n
VARIABLES start, segs, cwd, bad, hit
vars == <<start, segs, cwd, bad, hit>>
Parent(p) == IF p = <<>> THEN p ELSE SubSeq(p,1,Len(p)-1)
Step(S, s) == LET D == S \cap Dirs IN
  CASE s = "." -> D [] s = ".." -> {Parent(p) : p \in D \ {<<>>}}
  [] OTHER -> {q \in World : q # <<>> /\ Parent(q) \in D /\ Match(s, q[Len(q)])}
RECURSIVE Walk(_,_)
Walk(S, i) == IF i > Len(segs) THEN S ELSE Walk(Step(S, segs[i]), i+1)
Opened == Walk({IF start = "~" THEN <<>> ELSE cwd}, 1) \cap Files
Init == /\ start \in {"~", ""} /\ segs \in UNION {[1..n -> Seg] : n \in 1..3} /\ cwd \in Dirs
        /\ (start = "~" => cwd = <<>>)
        /\ bad = (Opened \cap Secret # {}) /\ hit = (Opened # {})
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
TypeOK == bad => hit
=============================================================================
