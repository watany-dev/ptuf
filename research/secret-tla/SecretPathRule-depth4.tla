---------------------------- MODULE SecretPathRule ----------------------------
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
CONSTANT Resolve   \* FALSE: today's rule; TRUE: resolve cwd, `..` and globs first
VARIABLES start, segs, cwd, bad, hit
vars == <<start, segs, cwd, bad, hit>>
Parent(p) == IF p = <<>> THEN p ELSE SubSeq(p,1,Len(p)-1)
Step(S, s) == LET D == S \cap Dirs IN
  CASE s = "." -> D [] s = ".." -> {Parent(p) : p \in D \ {<<>>}}
  [] OTHER -> {q \in World : q # <<>> /\ Parent(q) \in D /\ Match(s, q[Len(q)])}
RECURSIVE Walk(_,_)
Walk(S, i) == IF i > Len(segs) THEN S ELSE Walk(Step(S, segs[i]), i+1)
Opened == Walk({IF start = "~" THEN <<>> ELSE cwd}, 1) \cap Files
\* ---- ptuf today: PROBES applied to the operand's text
Norm == SelectSeq(segs, LAMBDA s : s # ".")
Has(x) == \E i \in DOMAIN Norm : Norm[i] = x
Adj(x, y) == \E i \in 1..(Len(Norm)-1) : Norm[i] = x /\ Norm[i+1] \in y
Text == \/ Has(".ssh") \/ Has(".aws") \/ Has("id_rsa") \/ Has(".env")
        \/ Adj(".kube", {"config","config.json"}) \/ Adj(".docker", {"config.json"})
        \/ \E i \in 1..(Len(Norm)-2) : Norm[i] = ".config" /\ Norm[i+1] = "gh" /\ Norm[i+2] = "hosts.yml"
\* ---- candidate fix: what the operand can name, without looking at the disk.
\* A name is a sequence of components; a glob may stand for any known secret name.
SecretPat == Secret
Abs == IF start = "~" THEN segs ELSE cwd \o segs
RECURSIVE Fold(_,_)   \* lexical `.` / `..`; <<"OUT">> once it leaves home
Fold(acc, s) == IF s = <<>> THEN acc
  ELSE LET h == Head(s) t == Tail(s) IN
    IF h = "." THEN Fold(acc, t)
    ELSE IF h = ".." THEN (IF acc = <<>> THEN <<"OUT">> ELSE Fold(SubSeq(acc,1,Len(acc)-1), t))
    ELSE Fold(Append(acc, h), t)
Resolved == LET r == Fold(<<>>, Abs) IN
  \E p \in SecretPat : Len(p) = Len(r) /\ \A i \in DOMAIN p : Match(r[i], p[i])
Stop == Text \/ (Resolve /\ Resolved)
Init == /\ start \in {"~", ""} /\ segs \in UNION {[1..n -> Seg] : n \in 1..4} /\ cwd \in Dirs
        /\ (start = "~" => cwd = <<>>)
        /\ bad = (Opened \cap Secret # {}) /\ hit = Stop
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == bad => hit
NoFalseStop == (hit /\ Opened # {}) => bad
=============================================================================
