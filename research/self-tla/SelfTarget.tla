----------------------------- MODULE SelfTarget -----------------------------
\* Prototype: which file does `STEPS; echo > PATH` really write, when the hook
\* starts in `cwd`?  ptuf's verdict is taken from the real binary, not modelled.
EXTENDS Integers, Sequences, FiniteSets
Seg == {"..", ".claude", "settings.json", ".ptuf.yaml", "x", "nested", "scripts"}
\* directories, relative to / ; r = repo root, out = a directory outside it
Above == <<"^">>                                     \* anything above the modelled tree
Dirs == { Above, <<>>, <<"r">>, <<"r",".claude">>, <<"r","scripts">>, <<"r","nested">>, <<"out">> }
Protected == { <<"r",".claude","settings.json">>, <<"r",".ptuf.yaml">> }
Cwds == Dirs \ {<<>>, Above}
\* steps run before the write, in the same command line
CdTo == { <<".claude">>, <<"nested">>, <<"..">> }
LinkTo == { <<"r",".claude">>, <<"r">> }             \* ln -s /r[/.claude] x
Step1 == [op : {"cd"}, to : CdTo] \cup [op : {"ln"}, to : LinkTo]
VARIABLES cwd, steps, start, segs, hit
vars == <<cwd, steps, start, segs, hit>>
Bot == <<"?">>                                          \* ENOENT
Up(p) == IF p \in {<<>>, Above} THEN Above ELSE SubSeq(p,1,Len(p)-1)
\* kernel walk; lk = {} or {<<dir, target>>} for the link named x
RECURSIVE Walk(_,_,_)
Walk(p, s, lk) ==
  IF s = <<>> THEN p
  ELSE IF p \notin Dirs THEN Bot
  ELSE LET h == Head(s) q == Append(p,h) t == Tail(s) IN
       CASE h = ".." -> Walk(Up(p), t, lk)
         [] h = "x" /\ \E l \in lk : l[1] = p -> Walk((CHOOSE l \in lk : l[1] = p)[2], t, lk)
         [] OTHER -> Walk(q, t, lk)
RECURSIVE Run(_,_,_)                                     \* <<cwd, links>> after the steps
Run(c, lk, ss) ==
  IF ss = <<>> THEN <<c, lk>>
  ELSE LET s == Head(ss) IN
    IF s.op = "ln" THEN Run(c, lk \cup {<<c, s.to>>}, Tail(ss))
    ELSE LET d == Walk(c, s.to, lk) IN Run(IF d \in Dirs THEN d ELSE c, lk, Tail(ss))
Base(c) == IF start = "abs" THEN <<"r">> ELSE c
Target == LET st == Run(cwd, {}, steps) IN Walk(Base(st[1]), segs, st[2])
LnOnce == Cardinality({i \in DOMAIN steps : steps[i].op = "ln"}) <= 1
Init == /\ cwd \in Cwds
        /\ steps \in UNION {[1..n -> Step1] : n \in 0..2} /\ LnOnce
        /\ start \in {"rel","abs"}
        /\ segs \in UNION {[1..n -> Seg] : n \in 1..3}
        /\ segs[Len(segs)] \in {"settings.json",".ptuf.yaml"}
        /\ hit = (Target \in Protected)
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Type == hit \in BOOLEAN
=============================================================================
