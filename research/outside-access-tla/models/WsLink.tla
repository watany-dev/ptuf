------------------------------ MODULE WsLink ------------------------------
\* "ln -s TARGET LINK && cat LINK/..." judged as one line, before the link exists.
\* A relative TARGET is read from the directory of LINK, not from the cwd.
EXTENDS Integers, Sequences, TLC
Dirs == {<<>>, <<"ws">>, <<"out">>, <<"ws","sub">>, <<"ws","sub","deep">>, <<"ws","out">>}
Seg == {"..","out","sub","deep"}
LinkAt == {<<"ws">>, <<"ws","sub">>, <<"ws","sub","deep">>}
VARIABLES t, at, cwd
vars == <<t, at, cwd>>
Parent(p) == IF p = <<>> THEN p ELSE SubSeq(p,1,Len(p)-1)
RECURSIVE Walk(_,_)
Walk(p, s) == IF s = <<>> THEN p ELSE Walk(IF Head(s) = ".." THEN Parent(p) ELSE Append(p, Head(s)), Tail(s))
Inside(p) == Len(p) >= 1 /\ p[1] = "ws"
Real == Walk(at, t)       \* where the link leads
Judged == Walk(cwd, t)    \* what ptuf resolves
Init == t \in UNION {[1..n -> Seg] : n \in 1..3} /\ at \in LinkAt /\ cwd \in LinkAt
        /\ Real \in Dirs /\ Real # <<>> /\ Judged # <<>>
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == ~Inside(Real) => ~Inside(Judged)
Dump == PrintT(ToString(<<"C", t, at, cwd, Inside(Real), Inside(Judged)>>))
=============================================================================
