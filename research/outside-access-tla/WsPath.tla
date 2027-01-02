------------------------------ MODULE WsPath ------------------------------
\* Prototype: does outside-access judge the file the kernel would open?
EXTENDS Integers, Sequences, TLC
W == <<"ws">>  O == <<"out">>
Dirs == {<<>>, W, O, <<"ws","sub">>, <<"out","sub">>}
Files == {<<"ws","f">>, <<"ws","sub","f">>, <<"out","f">>, <<"out","sub","f">>}
Links == {<<"ws","ldir">>, <<"ws","dang">>, <<"ws","sub","ldir">>, <<"ws","lin">>}
Target(l) == CASE l = <<"ws","dang">> -> <<"out","new">>
               [] l = <<"ws","lin">> -> <<"ws","sub">> [] OTHER -> O
Seg == {"..", "f", "sub", "ldir", "dang", "lin", "new"}
Cwds == {W, <<"ws","sub">>, O}
VARIABLES segs, cwd, proc, carrier
vars == <<segs, cwd, proc, carrier>>
Parent(p) == IF p = <<>> THEN p ELSE SubSeq(p,1,Len(p)-1)
Bad == <<"ENOENT">>
Exists(p) == p \in Dirs \cup Files
\* follow symlinks; strict = every component must exist,
\* otherwise the last one may be missing (open with O_CREAT)
RECURSIVE Walk(_,_,_)
Walk(p, s, strict) ==
  IF p = Bad THEN Bad ELSE IF s = <<>> THEN p
  ELSE IF p \notin Dirs THEN Bad
  ELSE LET h == Head(s)  t == Tail(s)  q == IF h = ".." THEN Parent(p) ELSE Append(p, h) IN
    IF q \in Links THEN
         (IF Exists(Target(q)) THEN Walk(Target(q), t, strict)
          ELSE IF strict \/ t # <<>> THEN Bad ELSE Target(q))
    ELSE IF Exists(q) THEN Walk(q, t, strict)
    ELSE IF strict \/ t # <<>> THEN Bad ELSE q
Real == Walk(cwd, segs, FALSE)
Inside(p) == Len(p) >= 1 /\ p[1] = "ws"
\* ---- ptuf: canonicalize, else climb to an existing ancestor, else lexical
RECURSIVE Lex(_,_)
Lex(p, s) == IF s = <<>> THEN p ELSE Lex(IF Head(s) = ".." THEN Parent(p) ELSE Append(p, Head(s)), Tail(s))
RECURSIVE Climb(_,_)
Climb(base, n) ==
  LET c == Walk(base, SubSeq(segs,1,n), TRUE) IN
  IF c # Bad /\ (n = 0 => carrier = "redirect") THEN <<TRUE, Lex(c, SubSeq(segs, n+1, Len(segs)))>>
  ELSE IF n = 0 \/ segs[n] = ".." THEN
     \* an operand never got a base directory: the result stays relative
     IF carrier = "redirect" THEN <<TRUE, Lex(base, segs)>> ELSE <<FALSE, <<>>>>
  ELSE Climb(base, n-1)
Judged == Climb(IF carrier = "redirect" THEN W ELSE proc, Len(segs))
Deny == ~Judged[1] \/ ~Inside(Judged[2])
Init == /\ segs \in UNION {[1..n -> Seg] : n \in 1..4}
        /\ proc \in {W, <<"ws","sub">>} /\ cwd \in Cwds
        /\ carrier \in {"operand", "redirect"}
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == (Real # Bad /\ ~Inside(Real)) => Deny
NoFalseDeny == Deny => (Real = Bad \/ ~Inside(Real))
Dump == PrintT(<<"C", segs, cwd, proc, carrier, Real, Deny>>)
=============================================================================
