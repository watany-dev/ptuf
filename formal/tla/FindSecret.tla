----------------------------- MODULE FindSecret -----------------------------
(***************************************************************************)
(* `find . EXPR` with `-exec cat {} +`: does `cat` get a credentials file  *)
(* that a test in EXPR names?  Every sequence of at most MaxLen tokens is  *)
(* one state.                                                              *)
(*                                                                         *)
(* find evaluates EXPR for every entry.  ptuf (src/rules/sensitive_find.rs) *)
(* never reads the disk: it evaluates EXPR for the secrets its tests name, *)
(* and a test it cannot decide may hold either way.                        *)
(*                                                                         *)
(* `scripts/formal-secrets.py` checks both readings against ptuf and find. *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

\* "env" is `-name .env`, "glob" is `-name '.env*'`, "md" is `-name '*.md'`,
\* "file" is `-type f`, "exec" is `-exec cat {} +`.
CONSTANTS Tokens, MaxLen, Export

VARIABLE expr

Allow == 0
Ask == 1

At(i) == IF i > Len(expr) THEN "end" ELSE expr[i]
Has(t) == \E i \in DOMAIN expr : expr[i] = t

Secrets == {".env", ".env.local", ".env.md"}
Holds(t, e) ==
  CASE t = "env" -> e = ".env"
    [] t = "glob" -> e \in Secrets
    [] t = "md" -> e \in {".env.md", "a.md"}
    [] t \in {"file", "-prune"} -> TRUE

---------------------------------------------------------------------------
(* find, for the entry e.  A result: next token, value, whether `cat` got  *)
(* e, syntax ok.                                                           *)

Res(i, v, d, k) == [i |-> i, v |-> v, d |-> d, k |-> k]
RECURSIVE List(_, _, _), Or(_, _, _), And(_, _, _), Not(_, _, _)

Not(i, live, e) ==
  LET t == At(i) IN
  CASE t = "!" -> LET r == Not(i + 1, live, e) IN [r EXCEPT !.v = ~@]
    [] t = "(" -> LET r == List(i + 1, live, e)
                  IN  Res(r.i + 1, r.v, r.d, r.k /\ At(r.i) = ")")
    [] t \in {"env", "glob", "md", "file", "-prune"} -> Res(i + 1, Holds(t, e), FALSE, TRUE)
    [] t = "exec" -> Res(i + 1, TRUE, live, TRUE)
    [] OTHER -> Res(i, FALSE, FALSE, FALSE)

And(i, live, e) ==
  LET l == Not(i, live, e) IN
  IF ~l.k \/ At(l.i) \in {"end", "-o", ",", ")"} THEN l
  ELSE LET r == And(l.i, live /\ l.v, e) IN Res(r.i, l.v /\ r.v, l.d \/ r.d, r.k)

Or(i, live, e) ==
  LET l == And(i, live, e) IN
  IF ~l.k \/ At(l.i) # "-o" THEN l
  ELSE LET r == Or(l.i + 1, live /\ ~l.v, e) IN Res(r.i, l.v \/ r.v, l.d \/ r.d, r.k)

List(i, live, e) ==
  LET l == Or(i, live, e) IN
  IF ~l.k \/ At(l.i) # "," THEN l
  ELSE LET r == List(l.i + 1, live, e) IN Res(r.i, r.v, l.d \/ r.d, r.k)

---------------------------------------------------------------------------
(* ptuf, for the entry e.  A value says whether the test may hold (h) and  *)
(* whether it may fail (f).  A scope: entry, earlier -o branches, current  *)
(* branch, negated.                                                        *)

True == [h |-> TRUE, f |-> FALSE]
False == [h |-> FALSE, f |-> TRUE]
Either == [h |-> TRUE, f |-> TRUE]
Neg(v) == [h |-> v.f, f |-> v.h]
Both(a, b) == [h |-> a.h /\ b.h, f |-> a.f \/ b.f]
Joined(a, b) == [h |-> a.h \/ b.h, f |-> a.f /\ b.f]

\* ".env.md" stands for the names that only the glob knows.
Value(t, e) ==
  CASE t \in {"exec", "-prune"} -> True
    [] t = "file" -> Either
    [] e = ".env.md" /\ t = "md" -> Either
    [] OTHER -> IF Holds(t, e) THEN True ELSE False

Scope(e) == [e |-> e, o |-> False, b |-> True, n |-> FALSE]
Live(s) == s.e /\ s.o.f /\ s.b.h
Operand(s, v) == [s EXCEPT !.b = Both(@, IF s.n THEN Neg(v) ELSE v), !.n = FALSE]

RECURSIVE Scan(_, _, _, _)
Scan(i, s, outer, e) ==
  LET t == At(i) IN
  CASE t = "end" -> FALSE
    [] t = "!" -> Scan(i + 1, [s EXCEPT !.n = ~@], outer, e)
    [] t = "-o" -> Scan(i + 1, [s EXCEPT !.o = Joined(@, s.b), !.b = True, !.n = FALSE], outer, e)
    [] t = "," -> Scan(i + 1, Scope(s.e), outer, e)
    [] t = "(" -> Scan(i + 1, Scope(Live(s)), <<s>> \o outer, e)
    [] t = ")" -> Scan(i + 1, Operand(outer[1], Joined(s.o, s.b)), Tail(outer), e)
    [] OTHER -> (t = "exec" /\ Live(s)) \/ Scan(i + 1, Operand(s, Value(t, e)), outer, e)

---------------------------------------------------------------------------

\* The secrets that the tests present name.
Named == (IF Has("env") THEN {".env"} ELSE {}) \cup (IF Has("glob") THEN Secrets ELSE {})

Init == expr = <<>>
Next == Len(expr) < MaxLen /\ \E t \in Tokens : expr' = Append(expr, t)
Spec == Init /\ [][Next]_expr

Judged(P(_, _)) ==
  Has("exec") =>
    LET r == List(1, TRUE, ".env") IN
    r.k /\ r.i = Len(expr) + 1 =>
      P(IF \E e \in Named : List(1, TRUE, e).d THEN Ask ELSE Allow,
        IF \E e \in Named : Scan(1, Scope(TRUE), <<>>, e) THEN Ask ELSE Allow)

Misses(needed, given) == needed <= given
Blocks(needed, given) == given <= needed
Case(needed, given) == PrintT(<<"CASE", expr, needed, given>>)

NoMiss == Judged(Misses)
\* A test that may hold either way is not remembered: ptuf takes both
\* `-name '*.md' ! -name '*.md'` and `! -type f` for possible.
Undecided == Has("file") \/ \E i, j \in DOMAIN expr : i # j /\ expr[i] = "md" /\ expr[j] = "md"
NoFalseAsk == ~Undecided => Judged(Blocks)

Dump == Export => Judged(Case)
=============================================================================
