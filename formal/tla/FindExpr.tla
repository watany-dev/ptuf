------------------------------ MODULE FindExpr ------------------------------
(***************************************************************************)
(* `find /usr EXPR`: is an entry that no test names deleted?  Every        *)
(* sequence of at most MaxLen tokens is one state.                         *)
(*                                                                         *)
(* find parses `,` over `-o` over `-a` over `!` and skips what a short     *)
(* circuit rules out.  ptuf (`find_unfiltered_actions` in                  *)
(* src/facts/shell.rs) reads once from left to right and keeps, for each   *)
(* part, whether most entries pass it and whether most fail it.            *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks both readings against ptuf and find.      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

\* "x" is `-name x`, "*" is `-name '*'`, "exec" is `-exec rm -rf {} +`.
CONSTANTS Tokens, MaxLen, Export

VARIABLE expr

Allow == 0
Deny == 2

At(i) == IF i > Len(expr) THEN "end" ELSE expr[i]
Has(t) == \E i \in DOMAIN expr : expr[i] = t

---------------------------------------------------------------------------
(* find, for an entry called neither x nor anything else in EXPR.          *)
(* A result: next token, value, whether an action ran, syntax ok.          *)

Res(i, v, d, k) == [i |-> i, v |-> v, d |-> d, k |-> k]
RECURSIVE List(_, _), Or(_, _), And(_, _), Not(_, _)

Not(i, live) ==
  LET t == At(i) IN
  CASE t = "!" -> LET r == Not(i + 1, live) IN [r EXCEPT !.v = ~@]
    [] t = "(" -> LET r == List(i + 1, live)
                  IN  Res(r.i + 1, r.v, r.d, r.k /\ At(r.i) = ")")
    [] t = "x" -> Res(i + 1, FALSE, FALSE, TRUE)
    [] t \in {"*", "-prune"} -> Res(i + 1, TRUE, FALSE, TRUE)
    [] t \in {"-delete", "exec"} -> Res(i + 1, TRUE, live, TRUE)
    [] OTHER -> Res(i, FALSE, FALSE, FALSE)

And(i, live) ==
  LET l == Not(i, live) IN
  IF ~l.k \/ At(l.i) \in {"end", "-o", ",", ")"} THEN l
  ELSE LET r == And(l.i, live /\ l.v) IN Res(r.i, l.v /\ r.v, l.d \/ r.d, r.k)

Or(i, live) ==
  LET l == And(i, live) IN
  IF ~l.k \/ At(l.i) # "-o" THEN l
  ELSE LET r == Or(l.i + 1, live /\ ~l.v) IN Res(r.i, l.v \/ r.v, l.d \/ r.d, r.k)

List(i, live) ==
  LET l == Or(i, live) IN
  IF ~l.k \/ At(l.i) # "," THEN l
  ELSE LET r == List(l.i + 1, live) IN Res(r.i, r.v, l.d \/ r.d, r.k)

---------------------------------------------------------------------------
(* ptuf. A value (`FindValue`): holds, fails.  A scope (`FindScope`):      *)
(* entry, earlier -o branches, current branch, negated.                    *)

True == [h |-> TRUE, f |-> FALSE]
False == [h |-> FALSE, f |-> TRUE]
Neg(v) == [h |-> v.f, f |-> v.h]
Both(a, b) == [h |-> a.h /\ b.h, f |-> a.f \/ b.f]
Either(a, b) == [h |-> a.h \/ b.h, f |-> a.f /\ b.f]

Scope(e) == [e |-> e, o |-> False, b |-> True, n |-> FALSE]
Live(s) == s.e /\ (s.o.f \/ ~s.o.h) /\ s.b.h
Operand(s, v) == [s EXCEPT !.b = Both(@, IF s.n THEN Neg(v) ELSE v), !.n = FALSE]

RECURSIVE Scan(_, _, _)
Scan(i, s, outer) ==
  LET t == At(i) IN
  CASE t = "end" -> FALSE
    [] t = "!" -> Scan(i + 1, [s EXCEPT !.n = ~@], outer)
    [] t = "-o" -> Scan(i + 1, [s EXCEPT !.o = Either(@, s.b), !.b = True, !.n = FALSE], outer)
    [] t = "," -> Scan(i + 1, Scope(s.e), outer)
    [] t = "(" -> Scan(i + 1, Scope(Live(s)), <<s>> \o outer)
    [] t = ")" -> Scan(i + 1, Operand(outer[1], Either(s.o, s.b)), Tail(outer))
    [] t \in {"-delete", "exec"} -> Live(s) \/ Scan(i + 1, Operand(s, True), outer)
    [] t \in {"*", "-prune"} -> Scan(i + 1, Operand(s, True), outer)
    [] OTHER -> Scan(i + 1, Operand(s, False), outer)

---------------------------------------------------------------------------

Init == expr = <<>>
Next == Len(expr) < MaxLen /\ \E t \in Tokens : expr' = Append(expr, t)
Spec == Init /\ [][Next]_expr

\* find rejects `-prune` with `-delete`.
Judged(P(_, _)) ==
  (Has("-delete") \/ Has("exec")) /\ ~(Has("-delete") /\ Has("-prune")) =>
    LET r == List(1, TRUE) IN
    r.k /\ r.i = Len(expr) + 1 =>
      P(IF r.d THEN Deny ELSE Allow, IF Scan(1, Scope(TRUE), <<>>) THEN Deny ELSE Allow)

Misses(needed, given) == needed <= given
Blocks(needed, given) == given <= needed
Case(needed, given) == PrintT(<<"CASE", expr, needed, given>>)

NoMiss == Judged(Misses)
NoFalseBlock == Judged(Blocks)

Dump == Export => Judged(Case)
=============================================================================
