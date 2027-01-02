------------------------------ MODULE FindExpr ------------------------------
(***************************************************************************)
(* `find /usr EXPR`: is an entry that no test names deleted?  Every        *)
(* sequence of at most MaxLen tokens is one state.                         *)
(*                                                                         *)
(* find parses `,` over `-o` over `-a` over `!` and skips what a short     *)
(* circuit rules out.  ptuf (`find_unfiltered_actions` in                  *)
(* src/facts/shell.rs) reads once from left to right and takes every test  *)
(* to narrow the match.                                                    *)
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
(* ptuf. A scope: entry, current, passed, negated (`FindScope`).           *)

Scope(e) == [e |-> e, c |-> e, p |-> FALSE, n |-> FALSE]
Operand(s, passes) == [s EXCEPT !.c = @ /\ passes /\ ~s.n, !.n = FALSE]

RECURSIVE Scan(_, _, _)
Scan(i, s, outer) ==
  LET t == At(i) IN
  CASE t = "end" -> FALSE
    [] t = "!" -> Scan(i + 1, [s EXCEPT !.n = ~@], outer)
    [] t = "-o" -> Scan(i + 1, [s EXCEPT !.p = @ \/ s.c, !.c = s.e, !.n = FALSE], outer)
    [] t = "," -> Scan(i + 1, [s EXCEPT !.p = FALSE, !.c = s.e, !.n = FALSE], outer)
    [] t = "(" -> Scan(i + 1, Scope(s.c), <<s>> \o outer)
    [] t = ")" -> Scan(i + 1, Operand(outer[1], s.p \/ s.c), Tail(outer))
    [] t \in {"-delete", "exec"} -> s.c \/ Scan(i + 1, Operand(s, TRUE), outer)
    [] OTHER -> Scan(i + 1, Operand(s, FALSE), outer)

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
