--------------------------- MODULE LoopExpansion ---------------------------
(***************************************************************************)
(* How src/facts/flow.rs reads  `for d in p q; do S1; S2; S3; done`:       *)
(* the body is walked in source order, and each command becomes readings.  *)
(* Bash runs the body once per value.                                      *)
(*                                                                         *)
(* Init enumerates every body of three statements; the invariants compare  *)
(* the commands bash runs with the readings of `Design`:                   *)
(*   "first"       before #438: a copy keeps the first value only, and the *)
(*                 later values of a command name are read as arguments    *)
(*   "paired"      first version of the fix: a copy is tied to the value   *)
(*                 it was made from                                        *)
(*   "independent" before #455: only a variable itself is tied to its value *)
(*   "carried"     current: also, an assignment under a condition adds to  *)
(*                 the values, and the body is read again with the values  *)
(*                 that it leaves                                          *)
(***************************************************************************)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Design, LoopCarried   \* LoopCarried: also read variables set later

List == <<"p", "q">>
Names == {"d", "X", "Y"}
Exprs == Names \cup {"p"}       \* `$d`, `$X`, `$Y`, or the literal p
Guards == {"", "p", "q"}        \* run always, or only if `[ $d = guard ]`

Assign == [op : {"assign"}, to : {"X", "Y"}, a : Exprs, b : {""}, guard : Guards]
Run    == [op : {"run"}, to : {""}, a : Exprs, b : Exprs, guard : Guards]

VARIABLE body
Init == body \in [1..3 -> Assign \cup Run]
Spec == Init /\ [][UNCHANGED body]_body

---------------------------------------------------------------------------
(* Bash: X=z and Y=z before the loop; <<name, argument>> per command run.  *)

RECURSIVE Exec(_, _, _)
Exec(n, i, env) ==          \* statement i of iteration n
    IF n > Len(List) THEN {}
    ELSE IF i > Len(body) THEN Exec(n + 1, 1, env)
    ELSE LET s == body[i]
             e == [env EXCEPT !["d"] = List[n]]
             runs == s.guard \in {"", List[n]}
         IN  IF ~runs THEN Exec(n, i + 1, e)
             ELSE IF s.op = "assign" THEN Exec(n, i + 1, [e EXCEPT ![s.to] = e[s.a]])
             ELSE {<<e[s.a], e[s.b]>>} \cup Exec(n, i + 1, e)

Executed == Exec(1, 1, [x \in Exprs |-> IF x = "p" THEN "p" ELSE "z"])

---------------------------------------------------------------------------
(* The parser. A variable has a sequence of values, each with the element  *)
(* of List it is tied to (0: none). A reading is [name, args].             *)

Untied(v) == <<[text |-> v, pick |-> 0]>>
Start == [x \in Exprs |->
    IF x = "d" THEN [n \in 1..Len(List) |-> [text |-> List[n], pick |-> n]]
    ELSE Untied(IF x = "p" THEN "p" ELSE "z")]

Copy(values, design) ==
    CASE design = "first" -> <<values[1]>>
      [] design = "paired" -> values
      [] design \in {"independent", "carried"} -> [n \in DOMAIN values |-> [values[n] EXCEPT !.pick = 0]]

Texts(values, S) == {values[n].text : n \in S}

Readings(s, env, design) ==
    LET h == env[s.a]
        g == env[s.b]
        Fits(n) == {m \in DOMAIN g :
            \/ s.a = s.b /\ m = n
            \/ s.a # s.b /\ (h[n].pick = 0 \/ g[m].pick = 0 \/ h[n].pick = g[m].pick)}
    IN  IF design = "first"
        THEN {[name |-> h[1].text,
               args |-> Texts(h, 2..Len(h)) \cup Texts(g, DOMAIN g)]}
        ELSE {[name |-> h[n].text, args |-> Texts(g, Fits(n))] : n \in DOMAIN h}

\* The values of both, those of the second without repetitions.
Join(a, b) ==
    LET New(v) == \A n \in DOMAIN a : a[n].text # v.text
    IN  a \o SelectSeq(b, New)

\* The environment after assignment s.
After(s, env, design) ==
    LET new == Copy(env[s.a], design)
        \* Before "carried", the guard is not looked at.
        kept == design = "carried" /\ s.guard # ""
    IN  [env EXCEPT ![s.to] = IF kept THEN Join(@, new) ELSE new]

RECURSIVE Parse(_, _, _), Leaves(_, _), Enter(_, _)
Parse(i, env, design) ==
    IF i > Len(body) THEN {}
    ELSE LET s == body[i]
         IN  IF s.op = "assign" THEN Parse(i + 1, After(s, env, design), design)
             ELSE Readings(s, env, design) \cup Parse(i + 1, env, design)

\* What the body leaves for the next iteration.
Leaves(i, env) ==
    IF i > Len(body) THEN env
    ELSE Leaves(i + 1, IF body[i].op = "assign" THEN After(body[i], env, "carried") ELSE env)

\* The environment at the start of any iteration, after reading n times.
Enter(n, env) ==
    IF n = 0 THEN env
    ELSE LET out == Leaves(1, env)
         IN  Enter(n - 1, [x \in Exprs |->
                IF x \in {"X", "Y"} THEN Join(env[x], out[x]) ELSE env[x]])

Covered(design) ==
    LET first == IF design = "carried" THEN Enter(3, Start) ELSE Start
        readings == Parse(1, first, design)
    IN  {c \in Executed : \E r \in readings : r.name = c[1] /\ c[2] \in r.args}

---------------------------------------------------------------------------
Unguarded == \A i \in DOMAIN body : body[i].guard = ""

\* A statement reads a variable that it or a later one sets.
ReadsAhead == \E i, j \in DOMAIN body :
    /\ i <= j
    /\ body[j].op = "assign"
    /\ body[j].to \in {body[i].a, body[i].b}

\* No command bash runs is missed.
Cover == (Unguarded /\ (LoopCarried \/ ~ReadsAhead)) => Covered(Design) = Executed

CoverAll == Covered(Design) = Executed

\* Conditions included, nothing the code before #438 saw is lost.
NeverWeaker == (LoopCarried \/ ~ReadsAhead) => Covered("first") \subseteq Covered(Design)
=============================================================================
