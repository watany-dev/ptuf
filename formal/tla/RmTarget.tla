------------------------------ MODULE RmTarget ------------------------------
(***************************************************************************)
(* What `rm -rf WORD` removes from a small tree.  WORD is a start and at   *)
(* most MaxLen path segments, globs included; every WORD is one state.     *)
(*                                                                         *)
(* The shell expands WORD against the tree.  ptuf                          *)
(* (`is_destructive_literal` in src/rules/destructive_rm.rs) judges the    *)
(* text.                                                                   *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks both readings against ptuf and bash.      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Starts, Segs, MaxLen, Export

VARIABLES start, segs
vars == <<start, segs>>

Allow == 0
Ask == 1
Deny == 2

Home == <<"home", "me">>
Users == {Home, <<"home", "al">>}
World ==
  {<<>>} \cup {<<t>> : t \in {"usr", "home", "mnt", "srv", "tmp"}} \cup Users
  \cup {<<t, c>> : t \in {"usr", "mnt", "srv", "tmp"}, c \in {"p", "q"}}
  \cup {Append(u, c) : u \in Users, c \in {"p", "q"}}

Last(s) == s[Len(s)]
Front(s) == SubSeq(s, 1, Len(s) - 1)
Kids(p) == {q \in World : q # <<>> /\ Front(q) = p}

---------------------------------------------------------------------------
(* The shell and rm. *)

Matches(s, n) ==
  CASE s \in {"*", "?*"} -> TRUE
    [] s = "u*" -> n = "usr"
    [] s = "p*" -> n = "p"
    [] s = "@(usr|home)" -> n \in {"usr", "home"}
    [] s = "{usr,tmp}" -> n \in {"usr", "tmp"}
    [] OTHER -> n = s

Walk(S, s) ==
  CASE s = "." -> S
    [] s = ".." -> {IF p = <<>> THEN p ELSE Front(p) : p \in S}
    [] OTHER -> {q \in UNION {Kids(p) : p \in S} : Matches(s, Last(q))}

RECURSIVE Named(_)
Named(n) ==
  IF n = 0
  THEN {CASE start = "/" -> <<>> [] start = "~al" -> <<"home", "al">> [] OTHER -> Home}
  ELSE Walk(Named(n - 1), segs[n])

\* rm refuses an operand that ends in `.` or `..`.
Gone == IF segs # <<>> /\ Last(segs) \in {".", ".."} THEN {} ELSE Named(Len(segs))

\* Losing one of these, or everything in it, is what the rule guards against.
Whole == {<<>>, <<"home">>, <<"mnt">>, <<"srv">>} \cup Users
InSystem(p) == p # <<>> /\ p[1] = "usr"

needed == IF \/ \E p \in Gone : InSystem(p) \/ p \in Whole
             \/ \E r \in Whole : Kids(r) \subseteq Gone
          THEN Deny ELSE Allow

---------------------------------------------------------------------------
(* ptuf. *)

Glob == {"*", "?*", "u*", "p*"}
CatchAll == {"*", "?*"}

\* Both groups are read as one word for each alternative.
Alternative(s, b, e) ==
  [i \in DOMAIN s |->
     CASE s[i] = "{usr,tmp}" -> b [] s[i] = "@(usr|home)" -> e [] OTHER -> s[i]]
\* The braces themselves stay in the line as well.
Words == {Alternative(segs, b, e) : b \in {"usr", "tmp"}, e \in {"usr", "home"}} \cup {segs}
Groups == {"{usr,tmp}", "@(usr|home)"}

\* `..` resolved as text (`fold_parents`), or the path as it is if it climbs
\* out of its start or leaves a directory the text does not name.
RECURSIVE Fold(_, _)
Fold(kept, rest) ==
  CASE rest = <<>> -> kept
    [] Head(rest) # ".." -> Fold(Append(kept, Head(rest)), Tail(rest))
    [] kept = <<>> \/ \E i \in DOMAIN kept : kept[i] \in Glob \cup Groups \cup {".."}
         -> kept \o rest
    [] OTHER -> Fold(Front(kept), Tail(rest))

Normal(s) ==
  LET n == SelectSeq(s, LAMBDA x : x # ".") IN
  IF start = "~al" THEN n ELSE Fold(<<>>, n)
Climbs(s) == \E i \in DOMAIN Normal(s) : Normal(s)[i] = ".."
AllCaught(n, from) == \A i \in from..Len(n) : n[i] \in CatchAll

Literal(s) ==
  LET n == Normal(s) IN
  \/ Climbs(s)
  \/ n = <<>>
  \/ /\ n[1] \in Glob
     \* `names_something`: a name before any group.
     /\ \/ start = "/"
        \/ \A i \in DOMAIN n :
             n[i] \in CatchAll \cup Groups \/ \E j \in 1..i : n[j] \in Groups
  \/ /\ start = "/"
     /\ \/ n[1] = "usr"
        \/ n \in Whole
        \/ n[1] = "home" /\ Len(n) >= 2 /\ (n[2] \in Glob \/ AllCaught(n, 3))

EmptiesRoot(s) ==
  LET n == Normal(s) IN
  start = "/" /\ Len(n) >= 2 /\ n[1] \in {"mnt", "srv"} /\ AllCaught(n, 2)

given == IF \E w \in Words : Literal(w) THEN Deny
         ELSE IF \E w \in Words : EmptiesRoot(w) THEN Ask
         ELSE Allow

---------------------------------------------------------------------------

Init == start \in Starts /\ segs = <<>>
Next == /\ Len(segs) < MaxLen
        /\ \E s \in Segs : segs' = Append(segs, s)
        /\ UNCHANGED start
Spec == Init /\ [][Next]_vars

NoMiss == needed = Deny => given # Allow
\* Blocked on purpose: a `..` that cannot be resolved as text, wherever it
\* leads, and one at the end, which only rm itself refuses.
NoFalseBlock ==
  given = Deny => \/ needed = Deny
                  \/ \E w \in Words : Climbs(w)
                  \/ segs # <<>> /\ Last(segs) = ".."

Dump == Export => PrintT(<<"CASE", <<start>> \o segs, needed, given>>)
=============================================================================
