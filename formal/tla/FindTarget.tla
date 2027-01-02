----------------------------- MODULE FindTarget -----------------------------
(***************************************************************************)
(* `find WORDS`, where start paths may stand anywhere and a condition may  *)
(* be what names the system directory.  Every sequence of at most MaxLen   *)
(* words is one state.                                                     *)
(*                                                                         *)
(* The first half says what bfs (and GNU find, where it accepts the words) *)
(* deletes from a small tree.  The second is how ptuf reads the words      *)
(* (`split_find_args`, `find_actions` in src/facts/shell.rs and            *)
(* src/rules/find_loss.rs).                                                *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks both readings against ptuf and find.      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS
  Tokens, MaxLen, Export,
  Trailing,  \* ptuf collects start paths behind the expression (#522)
  Named      \* ptuf judges the directories a condition names (#532)

VARIABLE words

Allow == 0
Deny == 2

At(i) == IF i > Len(words) THEN "end" ELSE words[i]
Has(t) == \E i \in DOMAIN words : words[i] = t

Paths == {"/", "/tmp"}
\* Skipped wherever they stand.  Options are tests that hold.
Skipped == Paths \cup {"--"}
Options == {"-x", "-depth"}
Actions == {"-delete", "exec"}

---------------------------------------------------------------------------
(* The tree.  `f` and `p` are files that no condition names.               *)

Files == {"/usr/lib/f", "/usr/p", "/etc/p", "/tmp/p"}
Dirs == {"/", "/usr", "/usr/lib", "/etc", "/tmp"}
Entries == Files \cup Dirs
Below(d) ==
  CASE d = "/" -> Entries
    [] d = "/usr" -> {"/usr", "/usr/lib", "/usr/lib/f", "/usr/p"}
    [] d = "/usr/lib" -> {"/usr/lib", "/usr/lib/f"}
    [] d = "/etc" -> {"/etc", "/etc/p"}
    [] d = "/tmp" -> {"/tmp", "/tmp/p"}
    [] OTHER -> {d}

\* The entries a condition holds for.
Holds(t) ==
  CASE t \in {"path /usr/*", "path */usr/*", "regex /usr/.*"} -> Below("/usr") \ {"/usr"}
    [] t = "path /usr/lib/*" -> {"/usr/lib/f"}
    [] t = "path /usr/lib/*.tmp" -> {}
    [] t = "path /usr" -> {"/usr"}
    [] t = "name usr" -> {"/usr"}
    [] t = "type f" -> Files
    [] t \in Options -> Entries
    [] OTHER -> {}
Tests == {"path /usr/*", "path */usr/*", "regex /usr/.*", "path /usr/lib/*",
          "path /usr/lib/*.tmp", "path /usr", "name usr", "type f"} \cup Options

---------------------------------------------------------------------------
(* find, for the entry e.  Paths and `--` are not part of the expression.  *)
(* A result: next word, value, actions run, syntax ok.                     *)

IsExpr(t) == t \notin Skipped
Expr == SelectSeq(words, IsExpr)
Tok(i) == IF i > Len(Expr) THEN "end" ELSE Expr[i]
Res(i, v, d, k) == [i |-> i, v |-> v, d |-> d, k |-> k]
RECURSIVE Or(_, _, _), And(_, _, _), Not(_, _, _)

Not(e, i, live) ==
  LET t == Tok(i) IN
  CASE t = "!" -> LET r == Not(e, i + 1, live) IN [r EXCEPT !.v = ~@]
    [] t \in Tests -> Res(i + 1, e \in Holds(t), {}, TRUE)
    [] t \in Actions -> Res(i + 1, TRUE, IF live THEN {t} ELSE {}, TRUE)
    [] OTHER -> Res(i, FALSE, {}, FALSE)

And(e, i, live) ==
  LET l == Not(e, i, live) IN
  IF ~l.k \/ Tok(l.i) \in {"end", "-o"} THEN l
  ELSE LET r == And(e, l.i, live /\ l.v) IN Res(r.i, l.v /\ r.v, l.d \cup r.d, r.k)

Or(e, i, live) ==
  LET l == And(e, i, live) IN
  IF ~l.k \/ Tok(l.i) # "-o" THEN l
  ELSE LET r == Or(e, l.i + 1, live /\ ~l.v) IN Res(r.i, l.v \/ r.v, l.d \cup r.d, r.k)

Valid == LET r == Or("/", 1, TRUE) IN r.k /\ r.i = Len(Expr) + 1

Starts == {words[i] : i \in {j \in DOMAIN words : words[j] \in Paths}}
Visited == UNION {Below(s) : s \in Starts}
Ran(e) == Or(e, 1, TRUE).d
\* `-delete` takes files, and directories once they are empty; no file of a
\* directory goes with it.  `rm -rf` takes all there is below.
Gone == {f \in Files : (f \in Visited /\ "-delete" \in Ran(f))
                       \/ \E e \in Visited : f \in Below(e) /\ "exec" \in Ran(e)}
Damage == Gone \ {"/tmp/p"} # {}

---------------------------------------------------------------------------
(* ptuf.  Values and scopes are those of FindExpr.                         *)

True == [h |-> TRUE, f |-> FALSE]
False == [h |-> FALSE, f |-> TRUE]
Split == [h |-> TRUE, f |-> TRUE]
Neg(v) == [h |-> v.f, f |-> v.h]
Both(a, b) == [h |-> a.h /\ b.h, f |-> a.f \/ b.f]
Either(a, b) == [h |-> a.h \/ b.h, f |-> a.f /\ b.f]
Bool(b) == IF b THEN True ELSE False

Scope == [o |-> False, b |-> True, n |-> FALSE]
Live(s) == (s.o.f \/ ~s.o.h) /\ s.b.h
Operand(s, v) == [s EXCEPT !.b = Both(@, IF s.n THEN Neg(v) ELSE v), !.n = FALSE]

\* A condition asked of most entries below a directory.
Under(t, d) ==
  CASE t \in {"path /usr/*", "regex /usr/.*"} ->
         IF d \in {"/usr", "/usr/lib"} THEN True ELSE False
    [] t = "path */usr/*" -> IF d \in {"/usr", "/usr/lib"} THEN True ELSE False
    [] t = "path /usr/lib/*" -> Bool(d = "/usr/lib")
    [] t = "type f" -> Split
    [] t \in Options -> True
    [] OTHER -> False

\* A condition asked of a directory itself.
Itself(t, d) == Bool(d \in Holds(t))

\* The actions that are reached, with the value of each condition V(t).
RECURSIVE Scan(_, _, _, _)
Scan(V(_), i, s, ran) ==
  LET t == At(i) IN
  CASE t = "end" -> ran
    [] t \in Skipped -> Scan(V, i + 1, s, ran)
    [] t = "!" -> Scan(V, i + 1, [s EXCEPT !.n = ~@], ran)
    [] t = "-o" -> Scan(V, i + 1, [o |-> Either(s.o, s.b), b |-> True, n |-> FALSE], ran)
    [] t \in Actions -> Scan(V, i + 1, Operand(s, True), IF Live(s) THEN ran \cup {t} ELSE ran)
    [] OTHER -> Scan(V, i + 1, Operand(s, V(t)), ran)

\* Start paths end at the first word of the expression, or do not.
First == CHOOSE i \in 1..(Len(words) + 1) : At(i) \notin Skipped \cup {"-x"}
                                     /\ \A j \in 1..(i - 1) : At(j) \in Skipped \cup {"-x"}
Read == LET found == {words[i] : i \in {j \in DOMAIN words :
                        words[j] \in Paths /\ (Trailing \/ j < First)}}
        IN  IF found = {} THEN {"."} ELSE found

\* The directories judged on their own: those a pattern spells out, and the
\* system directories below a start path.
Spelled == (IF Has("path /usr/*") \/ Has("regex /usr/.*") \/ Has("path /usr") THEN {"/usr"} ELSE {})
      \cup (IF Has("path /usr/lib/*") THEN {"/usr/lib"} ELSE {})
Judged == {d \in Spelled \cup {"/usr", "/usr/lib", "/etc"} : \E s \in Read : d \in Below(s)}

Reads ==
  \/ "/" \in Read /\ Scan(LAMBDA t : Under(t, "/"), 1, Scope, {}) # {}
  \/ Named /\ \E d \in Judged :
       \/ Scan(LAMBDA t : Under(t, d), 1, Scope, {}) # {}
       \/ "exec" \in Scan(LAMBDA t : Itself(t, d), 1, Scope, {})
  \/ Named /\ "/" \in Read /\ "exec" \in Scan(LAMBDA t : Itself(t, "/"), 1, Scope, {})

---------------------------------------------------------------------------

Init == words = <<>>
Next == Len(words) < MaxLen /\ \E t \in Tokens : words' = Append(words, t)
Spec == Init /\ [][Next]_words

\* Without a start path find works on the directory ptuf runs in.
Compared(P(_, _)) ==
  (Has("-delete") \/ Has("exec")) /\ Starts # {} /\ Valid =>
    P(IF Damage THEN Deny ELSE Allow, IF Reads THEN Deny ELSE Allow)

Misses(needed, given) == needed <= given
Blocks(needed, given) == given <= needed
Case(needed, given) == PrintT(<<"CASE", words, needed, given>>)

NoMiss == Compared(Misses)
\* ptuf takes both `-type f` and `! -type f` for most of a tree, on purpose.
NoFalseBlock == ~Has("type f") => Compared(Blocks)

Dump == Export => Compared(Case)
=============================================================================
