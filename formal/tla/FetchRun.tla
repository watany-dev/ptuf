------------------------------ MODULE FetchRun ------------------------------
(***************************************************************************)
(* A file from the network is saved, moved around and run by one command   *)
(* line.  Every line of at most MaxLen statements is one state;            *)
(* `scripts/formal-fetch.py` has the command for each statement.           *)
(*                                                                         *)
(* `content`, `link`, `cwd` ... say what bash does.  `files`, `trees` and  *)
(* `alias` are what core.network.download-then-exec remembers: a name that *)
(* once held a download counts for good, and every command succeeds.       *)
(*                                                                         *)
(* `scripts/formal-fetch.py` checks both against ptuf and bash.            *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Stmts,
          MaxLen,
          Follow,    \* FALSE: compare names only, as before #558
          Export

VARIABLES seq,
          content, link, cwd, var, func, trap, ran,     \* bash
          files, trees, alias, later, stop              \* ptuf
vars == <<seq, content, link, cwd, var, func, trap, ran, files, trees, alias, later, stop>>

Dirs == {"W", "T"}                     \* where the line starts, and another one
Names == {"x", "y", "z", "a"}          \* "a" is an archive that holds "x"
F(n) == <<cwd, n>>
T(n) == <<"T", n>>

Init == /\ seq = <<>> /\ content = [f \in Dirs \X Names |-> "none"]
        /\ link = {} /\ cwd = "W" /\ var = FALSE /\ func = FALSE /\ trap = FALSE
        /\ ran = FALSE /\ files = {} /\ trees = {} /\ alias = {} /\ later = {} /\ stop = FALSE

-----------------------------------------------------------------------------
(* bash.  `link` holds the directories where y is a symbolic link to x.    *)
Real(f) == IF f[2] = "y" /\ f[1] \in link THEN <<f[1], "x">> ELSE f
Holds(f) == content[Real(f)]
Put(f, c) == [content EXCEPT ![Real(f)] = c]
IsLink == cwd \in link
HasX == content[F("x")] # "none"

Write(s) ==
  CASE s \in {"curl -o x", "curl > x", "curl | tee x"} -> Put(F("x"), "net")
    [] s = "curl -o y" -> Put(F("y"), "net")
    [] s = "curl -o T/x" -> Put(T("x"), "net")
    [] s = "curl -o $F" /\ var -> Put(F("x"), "net")
    [] s = "curl -o a" -> Put(F("a"), "arc")
    [] s = "curl | tar x" -> Put(F("x"), "net")
    [] s = "curl | tar x -C T" -> Put(T("x"), "net")
    [] s = "tar x a" /\ content[F("a")] = "arc" -> Put(F("x"), "net")
    [] s = "{ curl; } > x" -> Put(F("x"), "net")
    [] s \in {"cp x y", "install x y"} /\ HasX /\ ~IsLink -> Put(F("y"), Holds(F("x")))
    [] s = "cp x T" /\ HasX -> Put(T("x"), Holds(F("x")))
    [] s = "mv x y" /\ HasX -> [content EXCEPT ![F("y")] = Holds(F("x")), ![F("x")] = "none"]
    \* Both create y even without an x.  Through the link, `>` empties x.
    [] s = "cat x >> y" -> IF HasX /\ ~IsLink
                           THEN IF content[F("x")] = "net" \/ Holds(F("y")) = "none"
                                THEN Put(F("y"), Holds(F("x"))) ELSE content
                           ELSE IF Holds(F("y")) = "none" THEN Put(F("y"), "ok") ELSE content
    [] s = "{ cat x; } > y" -> IF HasX /\ ~IsLink THEN Put(F("y"), Holds(F("x")))
                               ELSE Put(F("y"), "ok")
    [] s = "echo > x" -> Put(F("x"), "ok")
    [] s = "echo > z" -> Put(F("z"), "ok")
    [] OTHER -> content

\* `bash ?` runs the first name there is, and an archive is no script.
First == IF content[F("a")] # "none" THEN {}
         ELSE IF HasX THEN {F("x")} ELSE {F("y")}
All == {F("x"), F("y")}

Operands(s) ==
  CASE s \in {"bash x", "./x", "bash < x", "bash -o pipefail x", "cat x | python",
              "find x -exec bash", "ls x | xargs bash"} -> {F("x")}
    [] s = "bash y" -> {F("y")}
    [] s = "bash z" -> {F("z")}
    [] s \in {"bash T/x", "(cd T; bash x)"} -> {T("x")}
    [] s = "bash $F" /\ var -> {F("x")}
    [] s = "bash ?" -> First
    [] s = "ls | xargs -n1 bash" -> All
    [] s = "f" /\ func -> {F("x")}
    [] OTHER -> {}

Bash(s) ==
  /\ content' = Write(s)
  /\ link' = CASE s = "ln -s x y" /\ content[F("y")] = "none" -> link \cup {cwd}
               [] s = "mv x y" /\ HasX -> link \ {cwd}
               [] OTHER -> link
  /\ cwd' = IF s = "cd T" THEN "T" ELSE cwd
  /\ var' = (var \/ s = "F=x")
  /\ func' = (func \/ s = "f() bash x")
  /\ trap' = (trap \/ s = "trap bash x")
  /\ ran' = (ran \/ \E f \in Operands(s) : Holds(f) = "net")
Ran == ran \/ (trap /\ Holds(F("x")) = "net")

-----------------------------------------------------------------------------
(* ptuf.  One reading of a statement maps what it remembers to the next    *)
(* state.  Code that runs later (`later`) is not told where: the name of   *)
(* the file alone decides, and the line is read a second time.             *)
Anything(m) == m.files # {} \/ m.trees # {}
Spelled(m, f) == {f} \cup (IF f[2] = "y" /\ f[1] \in m.alias THEN {<<f[1], "x">>} ELSE {})
Fetched(m, f) == f[1] \in m.trees \/ Spelled(m, f) \cap m.files # {}
Copies == {"cp x y", "install x y", "mv x y", "cat x >> y", "{ cat x; } > y"}
At(m, n) == <<m.cwd, n>>

Saved(m, s) ==
  CASE s \in {"curl -o x", "curl > x", "curl | tee x", "{ curl; } > x"} -> {At(m, "x")}
    [] s = "curl -o y" -> Spelled(m, At(m, "y"))
    [] s = "curl -o T/x" -> {T("x")}
    [] s = "curl -o a" -> {At(m, "a")}
    [] s = "curl -o $F" -> IF m.var THEN {At(m, "x")} ELSE {<<"?", "$F">>}
    [] s \in Copies /\ Fetched(m, At(m, "x")) -> Spelled(m, At(m, "y"))
    [] s = "cp x T" /\ Fetched(m, At(m, "x")) -> {T("x")}
    [] OTHER -> {}
Unpacked(m, s) ==
  CASE s = "curl | tar x" -> {m.cwd}
    [] s = "curl | tar x -C T" -> {"T"}
    [] s = "tar x a" /\ Fetched(m, At(m, "a")) -> {m.cwd}
    [] OTHER -> {}
Runs(m, s) ==
  CASE s \in {"bash x", "./x", "bash < x", "bash -o pipefail x", "cat x | python",
              "find x -exec bash", "ls x | xargs bash"} -> Fetched(m, At(m, "x"))
    [] s = "bash y" -> Fetched(m, At(m, "y"))
    [] s = "bash z" -> Fetched(m, At(m, "z"))
    [] s \in {"bash T/x", "(cd T; bash x)"} -> Fetched(m, T("x"))
    [] s = "bash $F" -> IF m.var THEN Fetched(m, At(m, "x")) ELSE Anything(m)
    [] s \in {"bash ?", "ls | xargs -n1 bash"} -> \E n \in Names : Fetched(m, At(m, n))
    [] s \in {"f() bash x", "trap bash x"} ->
         m.trees # {} \/ \E g \in m.files : g[2] = "x"
    [] OTHER -> FALSE
Reading(m, s) ==
  [files |-> m.files \cup Saved(m, s), trees |-> m.trees \cup Unpacked(m, s),
   alias |-> IF s = "ln -s x y" THEN m.alias \cup {m.cwd} ELSE m.alias,
   cwd |-> IF s = "cd T" THEN "T" ELSE m.cwd, var |-> m.var \/ s = "F=x",
   stop |-> m.stop \/ Runs(m, s)]
RECURSIVE Read(_, _)
Read(m, line) == IF line = <<>> THEN m ELSE Read(Reading(m, Head(line)), Tail(line))

Now == [files |-> files, trees |-> trees, alias |-> alias, cwd |-> cwd, var |-> var, stop |-> stop]
Follows(s) ==
  LET next == Reading(Now, s) IN
  /\ files' = next.files /\ trees' = next.trees /\ alias' = next.alias /\ stop' = next.stop
  /\ later' = IF s \in {"f() bash x", "trap bash x"} THEN {"x"} ELSE later
Stop == stop \/ (later # {} /\ Read([Now EXCEPT !.cwd = "W", !.var = FALSE], seq).stop)

(* Before #558: the names of saved files against the names of run ones.    *)
TextSaved(s) ==
  CASE s \in {"curl -o x", "curl > x"} -> {"x"} [] s = "curl -o y" -> {"y"}
    [] s = "curl -o T/x" -> {"T/x"} [] s = "curl -o a" -> {"a"}
    [] s = "curl -o $F" -> {IF var THEN "x" ELSE "$F"} [] OTHER -> {}
TextRun(s) ==
  CASE s \in {"bash x", "./x", "bash -o pipefail x", "f() bash x", "trap bash x",
              "(cd T; bash x)"} -> {"x"}
    [] s = "bash y" -> {"y"} [] s = "bash z" -> {"z"} [] s = "bash T/x" -> {"T/x"}
    [] s = "bash $F" -> {IF var THEN "x" ELSE "$F"} [] OTHER -> {}
Compares(s) ==
  /\ files' = files \cup {<<"", n>> : n \in TextSaved(s)}
  /\ later' = later \cup TextRun(s)
  /\ stop' = \E g \in files' : g[2] \in later'
  /\ UNCHANGED <<trees, alias>>

Next == \E s \in Stmts :
          /\ Len(seq) < MaxLen
          /\ seq' = Append(seq, s)
          /\ Bash(s)
          /\ IF Follow THEN Follows(s) ELSE Compares(s)
Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
NoMiss == Ran => Stop
(* Names are never cleared and failures not foreseen: violations/ has the  *)
(* shortest harmless line that asks.                                       *)
NoFalseStop == Stop => Ran

B(p) == IF p THEN 1 ELSE 0
Dump == Export => PrintT(<<"CASE", seq, B(Ran), B(IF Follow THEN Stop ELSE stop)>>)
=============================================================================
