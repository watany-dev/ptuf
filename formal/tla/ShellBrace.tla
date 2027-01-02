----------------------------- MODULE ShellBrace -----------------------------
(***************************************************************************)
(* Where a `${ commands; }` (bash 5.3) ends, and which commands run.       *)
(*                                                                         *)
(* A case is the text between `echo ${ ` and ` }`, in double quotes or     *)
(* not.  bash 5.3 reads the text as commands.  *)
(* An older bash reads it as the name of a parameter, which ends at the    *)
(* first `}` outside quotes, gives up on that line and runs the next one.  *)
(* In double quotes a `'` does not quote for it.                           *)
(*                                                                         *)
(* `scripts/formal-shell.py` checks this against ptuf and bash.            *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Tokens, MaxLen, Reading, Export

VARIABLES body, quoted
vars == <<body, quoted>>

Init == /\ body \in UNION {[1..n -> Tokens] : n \in 0..MaxLen}
        /\ quoted \in BOOLEAN
Spec == Init /\ [][UNCHANGED vars]_vars

\* The whole input. Only the reader of an older bash takes a command after the
\* expansion for a part of it, so the last line has none.
text == body \o <<"}">> \o (IF quoted THEN <<"dq">> ELSE <<>>) \o <<"nl">>
None == 0

\* Where a token leaves a reader of commands: "command" where one may start,
\* "argument", or in quotes: "single" or "double".
After(state, t) ==
  CASE state = "single" -> IF t = "'" THEN "argument" ELSE state
    [] state = "double" -> IF t = "dq" THEN "argument" ELSE state
    [] t = "'" -> "single"
    [] t = "dq" -> "double"
    [] t \in {"hit;", "nl"} -> "command"
    [] t \in {"{", "}"} /\ state = "command" -> "command"
    [] OTHER -> "argument"

\* Whether a `hit;` in text[i..last] is a command.
RECURSIVE Hits(_, _, _)
Hits(i, last, state) ==
  i <= last /\ (\/ text[i] = "hit;" /\ state = "command"
                \/ Hits(i + 1, last, After(state, text[i])))

\* bash 5.3: the index of the `}` that ends the expansion. `depth` counts the
\* `{` groups open in it.
RECURSIVE End53(_, _, _)
End53(i, state, depth) ==
  IF i > Len(text) THEN None
  ELSE LET t == text[i] IN
    IF t = "}" /\ state = "command" /\ depth = 0 THEN i
    ELSE End53(i + 1, After(state, t),
               CASE state = "command" /\ t = "{" -> depth + 1
                 [] state = "command" /\ t = "}" -> depth - 1
                 [] OTHER -> depth)
end53 == End53(1, "command", 0)

\* An older bash: the first `}` outside quotes.
RECURSIVE End52(_, _)
End52(i, state) ==
  IF i > Len(text) THEN None
  ELSE LET t == text[i] IN
    CASE state = "argument" /\ t = "}" -> i
      [] t = "'" /\ quoted /\ state = "argument" -> End52(i + 1, state)
      [] OTHER -> End52(i + 1, IF After(state, t) = "command" THEN "argument"
                              ELSE After(state, t))
end52 == End52(1, "argument")

\* After the expansion, which may itself be in double quotes.
outside == IF quoted THEN "double" ELSE "argument"

\* The first newline outside quotes, from where the older bash runs on.
RECURSIVE Line(_, _)
Line(i, state) ==
  CASE i > Len(text) -> None
    [] text[i] = "nl" /\ state \notin {"single", "double"} -> i
    [] OTHER -> Line(i + 1, After(state, text[i]))

Runs53 == end53 # None /\ (\/ Hits(1, end53, "command")
                           \/ Hits(end53 + 1, Len(text), outside))
Runs52 == end52 # None /\ LET line == Line(end52 + 1, outside) IN
            line # None /\ Hits(line + 1, Len(text), "command")

runs == Runs53 \/ Runs52

\* ptuf. "words" is before the fix: the text is words of `echo`, and in double
\* quotes one text. "commands" reads it like bash 5.3, and asks when that finds
\* no end. "both" also asks when an older bash ends it elsewhere.
sees ==
  CASE Reading = "words" -> Hits(1, Len(text), outside)
    [] Reading = "commands" -> end53 = None \/ Runs53
    [] OTHER -> end53 = None \/ Runs53 \/ (end52 # None /\ end52 # end53)

NoMiss == runs => sees

Dump == Export => PrintT(<<"CASE", Append(body, IF quoted THEN "quoted" ELSE "bare"),
                           IF runs THEN 1 ELSE 0, IF sees THEN 1 ELSE 0>>)
=============================================================================
