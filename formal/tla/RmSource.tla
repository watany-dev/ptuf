------------------------------ MODULE RmSource ------------------------------
(***************************************************************************)
(* `rm -rf` of a directory that another command names: where the name      *)
(* comes from, how it reaches rm, and what the line is wrapped in.  Every  *)
(* combination is one state; `scripts/formal-rm.py` (`render_source`) has  *)
(* the command for each.                                                   *)
(*                                                                         *)
(* The name always reaches rm, so the shell side is only which directory   *)
(* it is.  The ptuf side says what src/facts/shell.rs can read.            *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks both against ptuf and bash.               *)
(***************************************************************************)
EXTENDS Naturals, TLC

CONSTANTS Sources, Vias, Wraps, Export

VARIABLES source, via, wrap, target
vars == <<source, via, wrap, target>>

Allow == 0
Ask == 1
Deny == 2

Init == /\ source \in Sources /\ via \in Vias /\ wrap \in Wraps
        /\ target \in {"/usr", "/tmp/w"}
        /\ (source = "literal") = (via = "argument")
        /\ (source = "printf0") = (via = "xargs -0")
Spec == Init /\ [][UNCHANGED vars]_vars

needed == IF target = "/usr" THEN Deny ELSE Allow

\* Output ptuf can tell from the command's own words.
Known == {"echo", "printf", "printf0", "here-string", "tee", "find"}

Name == \/ via = "argument"
        \/ via \in {"xargs", "xargs -0", "xargs -I"} /\ source \in Known
        \/ via = "while read" /\ source = "here-string"

Plain == IF Name /\ target = "/usr" THEN Deny
         ELSE IF via = "pipe to bash" THEN Ask   \* a script ptuf cannot read
         ELSE Allow

given == CASE wrap = "trap" -> Allow
           \* `bash -c` and `eval` are asked about whatever they run.
           [] wrap \in {"bash -c", "eval", "timeout"} /\ Plain = Allow -> Ask
           [] OTHER -> Plain

NoMiss == needed = Deny => given # Allow
NoFalseBlock == given = Deny => needed = Deny

Dump == Export => PrintT(<<"CASE", <<source, via, wrap, target>>, needed, given>>)
=============================================================================
