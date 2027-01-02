---------------------------- MODULE ShellPattern ----------------------------
(***************************************************************************)
(* An extglob pattern that reaches a command through a variable.  bash     *)
(* does not match it where it is assigned, but where `$X` is used without  *)
(* quotes, and then it does not matter how the value was quoted before.    *)
(*                                                                         *)
(* `scripts/formal-shell.py` has the command for each case and checks it   *)
(* against ptuf and bash.                                                  *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Ways, Patterns, Uses, Matching, Export

VARIABLES way, quoted, pattern, use
vars == <<way, quoted, pattern, use>>

Init == /\ way \in Ways /\ quoted \in BOOLEAN
        /\ pattern \in Patterns /\ use \in Uses
Spec == Init /\ [][UNCHANGED vars]_vars

\* What a pattern after `/` matches in a root with /etc and /usr.
Matches(p) == CASE p = "@(etc|usr)" -> {"/etc", "/usr"}
                [] p = "@(e|u)@(tc|sr)" -> {"/etc", "/usr"}
                [] p = "@(x|@(usr|y))" -> {"/usr"}
                [] p = "@(etc)" -> {"/etc"}
                [] p = "@(x|y)" -> {}
                [] p = "{etc,usr}" -> {}

\* These give the value as words of a command, where bash matches an unquoted
\* pattern, and expands braces, at once.
AsWords == {"argument", "set", "for", "array", "printf"}
AtOnce == way \in AsWords /\ ~quoted
Braces == pattern = "{etc,usr}"
Declares == way \in {"export", "local"}

\* Every path is a directory that must stay; `$X` in quotes matches nothing.
runs == IF Braces THEN AtOnce \/ (Declares /\ ~quoted)
        ELSE Matches(pattern) # {} /\ (AtOnce \/ use # "quoted")

\* ptuf does not know whether `$X` was quoted where it is used. "never" is
\* before the fix, "assigned" matches an unquoted pattern where it is assigned
\* only, and "used" matches where it is used.
sees == CASE Braces -> AtOnce \/ (Matching = "used" /\ Declares /\ ~quoted)
          [] Matches(pattern) = {} -> FALSE
          [] AtOnce \/ Matching = "used" -> TRUE
          [] Matching = "assigned" -> ~quoted
          \* `@(etc)` is replaced by what it matches.
          [] OTHER -> ~quoted /\ pattern = "@(etc)"

NoMiss == runs => sees

Dump == Export => PrintT(<<"CASE", <<way, IF quoted THEN "quoted" ELSE "bare", pattern, use>>,
                           IF runs THEN 1 ELSE 0, IF sees THEN 1 ELSE 0>>)
=============================================================================
