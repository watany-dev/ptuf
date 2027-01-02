------------------------------ MODULE RmFlags ------------------------------
(***************************************************************************)
(* The words after `rm`: does it delete the directory `/usr` when nobody   *)
(* answers a prompt?  Every sequence of at most MaxLen words is one state. *)
(*                                                                         *)
(* rm walks the words in order: the last of `-f` / `-i` / `-I` wins, and   *)
(* `--` ends the options.  ptuf (`deletes_recursively_unasked` in          *)
(* src/rules/destructive_rm.rs) asks whether a flag is present at all      *)
(* before the `--` (`spell_out_rm_operands` in src/facts/shell.rs).        *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks both readings against ptuf and rm.        *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Words, MaxLen, Export

VARIABLES words, rm
vars == <<words, rm>>

Allow == 0
Deny == 2

Recursive == {"-r", "-rf", "--recursive"}
Force == {"-f", "-rf", "--forc", "--interactive=never"}
Prompt == {"-i", "-fi", "-I", "--interactive", "--inter=once"}

Init == words = <<>> /\ rm = [rec |-> FALSE, asks |-> FALSE, ended |-> FALSE, target |-> FALSE]

Step(w) ==
  IF w = "/usr" THEN [rm EXCEPT !.target = TRUE]
  ELSE IF rm.ended THEN rm
  ELSE IF w = "--" THEN [rm EXCEPT !.ended = TRUE]
  ELSE [rm EXCEPT !.rec = @ \/ w \in Recursive,
                  !.asks = CASE w \in Prompt -> TRUE [] w \in Force -> FALSE [] OTHER -> @]

Next == /\ Len(words) < MaxLen
        /\ \E w \in Words : words' = Append(words, w) /\ rm' = Step(w)
Spec == Init /\ [][Next]_vars

IsOption(i) == \A j \in 1..i : words[j] # "--"
Has(S) == \E i \in DOMAIN words : IsOption(i) /\ words[i] \in S

needed == IF rm.target /\ rm.rec /\ ~rm.asks THEN Deny ELSE Allow
given == IF (\E i \in DOMAIN words : words[i] = "/usr") /\ Has(Recursive) /\ (Has(Force \cup {"-fi"}) \/ ~Has(Prompt))
         THEN Deny ELSE Allow

NoMiss == needed <= given
NoFalseBlock == given <= needed

Dump == Export => PrintT(<<"CASE", words, needed, given>>)
=============================================================================
