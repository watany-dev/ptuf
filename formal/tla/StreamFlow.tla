---------------------------- MODULE StreamFlow ----------------------------
(***************************************************************************)
(* Code that one group of commands writes and another one runs:            *)
(*                                                                         *)
(*     { a1 o1 a2; } r1   op   { b1 o2 b2; } r2                            *)
(*                                                                         *)
(* `o1`, `o2` and `op` are `;` or `|`; `r1` may send the output of the     *)
(* first group to a file, `r2` may read the second one's stdin from it.    *)
(* Every combination is one state.                                         *)
(*                                                                         *)
(* A stream is the set of the scripts in it: "echo" for one the line       *)
(* spells out, "curl" for a downloaded one.  In bash the first command     *)
(* that reads a stream leaves nothing for the next; ptuf lets every one    *)
(* read it, because any of them may not run.  A file that a command or a   *)
(* group names takes the place of the pipe in bash; zsh uses both, and so  *)
(* does ptuf.                                                              *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks `needed` against bash and `given` against *)
(* ptuf (src/facts/streams.rs).                                            *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Kinds, Writers, Outs, Readers, Export

VARIABLES kind, line
vars == <<kind, line>>

Allow == 0
Ask == 1
Deny == 2
Max(a, b) == IF a > b THEN a ELSE b

Ops == {";", "|"}
a1 == line[1]  o1 == line[2]  a2 == line[3]  r1 == line[4]
op == line[5]
b1 == line[6]  o2 == line[7]  b2 == line[8]  r2 == line[9]

Init == /\ kind \in Kinds
        /\ line \in Writers \X Ops \X Writers \X Outs \X Ops
                    \X Readers \X Ops \X Readers \X {"", "<"}
        \* Both ends of a pipe run at once: which one opens the file first
        \* is not fixed.
        /\ ~(op = "|" /\ r1 = ">" /\ (r2 = "<" \/ "bash f" \in {b1, b2}))
Spec == Init /\ [][UNCHANGED vars]_vars

(* What one command does with its stdin `in` and the file `file`.          *)
(* "echo n" writes to a file `n`, which nothing reads, and "bash < s"      *)
(* runs a harmless file.  `piped` is whether that end is a pipe of the     *)
(* command itself, in a shell that uses both.                              *)
Out(cmd, in, piped) == CASE cmd \in {"echo", "curl"} -> {cmd}
                         [] cmd = "echo n" /\ piped -> {"echo"}
                         [] cmd = "cat" -> in
                         [] OTHER -> {}
Runs(cmd, in, file, piped) == CASE cmd = "bash" -> in
                                [] cmd = "bash < s" /\ piped -> in
                                [] cmd = "bash f" -> file
                                [] OTHER -> {}
Left(cmd, in, consumes) == IF consumes /\ cmd \in {"cat", "bash"} THEN {} ELSE in

Group(x, o, y, in, file, consumes) ==
  LET both == o = "|" /\ ~consumes
      out1 == Out(x, in, both)
      in2 == IF o = "|" THEN out1 ELSE Left(x, in, consumes)
  IN [out |-> (IF o = "|" THEN {} ELSE out1) \cup Out(y, in2, FALSE),
      runs |-> Runs(x, in, file, FALSE) \cup Runs(y, in2, file, both)]

Line(consumes) ==
  LET first == Group(a1, o1, a2, {}, {}, consumes)
      file == IF r1 = ">" THEN first.out ELSE {}
      in == IF r2 = "<" THEN file
            ELSE IF op = "|" /\ (r1 # ">" \/ ~consumes) THEN first.out ELSE {}
      \* A missing file stops the group before it starts.
      second == IF r2 = "<" /\ r1 # ">" THEN [out |-> {}, runs |-> {}]
                ELSE Group(b1, o2, b2, in, file, consumes)
      viaFile == IF r2 = "<" THEN second.runs
                 ELSE IF "bash f" \in {b1, b2} THEN file ELSE {}
  IN [runs |-> first.runs \cup second.runs, file |-> viaFile]

needed == IF Line(TRUE).runs # {} THEN Deny ELSE Allow

-----------------------------------------------------------------------------
(* ptuf.  Besides the streams it has the commands of a pipeline in one     *)
(* list, groups included.  A shell in it after a download is denied, and   *)
(* one that reads its stdin from another command is asked about.           *)
Shells == {"bash", "bash f", "bash s", "bash < s"}
Later(list, before, after) ==
  \E i, j \in 1..Len(list): i < j /\ list[i] \in before /\ list[j] \in after

\* The first command of a loop is its head (`while true`).  After a `|`,
\* `( )` is joined to the list as a whole, any other group up to its first
\* `;`.
Opening == IF kind = "loop" THEN <<"head">> ELSE <<>>
Joins == IF kind = "loop" THEN Opening
         ELSE IF o2 = "|" \/ kind = "(" THEN <<b1, b2>> ELSE <<b1>>
\* A redirect after the first group cuts it off.
Before == IF r1 = "" THEN Opening \o <<a1, a2>>
          ELSE IF kind = "(" THEN <<>> ELSE <<"}">>
Lists == (IF op = "|"
          THEN {Before \o Joins}
          ELSE {})
         \cup (IF o1 = "|" THEN {<<a1, a2>>} ELSE {})
         \cup (IF o2 = "|" THEN {<<b1, b2>>} ELSE {})
InOneList == \E list \in Lists: Later(list, {"curl"}, Shells)

flow == Line(FALSE)
\* Found through the group, where no list shows it.  Every command of the
\* first group counts as writing to the pipe, even if that group goes to a
\* file, which zsh does besides.
Joined == /\ op = "|" /\ r2 = ""
          /\ "curl" \in {a1, a2}
          /\ \/ b1 = "bash"
             \/ b2 = "bash" /\ ~(o2 = "|" /\ b1 = "bash < s")
Opaque == \/ \E list \in Lists: \E i \in 2..Len(list): list[i] \in {"bash", "bash < s"}
          \/ op = "|" /\ r2 = "" /\ "bash" \in {b1, b2}

given == IF "echo" \in flow.runs \/ InOneList \/ Joined THEN Deny
         ELSE IF Opaque THEN Ask ELSE Allow

\* A download that is run from a file is left to the rule
\* `core.network.download-then-exec` (#558).
NoMiss == needed = Deny => given # Allow \/ flow.file = {"curl"}
NoMissAtAll == needed = Deny => given # Allow
\* Text that ptuf sees run does run, unless another command read it before
\* or only zsh would run it.
OnlyZsh == \/ op = "|" /\ r1 = ">"
           \/ o1 = "|" /\ a1 = "echo n"
           \/ o2 = "|" /\ b2 = "bash < s"
NoFalseBlock == "echo" \in flow.runs =>
                  \/ needed = Deny
                  \/ {"cat", "bash"} \cap {a1, a2, b1, b2} # {}
                  \/ OnlyZsh

Dump == Export => PrintT(<<"CASE", <<kind>> \o line, needed, given>>)
=============================================================================
