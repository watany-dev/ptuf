----------------------------- MODULE ShellState -----------------------------
(***************************************************************************)
(* Three statements joined by operators, the first two or the last two     *)
(* possibly in `( )`: does an rm delete /usr or something in it?  Every    *)
(* combination is one state.  The shell starts in /tmp/w, X unset.         *)
(*                                                                         *)
(* The shell carries the directory, X and the last status along; `( )` and *)
(* the stages of a pipeline are subshells.  ptuf (`propagate_assignments`  *)
(* in src/facts/shell.rs, src/rules/destructive_rm.rs) uses the last value *)
(* written before a command and has no directory.                          *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks both readings against ptuf and bash.      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Statements, Operators, Groups, Export

VARIABLES stmt, op, group
vars == <<stmt, op, group>>

Allow == 0
Deny == 2

---------------------------------------------------------------------------
(* The shell. *)

Chdir(st, to) == [st EXCEPT !.cwd = to, !.old = st.cwd, !.ok = TRUE]

Do(st, s) ==
  CASE s = "cd /usr" -> Chdir(st, "/usr")
    [] s = "cd /tmp/w" -> Chdir(st, "/tmp/w")
    [] s = "cd $X" -> Chdir(st, IF st.x = "" THEN "~" ELSE st.x)
    [] s = "cd -" -> IF st.old = "" THEN [st EXCEPT !.ok = FALSE] ELSE Chdir(st, st.old)
    [] s = "X=/usr" -> [st EXCEPT !.x = "/usr", !.ok = TRUE]
    [] s = "X=/tmp/w" -> [st EXCEPT !.x = "/tmp/w", !.ok = TRUE]
    [] s = "false" -> [st EXCEPT !.ok = FALSE]
    [] s = "rm -rf lib" -> [st EXCEPT !.ok = TRUE, !.hit = @ \/ st.cwd = "/usr"]
    [] s = "rm -rf $X" -> [st EXCEPT !.ok = TRUE, !.hit = @ \/ st.x = "/usr"]

\* Only the status and what was deleted outlive a subshell.
Sub(st, r) == [st EXCEPT !.ok = r.ok, !.hit = r.hit]

(* An item is <<"run", statement>> or <<"sub", items, operators>>. *)
RECURSIVE Run(_, _, _, _), Item(_, _), Pipe(_, _, _, _), PipeEnd(_, _)

Item(st, it) == IF it[1] = "run" THEN Do(st, it[2]) ELSE Sub(st, Run(st, it[2], it[3], 1))

PipeEnd(ops, i) == IF i <= Len(ops) /\ ops[i] = "|" THEN PipeEnd(ops, i + 1) ELSE i

Pipe(st, items, i, last) ==
  LET r == Sub(st, Item(st, items[i])) IN
  IF i = last THEN r
  ELSE LET q == Pipe(st, items, i + 1, last) IN [q EXCEPT !.hit = @ \/ r.hit]

Run(st, items, ops, i) ==
  IF i > Len(items) THEN st ELSE
  LET last == PipeEnd(ops, i)
      before == IF i = 1 THEN ";" ELSE ops[i - 1]
      runs == before = ";" \/ (before = "&&" /\ st.ok) \/ (before = "||" /\ ~st.ok)
      after == IF ~runs THEN st
               ELSE IF last = i THEN Item(st, items[i])
               ELSE Pipe(st, items, i, last)
  IN  Run(after, items, ops, last + 1)

R(i) == <<"run", stmt[i]>>
Final ==
  LET st == [cwd |-> "/tmp/w", old |-> "", x |-> "", ok |-> TRUE, hit |-> FALSE] IN
  CASE group = "none" -> Run(st, <<R(1), R(2), R(3)>>, op, 1)
    [] group = "first" -> Run(st, << <<"sub", <<R(1), R(2)>>, <<op[1]>> >>, R(3) >>, <<op[2]>>, 1)
    [] group = "last" -> Run(st, << R(1), <<"sub", <<R(2), R(3)>>, <<op[2]>> >> >>, <<op[1]>>, 1)

needed == IF Final.hit THEN Deny ELSE Allow

---------------------------------------------------------------------------
(* ptuf. *)

Value(i) ==
  LET set == {j \in 1..(i - 1) : stmt[j] \in {"X=/usr", "X=/tmp/w"}} IN
  IF set = {} THEN "" ELSE stmt[CHOOSE j \in set : \A k \in set : k <= j]

given == IF \E i \in 1..3 : stmt[i] = "rm -rf $X" /\ Value(i) = "X=/usr" THEN Deny ELSE Allow

---------------------------------------------------------------------------

Init == stmt \in [1..3 -> Statements] /\ op \in [1..2 -> Operators] /\ group \in Groups
Spec == Init /\ [][UNCHANGED vars]_vars

NoMiss == needed <= given
NoFalseBlock == given <= needed

Dump == Export => PrintT(<<"CASE", <<group, stmt[1], op[1], stmt[2], op[2], stmt[3]>>, needed, given>>)
=============================================================================
