----------------------------- MODULE ShellState -----------------------------
(***************************************************************************)
(* Three statements joined by operators, the first two or the last two     *)
(* possibly in `( )`: does an rm delete /usr or something in it?  Every    *)
(* combination is one state.  The shell starts in /tmp/w, X unset.         *)
(*                                                                         *)
(* The shell carries the directory, X and the last status along; `( )` and *)
(* the stages of a pipeline are subshells.  ptuf keeps every value X may   *)
(* have (src/facts/flow.rs) and every directory the shell may be in        *)
(* (src/facts/workdir.rs), and src/rules/destructive_rm.rs judges each.    *)
(*                                                                         *)
(* `scripts/formal-rm.py` checks both readings against ptuf and bash.      *)
(***************************************************************************)
EXTENDS FiniteSets, Naturals, Sequences, TLC

CONSTANTS Statements, Operators, Groups, Export

VARIABLES stmt, op, group
vars == <<stmt, op, group>>

Allow == 0
Ask == 1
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

Both(a, b) == IF a > b THEN a ELSE b

R(i) == <<"run", stmt[i], i>>
Line ==
  CASE group = "none" -> << <<R(1), R(2), R(3)>>, op >>
    [] group = "first" -> << << <<"sub", <<R(1), R(2)>>, <<op[1]>> >>, R(3) >>, <<op[2]>> >>
    [] group = "last" -> << << R(1), <<"sub", <<R(2), R(3)>>, <<op[2]>> >> >>, <<op[1]>> >>

Final ==
  LET st == [cwd |-> "/tmp/w", old |-> "", x |-> "", ok |-> TRUE, hit |-> FALSE] IN
  Run(st, Line[1], Line[2], 1)

needed == IF Final.hit THEN Deny ELSE Allow

---------------------------------------------------------------------------
(* The values (`Walker` in src/facts/flow.rs). x is every value X may have *)
(* here, seen[i] those it may have at statement i, `left` those it had     *)
(* where the list around may have been left. After a plain assignment,     *)
(* which cannot fail (`sure`), `&&` leaves nothing. zsh runs the last      *)
(* stage of a pipeline in the shell itself, so its changes may stay.       *)

Assigned(s) == CASE s = "X=/usr" -> {"/usr"} [] s = "X=/tmp/w" -> {"/tmp/w"} [] OTHER -> {}

Read(st, s, i) ==
  [x |-> IF Assigned(s) = {} THEN st.x ELSE Assigned(s),
   sure |-> Assigned(s) # {},
   seen |-> [st.seen EXCEPT ![i] = st.x]]

\* The state, `left` and the kind of list after operator o.
Link(st, left, list, o) ==
  LET all == st.x \cup left IN
  CASE o = ";" -> <<all, {}, "">>
    [] o = "||" -> <<all, all, "||">>
    [] o = "&&" /\ list = "&&" -> <<st.x, IF st.sure THEN left ELSE all, "&&">>
    [] OTHER -> IF st.sure THEN <<all, {}, "">> ELSE <<all, all, "&&">>

RECURSIVE ReadList(_, _, _, _, _, _), ReadItem(_, _), ReadPipe(_, _, _, _)

ReadItem(st, it) ==
  IF it[1] = "run" THEN Read(st, it[2], it[3])
  ELSE [x |-> st.x, sure |-> FALSE, seen |-> ReadList(st, it[2], it[3], 1, {}, "").seen]

ReadPipe(st, items, i, last) ==
  LET r == ReadItem(st, items[i]) IN
  IF i = last THEN [r EXCEPT !.x = @ \cup st.x]
  ELSE ReadPipe([st EXCEPT !.seen = r.seen], items, i + 1, last)

ReadList(st, items, ops, i, left, list) ==
  IF i > Len(items) THEN [st EXCEPT !.x = @ \cup left] ELSE
  LET last == PipeEnd(ops, i)
      at == IF i = 1 THEN <<st.x, {}, "">> ELSE Link(st, left, list, ops[i - 1])
      now == [st EXCEPT !.x = at[1]]
      after == IF last = i THEN ReadItem(now, items[i]) ELSE ReadPipe(now, items, i, last)
  IN  ReadList(after, items, ops, last + 1, at[2], at[3])

Seen ==
  LET st == [x |-> {}, sure |-> FALSE, seen |-> [i \in 1..3 |-> {}]] IN
  ReadList(st, Line[1], Line[2], 1, {}, "").seen

---------------------------------------------------------------------------
(* The directories (`Level` in src/facts/workdir.rs). A place has the      *)
(* directory, or the last known one if `lost`, and where `cd -` leads (""  *)
(* if unknown: OLDPWD may be inherited). `ok` and `fail` are the places    *)
(* after a success and a failure. `sure`: a `cd` to a directory that       *)
(* exists, whose failure only an `||` after it counts.                     *)

Known(p) == IF p.lost THEN "" ELSE p.cwd
Enter(p, to) ==
  [cwd |-> IF to = "" THEN p.cwd ELSE to, lost |-> to = "", old |-> Known(p)]

Moved(places, s, x) ==
  CASE s = "cd /usr" -> {Enter(p, "/usr") : p \in places}
    [] s = "cd /tmp/w" -> {Enter(p, "/tmp/w") : p \in places}
    [] s = "cd -" -> {Enter(p, p.old) : p \in places}
    \* An unset X may be inherited.
    [] s = "cd $X" -> {Enter(p, to) : p \in places, to \in IF x = {} THEN {""} ELSE x}
    [] OTHER -> places

Either(places, worst) == [ok |-> places, fail |-> places, sure |-> FALSE, worst |-> worst]

Judge(p, s, x) ==
  CASE s = "rm -rf $X" /\ "/usr" \in x -> Deny
    [] s = "rm -rf lib" /\ ~p.lost /\ p.cwd = "/usr" -> Deny
    [] s = "rm -rf lib" /\ p.lost -> Ask
    [] OTHER -> Allow

Worst(places, s, x) ==
  LET found == {Judge(p, s, x) : p \in places} IN CHOOSE w \in found : \A f \in found : f <= w

WalkOne(places, s, x) ==
  LET to == Moved(places, s, x) IN
  IF s \notin {"cd /usr", "cd /tmp/w", "cd -", "cd $X"} THEN Either(places, Worst(places, s, x))
  ELSE [ok |-> to, fail |-> places, worst |-> Allow,
        sure |-> Cardinality(x) <= 1 /\ \A p \in to : ~p.lost]

\* What skips the next pipeline of an `&&` / `||` list.
NoSkip == [ok |-> {}, fail |-> {}, sure |-> FALSE]

After(r) == IF r.sure THEN r.ok ELSE r.ok \cup r.fail

RECURSIVE WalkList(_, _, _, _, _, _), WalkItem(_, _), WalkPipe(_, _, _, _)

WalkItem(places, it) ==
  IF it[1] = "run" THEN WalkOne(places, it[2], Seen[it[3]])
  ELSE Either(places, WalkList(places, it[2], it[3], 1, NoSkip, Allow).worst)

WalkPipe(places, items, i, last) ==
  LET worst == WalkItem(places, items[i]).worst IN
  Either(places, IF i = last THEN worst
                 ELSE Both(worst, WalkPipe(places, items, i + 1, last).worst))

WalkList(places, items, ops, i, skip, worst) ==
  LET last == PipeEnd(ops, i)
      one == IF last = i THEN WalkItem(places, items[i]) ELSE WalkPipe(places, items, i, last)
      r == [ok |-> one.ok \cup skip.ok, fail |-> one.fail \cup skip.fail,
            sure |-> one.sure /\ (skip.sure \/ skip.fail = {}),
            worst |-> Both(worst, one.worst)]
  IN
  IF last = Len(items) THEN r
  ELSE CASE ops[last] = ";" -> WalkList(After(r), items, ops, last + 1, NoSkip, r.worst)
         [] ops[last] = "&&" ->
              WalkList(r.ok, items, ops, last + 1,
                       [ok |-> {}, fail |-> r.fail, sure |-> r.sure], r.worst)
         [] ops[last] = "||" ->
              WalkList(r.fail, items, ops, last + 1, [NoSkip EXCEPT !.ok = r.ok], r.worst)

given ==
  LET start == [cwd |-> "/tmp/w", lost |-> FALSE, old |-> ""] IN
  WalkList({start}, Line[1], Line[2], 1, NoSkip, Allow).worst

---------------------------------------------------------------------------

Init == stmt \in [1..3 -> Statements] /\ op \in [1..2 -> Operators] /\ group \in Groups
Spec == Init /\ [][UNCHANGED vars]_vars

NoMiss == needed <= given
NoFalseBlock == given <= needed

Dump == Export => PrintT(<<"CASE", <<group, stmt[1], op[1], stmt[2], op[2], stmt[3]>>, needed, given>>)
=============================================================================
