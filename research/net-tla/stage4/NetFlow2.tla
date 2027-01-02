------------------------------ MODULE NetFlow2 ------------------------------
(* NetFlow plus a variable holding the name and a symlink y -> x.
   `taint`/`stop` is a proposed rule: follow names in order, assume every
   command succeeds, never clear a name. *)
EXTENDS Sequences, Naturals
CONSTANT Max
Ex == {"run_x","run_y","run_abs","run_dot","run_stdin","run_opt","run_var"}
Dl == {"dl_o","dl_redir","dl_tee","dl_abs","dl_var"}
Stmt == Dl \cup Ex \cup {"cp","mv","append","cd","setv","ln"}
VARIABLES seq, has, link, cwd, var, ran, taint, alias, stop
vars == <<seq, has, link, cwd, var, ran, taint, alias, stop>>
\* has: files whose content came from the net; link: dirs where y is a symlink to x
Init == /\ seq = <<>> /\ has = {} /\ link = {} /\ cwd = "w" /\ var = FALSE /\ ran = FALSE
        /\ taint = {} /\ alias = {} /\ stop = FALSE
X == <<cwd,"x">>   Y == <<cwd,"y">>
DlTo(s) == CASE s \in {"dl_o","dl_redir","dl_tee"} -> {X}
             [] s = "dl_abs" -> {<<"t","x">>}
             [] s = "dl_var" /\ var -> {X}
             [] OTHER -> {}
Holds(f) == f \in has \/ (f[2] = "y" /\ f[1] \in link /\ <<f[1],"x">> \in has)
Operand(s) == CASE s = "run_y" -> {Y}
                [] s = "run_abs" -> {<<"t","x">>}
                [] s = "run_var" -> IF var THEN {X} ELSE {}
                [] s \in Ex -> {X}
                [] OTHER -> {}
IsLink == cwd \in link
Real(s) ==
  /\ has' = CASE s \in Dl -> has \cup DlTo(s)
              [] s \in {"cp","append"} /\ X \in has /\ ~IsLink -> has \cup {Y}
              [] s = "mv" /\ X \in has -> (has \ {X}) \cup {Y}
              [] OTHER -> has
  /\ link' = CASE s = "ln" /\ Y \notin has -> link \cup {cwd}
               [] s = "mv" /\ X \in has -> link \ {cwd}
               [] OTHER -> link
  /\ cwd' = IF s = "cd" THEN "t" ELSE cwd
  /\ var' = (var \/ s = "setv")
  /\ ran' = (ran \/ \E f \in Operand(s) : Holds(f))
Rule(s) ==
  /\ taint' = taint \cup DlTo(s) \cup (IF s \in {"cp","mv","append","ln"} /\ X \in taint THEN {Y} ELSE {})
  /\ alias' = IF s = "ln" THEN alias \cup {cwd} ELSE alias
  /\ stop' = (stop \/ \E f \in Operand(s) : f \in taint \/ (f[2] = "y" /\ f[1] \in alias /\ <<f[1],"x">> \in taint))
Next == \E s \in Stmt : Len(seq) < Max /\ seq' = Append(seq, s) /\ Real(s) /\ Rule(s)
Spec == Init /\ [][Next]_vars
-----------------------------------------------------------------------------
(* Today: text comparison, no order. $F is expanded once it has been set. *)
SetBefore(i) == \E j \in 1..(i-1) : seq[j] = "setv"
Down == UNION {CASE seq[i] \in {"dl_o","dl_redir"} -> {"x"} [] seq[i] = "dl_abs" -> {"/t/x"}
                 [] seq[i] = "dl_var" -> {IF SetBefore(i) THEN "x" ELSE "$F"} [] OTHER -> {} : i \in 1..Len(seq)}
Exec == UNION {CASE seq[i] \in {"run_x","run_dot"} -> {"x"} [] seq[i] = "run_y" -> {"y"} [] seq[i] = "run_abs" -> {"/t/x"}
                 [] seq[i] = "run_var" -> {IF SetBefore(i) THEN "x" ELSE "$F"} [] OTHER -> {} : i \in 1..Len(seq)}
NowStops == Down \cap Exec # {}
NowNoMiss == ran => NowStops
NewNoMiss == ran => stop
NewNoFalseStop == stop => ran
=============================================================================
