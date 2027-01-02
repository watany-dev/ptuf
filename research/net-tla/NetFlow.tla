------------------------------ MODULE NetFlow ------------------------------
(* Remote bytes: saved to a file, moved around, then run, in one Bash call.
   `ran` is what bash would do; Dec is how ptuf judges the same line. *)
EXTENDS Sequences, Naturals
CONSTANT Max
Dl == {"dl_o","dl_redir","dl_tee","dl_abs"}
Mv == {"cp","mv","append","cd"}
Ex == {"run_x","run_y","run_abs","run_dot","run_stdin","run_pipe","run_subst","run_opt"}
Stmt == Dl \cup Mv \cup Ex
VARIABLES seq, remote, cwd, ran
vars == <<seq, remote, cwd, ran>>
F(d, n) == <<d, n>>
Init == seq = <<>> /\ remote = {} /\ cwd = "w" /\ ran = FALSE
Writes(s) == CASE s \in {"dl_o","dl_redir","dl_tee"} -> {F(cwd,"x")}
               [] s = "dl_abs" -> {F("t","x")}
               [] OTHER -> {}
Copied == IF F(cwd,"x") \in remote THEN {F(cwd,"y")} ELSE {}
NewRemote(s) ==
  CASE s \in Dl -> remote \cup Writes(s)
    [] s \in {"cp","append"} -> remote \cup Copied
    [] s = "mv" -> IF Copied = {} THEN remote ELSE (remote \ {F(cwd,"x")}) \cup Copied
    [] OTHER -> remote
Reads(s) == CASE s = "run_y" -> {F(cwd,"y")}
              [] s = "run_abs" -> {F("t","x")}
              [] s \in Ex -> {F(cwd,"x")}
              [] OTHER -> {}
Step(s) == /\ Len(seq) < Max
           /\ seq' = Append(seq, s)
           /\ remote' = NewRemote(s)
           /\ cwd' = IF s = "cd" THEN "t" ELSE cwd
           /\ ran' = (ran \/ Reads(s) \cap remote # {})
Next == \E s \in Stmt : Step(s)
Spec == Init /\ [][Next]_vars
-----------------------------------------------------------------------------
(* core.network.download-then-exec compares path text; order, cwd and copies
   are not looked at. core.engine.dynamic-eval asks on `cat x | bash`. *)
Has(S) == \E i \in 1..Len(seq) : seq[i] \in S
Downloaded == (IF Has({"dl_o","dl_redir"}) THEN {"x"} ELSE {}) \cup (IF Has({"dl_abs"}) THEN {"/t/x"} ELSE {})
Executed == (IF Has({"run_x","run_dot"}) THEN {"x"} ELSE {}) \cup (IF Has({"run_y"}) THEN {"y"} ELSE {})
            \cup (IF Has({"run_abs"}) THEN {"/t/x"} ELSE {})
Dec == IF Downloaded \cap Executed # {} \/ Has({"run_pipe","run_subst"}) THEN "Ask" ELSE "Allow"
NoMiss == ran => Dec # "Allow"
(* run_pipe / run_subst ask whatever they run, so they are left out here. *)
NoFalseStop == (Dec # "Allow" /\ ~Has({"run_pipe","run_subst"})) => ran
Dump == TRUE
=============================================================================
