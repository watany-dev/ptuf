------------------------------ MODULE InvisFlow ------------------------------
\* Up to three statements, in one Bash call or split over calls. The workspace
\* starts with z.txt, which holds a hidden character.
EXTENDS Naturals, Sequences, FiniteSets
CONSTANTS MaxLen, FixCopy
Stmt == {"cpq","cpbin","mvbin","lnq","redir","gen","tarx","vcat","catz","catq","catbin","echov","sedq","clean","ls"}
VARIABLES prog, dirty, v, shown, ask1, askn
vars == <<prog, dirty, v, shown, ask1, askn>>
Init == prog = <<>> /\ dirty = {"z"} /\ v = FALSE /\ shown = FALSE /\ ask1 = FALSE /\ askn = FALSE
Copy(f) == IF "z" \in dirty THEN dirty \cup {f} ELSE dirty \ {f}
After(s) == CASE s \in {"redir","tarx"} -> Copy("q")
              [] s \in {"cpq","cpbin","mvbin","lnq"} /\ "z" \notin dirty -> dirty   \* z.txt is gone
              [] s \in {"cpq","lnq"} -> Copy("q")
              [] s = "cpbin" -> Copy("bin")
              [] s = "mvbin" -> Copy("bin") \ {"z"}
              [] s = "gen" -> dirty \cup {"q"}
              [] s = "clean" -> dirty \ {"q"}
              [] s = "sedq" -> dirty
              [] OTHER -> dirty
ShowsNow(s) == \/ s = "catz" /\ "z" \in dirty
               \/ s \in {"catq","sedq"} /\ "q" \in dirty
               \/ s = "catbin" /\ "bin" \in dirty
               \/ s = "echov" /\ v
\* ptuf looks at the files as they are when the hook runs.
\* D: dirty set at hook time. `cat z.txt > q.txt` and v=$(cat z.txt) read z.
AskAt(s, D) == \/ s \in {"catz","redir","vcat"} /\ "z" \in D
               \/ s \in {"catq","sedq"} /\ "q" \in D
               \/ FixCopy /\ s \in {"cpq","cpbin","mvbin","lnq","tarx"} /\ "z" \in D
               \/ FixCopy /\ s = "gen"
Next == \E s \in Stmt :
  /\ Len(prog) < MaxLen
  \* Writing through the link would change z.txt itself; those orders are left out.
  /\ (s \in {"cpq","mvbin","redir","gen","tarx"} => (\A i \in 1..Len(prog) : prog[i] # "lnq"))
  /\ (s = "lnq" => "z" \in dirty) /\ prog' = Append(prog, s)
  /\ dirty' = After(s)
  /\ v' = (IF s = "vcat" THEN "z" \in dirty ELSE v)
  /\ shown' = (shown \/ ShowsNow(s))
  /\ ask1' = (ask1 \/ AskAt(s, {"z"}))      \* one call: only the initial files
  /\ askn' = (askn \/ AskAt(s, dirty))      \* one call per statement
Spec == Init /\ [][Next]_vars
OneCall == shown => ask1
\* v does not survive between calls, so echov is left out of the split runs.
Split == shown /\ (\A i \in 1..Len(prog) : prog[i] # "echov") => askn
=============================================================================
