------------------------------ MODULE WsArgv ------------------------------
\* Which words of one reader / writer command name files?
\* Bound: up to MaxLen words drawn from Word.
EXTENDS Integers, Sequences, FiniteSets, TLC
CONSTANT MaxLen, RelBug
\* RelBug = TRUE: a missing relative name is always judged outside (#463), "--" included
\* In / Out  operand inside / outside        Dash  operand "-l" (after --)
\* Flag      option without a value          DD    "--"
\* TSep      option + separate text value    TSepP same, value looks like an outside path
\* FSep FAtt FLong   option whose value is an outside FILE: "-f X" "-fX" "--file=X"
\* PSep PAtt PLong   option that supplies the pattern / script: "-e x" "-ex" "--regexp=x"
\* PFile     pattern read from an outside file: "-f X"
Word == {"In","Out","DashOut","Flag","DD","TSep","TSepP","FSep","FAtt","FLong","PSep","PAtt","PLong","PFile"}
\* first operand is text (pattern, script, mode, owner): really / in ptuf's table
Class == {<<FALSE,FALSE>>, <<TRUE,TRUE>>, <<TRUE,FALSE>>}
VARIABLES w, c
vars == <<w, c>>
Idx == 1..Len(w)
\* ---- the command
AfterDD(i) == \E j \in 1..(i-1) : w[j] = "DD"
Operand(i) == w[i] \in {"In","Out"} \/ (w[i] = "DashOut" /\ AfterDD(i)) \/ (w[i] # "DD" /\ AfterDD(i)) \/ (w[i] = "DD" /\ AfterDD(i))
Supplied == \E i \in Idx : w[i] \in {"PSep","PAtt","PLong","PFile"} /\ ~AfterDD(i)
Ops == {i \in Idx : Operand(i)}
IsText(i) == c[1] /\ ~Supplied /\ \A j \in Ops : i <= j
Real == \/ \E i \in Ops : w[i] \in {"Out","DashOut"} /\ ~IsText(i)
        \/ \E i \in Idx : w[i] \in {"FSep","FAtt","FLong","PFile"} /\ ~AfterDD(i)
\* ---- ptuf: drop every word starting with "-", then the first if in its table
Words(x) == CASE x = "In" -> <<FALSE>> [] x = "Out" -> <<TRUE>>
  [] x = "TSep" -> <<FALSE>> [] x = "TSepP" -> <<TRUE>> [] x = "PSep" -> <<FALSE>>
  [] x = "DD" -> <<RelBug>>
  [] x \in {"FSep","PFile"} -> <<TRUE>> [] OTHER -> <<>>
RECURSIVE Flat(_)
Flat(i) == IF i > Len(w) THEN <<>> ELSE Words(w[i]) \o Flat(i+1)
Kept == IF c[2] /\ Flat(1) # <<>> THEN Tail(Flat(1)) ELSE Flat(1)
Deny == \E i \in 1..Len(Kept) : Kept[i]
Init == /\ w \in UNION {[1..n -> Word] : n \in 1..MaxLen} /\ c \in Class
        \* options after "--" are plain words: covered by In / Out / DashOut
        /\ \A i \in Idx : AfterDD(i) => w[i] \in {"In","Out","DashOut"}
        /\ \A i \in Idx : w[i] = "DashOut" => AfterDD(i)
        /\ (Supplied => c[1])
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == Real => Deny
NoFalseDeny == Deny => Real
Dump == PrintT(ToString(<<"C", w, c, Real, Deny>>))
=============================================================================
