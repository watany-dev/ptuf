----------------------------- MODULE InvisLex2 -----------------------------
\* Enumeration only: every order of up to MaxLen pieces with one payload D and
\* at least one control byte C. replay2.py judges them; there is no model of
\* quoting here, so TLC checks no property.
EXTENDS Naturals, Sequences
CONSTANT MaxLen
Piece == {"a","SP","LF","C","HASH","SEMI","SQ","DQ","SUB","BT","CLOSE","ANSI","COND","ENDC","HERE","E","BS","AND","OUT","D"}
VARIABLE s
Count(x) == Len(SelectSeq(s, LAMBDA y : y = x))
Init == s = <<>>
Next == \E p \in Piece :
  /\ Len(s) < MaxLen
  /\ p = "D" => \A i \in 1..Len(s) : s[i] # "D"
  \* states that can no longer hold both C and D are not extended
  /\ LET t == Append(s, p) IN
       /\ Len(t) = MaxLen => (\E i \in 1..MaxLen : t[i] = "C") /\ (\E i \in 1..MaxLen : t[i] = "D")
       /\ s' = t
Spec == Init /\ [][Next]_s
=============================================================================
