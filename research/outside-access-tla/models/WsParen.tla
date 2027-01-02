------------------------------ MODULE WsParen ------------------------------
\* Where does a command substitution end? Up to two fragments that contain brackets,
\* quotes or comments, in every carrier, with the access before / after them or after the carrier.
\* The expected answer comes from real bash running a harmless marker.
EXTENDS Integers, Sequences, TLC
CONSTANTS Frag, Carrier, Pos
VARIABLES f, c, p
Init == f \in UNION {[1..n -> Frag] : n \in 0..2} /\ c \in Carrier /\ p \in Pos
Next == UNCHANGED <<f, c, p>>
Spec == Init /\ [][Next]_<<f, c, p>>
Dump == PrintT(ToString(<<"C", f, c, p>>))
=============================================================================
