----------------------------- MODULE MaskWord -----------------------------
\* One shell word = concatenated pieces; the whole word is the secret value.
EXTENDS Sequences, Integers
Carrier == {"env","export","flag","flageq","curl","mysql","login","npm","url"}
Piece == {"bare","sq","dq","dqesc","escsp","escsemi","ansi"}
VARIABLES carrier, word
Init == carrier \in Carrier /\ word \in UNION {[1..n -> Piece] : n \in 1..3}
Next == UNCHANGED <<carrier, word>>
Spec == Init /\ [][Next]_<<carrier, word>>
TypeOK == Len(word) <= 3
=============================================================================
