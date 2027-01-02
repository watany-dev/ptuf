------------------------------ MODULE InvisChar ------------------------------
\* Every Unicode scalar value, as the first character of a file or a later one.
EXTENDS Naturals, Sequences, CharData
In(c, iv) == \E i \in 1..Len(iv) : iv[i][1] <= c /\ c <= iv[i][2]
Allowed == {9, 10, 13}                 \* TAB LF CR
VS16 == 65024..65039                   \* U+FE00-FE0F, emoji variation
Mongolian == {6155, 6156, 6157, 6159}  \* U+180B-180D, 180F
VARIABLES hi, lo, first
c == hi * 1024 + lo
Scalar == c < 55296 \/ c > 57343
Init == hi \in 0..1087 /\ lo \in 0..1023 /\ first \in BOOLEAN
Next == UNCHANGED <<hi, lo, first>>
Spec == Init /\ [][Next]_<<hi, lo, first>>
Ask == IF first THEN In(c, AskFirst) ELSE In(c, AskRest)
Bom == first /\ c = 65279
\* A renderer draws nothing for these, or they reorder / overwrite the line.
Hidden == (In(c, DI) \/ In(c, Bidi) \/ In(c, Zlp) \/ In(c, Cc)) /\ c \notin Allowed /\ ~Bom
Named == c \in VS16 \/ c \in Mongolian \/ c = 0
\* Blank glyphs that are not default-ignorable: U+2800 and spaces other than U+0020.
Blank == c = 10240 \/ (In(c, Zs) /\ c # 32)
NoMissStrict == Scalar /\ Hidden => Ask
NoMiss == Scalar /\ Hidden /\ ~Named => Ask
NoFalseAsk == Scalar /\ Ask => Hidden \/ In(c, Cf)
BlankAsked == Scalar /\ Blank => Ask
CfAsked == Scalar /\ In(c, Cf) /\ ~Bom => Ask
=============================================================================
