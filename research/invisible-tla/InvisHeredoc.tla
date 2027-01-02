---------------------------- MODULE InvisHeredoc ----------------------------
\* `cat <<[-][']E['] tail LF line LF line LF D LF line LF`
\* Each line is E with some bytes around it, or x.
\* Does the body end before D in bash, and in ptuf?
EXTENDS Naturals
CONSTANT FixBlank
Trail == {"", "CR", "FF", "SP", "VT", "SPCR"}
Line == {"x", "E", "E CR", "E FF", "E SP", "E VT", "TAB E", "TAB E CR", "CR E"}
VARIABLES dash, quoted, tl, l1, l2, l3
vars == <<dash, quoted, tl, l1, l2, l3>>
Init == /\ dash \in BOOLEAN /\ quoted \in BOOLEAN /\ tl \in Trail
        /\ l1 \in Line /\ l2 \in Line /\ l3 \in Line
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
\* bash: CR, FF and VT belong to the delimiter word; a space ends it.
\* After a space, the CR is an operand of cat.
BashDelim == CASE tl = "CR" -> "E CR" [] tl = "FF" -> "E FF" [] tl = "VT" -> "E VT" [] OTHER -> "E"
PtufDelim == IF FixBlank THEN BashDelim ELSE IF tl = "VT" THEN "E VT" ELSE "E"
Strip(l) == IF ~dash THEN l ELSE CASE l = "TAB E" -> "E" [] l = "TAB E CR" -> "E CR" [] OTHER -> l
Closed(d) == Strip(l1) = d \/ Strip(l2) = d
BashRuns == Closed(BashDelim)
\* ptuf strips leading tabs from a closing line even without `<<-`.
PStrip(l) == CASE l = "TAB E" -> "E" [] l = "TAB E CR" -> "E CR" [] OTHER -> l
PtufSees == IF FixBlank THEN Closed(PtufDelim) ELSE PStrip(l1) = PtufDelim \/ PStrip(l2) = PtufDelim
NoMiss == BashRuns => PtufSees
SameReading == BashRuns <=> PtufSees
=============================================================================
