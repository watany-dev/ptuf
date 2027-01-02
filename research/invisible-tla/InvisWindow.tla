---------------------------- MODULE InvisWindow ----------------------------
\* One large file in units of 1/2 MiB, one hidden character in unit h, and a
\* reader that shows `lim` units from unit `off`.
EXTENDS Naturals
CONSTANTS MaxUnits, Full, Win, BashRange
Reader == {"cat","head","tail","sed","Read","ReadStr"}
VARIABLES len, h, rd, off
vars == <<len, h, rd, off>>
Init == /\ len \in 1..MaxUnits /\ h \in 0..(len-1) /\ rd \in Reader /\ off \in 0..(len-1)
        /\ (rd \in {"cat","head","tail"} => off = 0)
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Lim == 1   \* head, tail, sed and Read show one unit
Shown == CASE rd = "cat" -> TRUE
           [] rd = "head" -> h < Lim
           [] rd = "tail" -> h >= len - Lim
           [] OTHER -> off <= h /\ h < off + Lim
InWin(a) == a <= h /\ h < a + Win
Offset == IF rd = "Read" \/ (BashRange /\ rd \in {"sed","ReadStr"}) THEN {off} ELSE {}
Asked == \/ len <= Full
         \/ InWin(0) \/ InWin(len - Win)
         \/ \E o \in Offset : InWin(o)
NoMiss == Shown => Asked
NoMissRange == Shown /\ rd # "cat" => Asked
=============================================================================
