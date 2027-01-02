----------------------------- MODULE InvisBytes -----------------------------
\* One small file: text, NUL and invalid bytes around one hidden character
\* (3 bytes in UTF-8). `cat` shows all of it. Does ptuf ask?
EXTENDS Naturals
CONSTANTS MaxJunk, Texts, Encs, Fix
VARIABLES nul, bad, txt, pos, enc
vars == <<nul, bad, txt, pos, enc>>
Init == /\ nul \in 0..MaxJunk /\ bad \in 0..MaxJunk /\ txt \in Texts
        /\ pos \in {"first","mid","last"} /\ enc \in Encs
        /\ (enc # "utf8" => nul = 0 /\ bad = 0)
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
\* UTF-16 with BOM: FF FE, then two bytes a character. A is the only ASCII text,
\* so every second byte is NUL; the BOM is 2 invalid bytes.
Junk == IF enc = "utf8" THEN nul + bad ELSE txt + 2
Len == IF enc = "utf8" THEN nul + bad + txt + 3 ELSE 2 * (txt + 1) + 2
Binary == Junk >= 8 /\ Junk * 10 >= Len
\* In UTF-16 U+200B is the bytes 0B 20: a VT and a space.
\* "parts": scan the valid UTF-8 parts of a binary file too. "utf16": decode by BOM.
Asked == IF enc = "utf8" THEN ~Binary \/ "parts" \in Fix ELSE (~Binary /\ Fix = {}) \/ "utf16" \in Fix
NoMiss == Asked
TextJunkOnly == (enc = "utf8" /\ txt >= 100 /\ nul + bad <= 8) => Asked
=============================================================================
