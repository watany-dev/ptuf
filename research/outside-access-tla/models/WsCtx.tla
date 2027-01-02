------------------------------- MODULE WsCtx -------------------------------
\* One plain access to an absolute path, put at every position of the shell grammar, nested twice.
\* Outside path: must be judged (deny). Inside path: must be allowed.
EXTENDS TLC
CONSTANTS Access, Ctx
VARIABLES a, o, i
Init == a \in Access /\ o \in Ctx /\ i \in Ctx
Next == UNCHANGED <<a, o, i>>
Spec == Init /\ [][Next]_<<a, o, i>>
Dump == PrintT(ToString(<<"C", a, o, i>>))
=============================================================================
