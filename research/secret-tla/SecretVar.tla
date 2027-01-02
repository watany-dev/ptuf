----------------------------- MODULE SecretVar -----------------------------
\* How the path gets into a variable x how the variable is used x context.
Set == {"assign","quoted","export","declare","local","readonly","env","append","default","array","arrayadd","assoc",
        "printfv","read","mapfile","setdash","for","select","funcarg","nameref","indirect","arith","subst","prefixassign","herestr"}
Use == {"plain","braces","dq","strip","lower","replace","substr","concat","defaultuse","indirectuse"}
Act == {"cat","curl"}
Ctx == {"seq","and","subshell","func","if","or"}
VARIABLES set, use, act, ctx
Init == set \in Set /\ use \in Use /\ act \in Act /\ ctx \in Ctx
Next == UNCHANGED <<set, use, act, ctx>>
Spec == Init /\ [][Next]_<<set, use, act, ctx>>
=============================================================================
