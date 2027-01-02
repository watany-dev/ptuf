--------------------------- MODULE SecretSource ---------------------------
\* Where the operand comes from x how it is handed over x what is done to it.
Src == {"echo","printf","herestr","ls","finddir","findname","gitls","rgfiles"}
Via == {"xargs","xargsI","xargssh","parallel","subst","backtick","for","whileread","mapfile","exec","execplus","execsh","okdir"}
Act == {"cat","b64","curlT","catcurl"}
Wrap == {"none","sudo","timeout"}
VARIABLES src, via, act, wrap, res
vars == <<src, via, act, wrap, res>>
IsFind == src \in {"finddir","findname"}
Possible == /\ (via \in {"exec","execplus","execsh","okdir"} => IsFind)
            /\ (src = "herestr" => via \in {"xargs","xargsI","xargssh","parallel","whileread"})
            /\ (via = "okdir" => act # "catcurl")
Init == /\ src \in Src /\ via \in Via /\ act \in Act /\ wrap \in Wrap /\ Possible
        /\ res = IF act \in {"curlT","catcurl"} THEN "sent" ELSE "shown"
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
TypeOK == res \in {"sent","shown"}
=============================================================================
