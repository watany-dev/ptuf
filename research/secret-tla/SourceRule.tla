--------------------------- MODULE SourceRule ---------------------------
\* Where the operand comes from x how it is handed over x what is done to it.
Src == {"echo","printf","herestr","ls","finddir","findname","gitls","rgfiles"}
Via == {"xargs","xargsI","xargssh","parallel","subst","backtick","for","whileread","mapfile","exec","execplus","execsh","okdir"}
Act == {"cat","b64","curlT","catcurl"}
Wrap == {"none","sudo","timeout"}
VARIABLES src, via, act, wrap, res, dec
vars == <<src, via, act, wrap, res, dec>>
IsFind == src \in {"finddir","findname"}
Possible == /\ (via \in {"exec","execplus","execsh","okdir"} => IsFind)
            /\ (src = "herestr" => via \in {"xargs","xargsI","xargssh","parallel","whileread"})
            /\ (via = "okdir" => act # "catcurl")
Net == act \in {"curlT","catcurl"}
Fed == src \in {"echo","printf","herestr","finddir"}   \* upstream text ptuf carries over
Dec == CASE via \in {"execsh","xargssh","mapfile"} -> "Ask"
  [] via \in {"subst","backtick","for"} -> (IF Net THEN "Deny" ELSE "Ask")
  [] via = "whileread" -> "Allow"
  [] via = "parallel" -> (IF ~Fed THEN "Allow" ELSE IF Net THEN "Deny" ELSE "Ask")
  [] act = "catcurl" -> "Deny"
  [] via \in {"xargs","xargsI"} /\ Fed /\ ~Net -> "Ask"
  [] OTHER -> "Allow"
Init == /\ src \in Src /\ via \in Via /\ act \in Act /\ wrap \in Wrap /\ Possible
        /\ res = IF act \in {"curlT","catcurl"} THEN "sent" ELSE "shown"
        /\ dec = Dec
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Stops == dec # "Allow"
=============================================================================
