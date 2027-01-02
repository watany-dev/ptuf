------------------------------ MODULE SourceFix ------------------------------
\* Files named by one command and handed to another. Does the rule see the secret?
EXTENDS Integers
CONSTANT Mode   \* "text": carry the upstream command's words; "tests": also resolve find / fd tests against the secret names
Src == {"echo","printf","herestr","ls","finddir","gitls","rgfiles","findname","findglob","cdls",
        "pubname","pubdir","pubecho","tree","lsA"}
Via == {"xargs","xargsI","xargssh","parallel","subst","for","whileread","mapfile","exec","execplus","execsh","execdir"}
Act == {"cat","curlT","catcurl","stat","chmod"}
IsFind(s) == s \in {"finddir","findname","findglob","pubname","pubdir","tree"}
VARIABLES src, via, act, res, dec
vars == <<src, via, act, res, dec>>
\* does the source yield the secret file?
Yields == src \notin {"pubname","pubdir","pubecho"}
\* is a secret path spelled out in the source command?
Words == src \in {"echo","printf","herestr","ls","finddir","gitls","rgfiles"}
\* find -name credentials -path '*/.aws/*'  /  find . -name '.e*'
Tests == src \in {"findname","findglob"}
Seen == Words \/ (Mode = "tests" /\ Tests)
Sends == act \in {"curlT","catcurl"}
Opens == act \in {"cat","curlT","catcurl"}
Dec == IF Seen /\ Sends THEN "deny" ELSE IF Seen /\ Opens THEN "ask" ELSE "allow"
Init == /\ src \in Src /\ via \in Via /\ act \in Act
        /\ (via \in {"exec","execplus","execsh","execdir"} => IsFind(src))
        /\ ~(via = "execplus" /\ act = "curlT")
        /\ ~(via \in {"subst","for","mapfile"} /\ src = "herestr")
        /\ res = (IF ~Yields \/ ~Opens THEN "none" ELSE IF Sends THEN "sent" ELSE "shown")
        /\ dec = Dec
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == (res = "sent" => dec = "deny") /\ (res = "shown" => dec = "ask")
\* the same, leaving out sources that name nothing secret (find . -type f, ls -A, cd ~/.aws; ls)
NoMissNamed == src \notin {"tree","lsA","cdls"} => NoMiss
NoFalseStop == res = "none" => dec = "allow"
=============================================================================
