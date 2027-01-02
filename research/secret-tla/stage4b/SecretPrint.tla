----------------------------- MODULE SecretPrint -----------------------------
\* Commands that print a secret without naming a file, and where the output goes.
EXTENDS Integers
CONSTANT Mode   \* "spec": ask when shown, deny when sent; "auth": the credential position of a request asks
Src == {"env","printenv","envnull","exportp","declarep","set","procenv","printenvS","ghtoken","awsget","gcloudtok","opread","vaultget","passshow","gitfill","kubesecret","security","npmtoken",
        "envrun","envi","printenvP","ghstatus","awslist","setopts","exportset","kubeget"}
Harmless == {"envrun","envi","printenvP","ghstatus","awslist","setopts","exportset","kubeget"}
Dump == {"env","printenv","envnull","exportp","declarep","set","procenv"}
Via == {"plain","grep","pipecurl","substbody","substauth","varbody","filecurl","devnull","login","cmdvar"}
VARIABLES src, via, res, dec
vars == <<src, via, res, dec>>
Yes == src \notin Harmless
\* body = an arbitrary request body; auth = the credential of the request (-H Authorization / -u / docker login)
Res == IF ~Yes \/ via \in {"devnull","cmdvar"} THEN "none"
       ELSE IF via \in {"plain","grep"} THEN "shown"
       ELSE IF via \in {"substauth","login"} THEN "auth" ELSE "sent"
Net == via \in {"pipecurl","substbody","substauth","varbody","filecurl"}
Dec == IF ~Yes THEN "allow"
       ELSE IF Net /\ ~(Mode = "auth" /\ via = "substauth") THEN "deny"
       ELSE IF Mode = "auth" /\ via \in {"devnull","cmdvar"} THEN "allow" ELSE "ask"
Init == /\ src \in Src /\ via \in Via /\ (via \in {"substauth","login"} => src \notin Dump)
        /\ res = Res /\ dec = Dec
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == (res = "sent" => dec = "deny") /\ (res = "shown" => dec # "allow")
NoFalseStop == res = "none" => dec = "allow"
AuthUsable == res = "auth" => dec # "deny"
=============================================================================
