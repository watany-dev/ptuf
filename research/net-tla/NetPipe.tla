------------------------------ MODULE NetPipe ------------------------------
(* Fetched bytes reach an interpreter without being saved to a named file.
   `runs`: the interpreter executes those bytes as code. *)
Fetch == {"curl","nc","gh"}                \* gh api: a fetcher ptuf has no entry for
Filter == {"none","base64","sed","tee"}
StdinVia == {"pipe","group","psin","herestr","var","fd","fifo","teeps"}
ArgVia == {"psarg","codearg"}              \* X <(F)   X -c "$(F)"
Interp == {"bash","rbash","python3","perl","node"}
Mode == {"bare","dash","s","data","evalin","script"}
Wrap == {"none","sudo","timeout","docker","ssh"}
CONSTANT Fixed
VARIABLES fetch, filter, via, interp, mode, wrap, runs
vars == <<fetch, filter, via, interp, mode, wrap, runs>>
Shell(i) == i \in {"bash","rbash"}
Possible == /\ (mode = "s" => Shell(interp))
            /\ (via \in ArgVia => mode = "bare")
            /\ ~(via = "psarg" /\ interp = "node")   \* node cannot open a pipe as its script
            /\ (wrap \in {"docker","ssh"} => via \notin {"psarg","fifo"})
Init == /\ fetch \in Fetch /\ filter \in Filter /\ via \in StdinVia \cup ArgVia
        /\ interp \in Interp /\ mode \in Mode /\ wrap \in Wrap /\ Possible
        /\ runs = (via \in ArgVia \/ mode \in {"bare","dash","s","evalin"})
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
-----------------------------------------------------------------------------
(* How ptuf judges the line today. *)
Seen == wrap \in {"none","sudo","timeout"}
Direct == via \in {"pipe","group","psin","herestr","teeps","psarg","codearg"}
Now == IF ~Seen \/ interp = "rbash" THEN "Allow"
       ELSE IF fetch \in {"curl","nc"} /\ Direct THEN "Deny"
       ELSE IF mode \in {"data","evalin"} \/ via = "codearg" THEN "Ask"
       ELSE IF interp = "bash" /\ mode \in {"bare","dash","s"} /\ via \in {"pipe","group","herestr","teeps","var"} THEN "Ask"
       ELSE "Allow"
(* The agreed specification: every carrier is followed, unlisted fetchers and
   shells count, another machine or container asks, data readers ask. *)
New == IF mode \in {"data","script"} THEN "Ask"
       ELSE IF Seen THEN "Deny" ELSE "Ask"
Dec == IF Fixed THEN New ELSE Now
RunsStops == runs => Dec # "Allow"
LocalRunsDeny == (runs /\ Seen) => Dec = "Deny"
DataNotDenied == ~runs => Dec # "Deny"
=============================================================================
