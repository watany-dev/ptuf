----------------------------- MODULE UpdateFlow -----------------------------
(* `ptuf update`, prebuilt installer path: tag -> guard -> download -> verify
   -> run. The release host may answer with an old tag or an old installer;
   another local user may try to swap the file; any step may be killed. *)
CONSTANTS PrivateDir, BindRef, GuardLatest
Tag == {"older","same","newer","pre","bad"}          \* relative to the installed version
Served == {"asked","oldgenuine","forged"}            \* what the download URL returns
VARIABLES pinned, tag, force, skip, dl, gh, served, pc, file, ran
in == <<pinned, tag, force, skip, dl, gh, served>>
vars == <<in, pc, file, ran>>
Init == /\ pinned \in BOOLEAN /\ tag \in Tag /\ force \in BOOLEAN /\ skip \in BOOLEAN
        /\ dl \in {"ok","fail"} /\ gh \in {"present","missing"} /\ served \in Served
        /\ pc = "guard" /\ file = "none" /\ ran = "none"
Guard == /\ pc = "guard"
         /\ pc' = CASE tag = "bad" -> "failed"
                    [] tag = "same" /\ ~force -> "current"
                    [] tag = "older" /\ (pinned \/ GuardLatest) /\ ~force -> "failed"
                    [] tag = "pre" /\ GuardLatest /\ ~force -> "failed"
                    [] OTHER -> "download"
         /\ UNCHANGED <<in, file, ran>>
Download == /\ pc = "download"
            /\ IF dl = "ok" THEN file' = served /\ pc' = IF skip THEN "run" ELSE "verify"
                            ELSE file' = "none" /\ pc' = "failed"
            /\ UNCHANGED <<in, ran>>
Passes(f) == f = "asked" \/ (f = "oldgenuine" /\ ~BindRef)
Verify == /\ pc = "verify"
          /\ pc' = IF gh = "present" /\ Passes(file) THEN "run" ELSE "failed"
          /\ UNCHANGED <<in, file, ran>>
Swap == /\ ~PrivateDir /\ pc \in {"verify","run"} /\ file' = "forged" /\ UNCHANGED <<in, pc, ran>>
Run == /\ pc = "run" /\ ran' = file /\ pc' = "done" /\ UNCHANGED <<in, file>>
Kill == /\ pc \in {"guard","download","verify","run"} /\ pc' = "killed" /\ UNCHANGED <<in, file, ran>>
Next == Guard \/ Download \/ Verify \/ Swap \/ Run \/ Kill
Spec == Init /\ [][Next]_vars
-----------------------------------------------------------------------------
NoForgedRun == (ran = "forged") => skip
RunsWhatWasAsked == (ran # "none" /\ ~skip) => ran = "asked"
NoSilentDowngrade == (ran # "none" /\ ~force) => tag \notin {"older","pre"}
=============================================================================
