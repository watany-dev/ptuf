------------------------------ MODULE GitArgv ------------------------------
(***************************************************************************)
(* The words after a git subcommand, as git's parse-options reads them and *)
(* as the `core.git` matchers (src/rules/git) read them.  Every sequence of *)
(* at most MaxLen words of a subcommand's vocabulary is one state.         *)
(*                                                                         *)
(* git walks the words in order: an option may take the next word as its   *)
(* value, a later `--no-x` cancels `--x`, and `--` ends the options.  Most *)
(* matchers ask whether a dangerous word is present at all; only           *)
(* `clean-fdx` and `reflog-expire` walk.                                   *)
(*                                                                         *)
(* `scripts/formal-git.py` checks both readings against ptuf and git.      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Subs, MaxLen, Export

VARIABLES sub, argv
vars == <<sub, argv>>

Set(k) == <<"set", k>>
Clr(k) == <<"clr", k>>
Take == <<"take", "">>
Operand == <<"operand", "">>
End == <<"end", "">>

(* What each word does when git reads it as an option or an operand. *)
Push == [w \in {"--force", "--no-force", "-f", "-vf", "-of", "-o", "--push-option",
                "--push-option=--force", "--force-with-lease", "--no-force-with-lease",
                "--mirror", "--no-mirror", "--delete", "-d", "--no-delete", "--prune",
                "--no-prune", "--dry-run", "-n", "--no-dry-run", "--no-verify",
                "--verify", "--", "origin", "main", "+main", ":other"} |->
  CASE w \in {"--force", "-f", "-vf"} -> <<Set("force")>>
    [] w = "--no-force" -> <<Clr("force")>>
    [] w \in {"-o", "--push-option"} -> <<Take>>
    [] w = "--force-with-lease" -> <<Set("lease")>>
    [] w = "--no-force-with-lease" -> <<Clr("lease")>>
    [] w = "--mirror" -> <<Set("mirror")>>
    [] w = "--no-mirror" -> <<Clr("mirror")>>
    [] w \in {"--delete", "-d"} -> <<Set("delete")>>
    [] w = "--no-delete" -> <<Clr("delete")>>
    [] w = "--prune" -> <<Set("prune")>>
    [] w = "--no-prune" -> <<Clr("prune")>>
    [] w \in {"--dry-run", "-n"} -> <<Set("dry")>>
    [] w = "--no-dry-run" -> <<Clr("dry")>>
    [] w = "--no-verify" -> <<Set("noverify")>>
    [] w = "--verify" -> <<Clr("noverify")>>
    [] w = "--" -> <<End>>
    [] w \in {"origin", "main"} -> <<Operand>>
    [] w = "+main" -> <<Operand, Set("plus")>>
    [] w = ":other" -> <<Operand, Set("colon")>>
    [] OTHER -> <<>>]

Commit == [w \in {"--no-verify", "-n", "--verify", "-an", "-mn", "-nm", "-m", "--message",
                  "-F", "-C", "--author", "--no-gpg-sign", "--gpg-sign", "-S", "-Sn", "-un",
                  "--dry-run", "--amend", "--no-edit", "-v", "--", "f"} |->
  CASE w \in {"--no-verify", "-n", "-an"} -> <<Set("noverify")>>
    [] w = "--verify" -> <<Clr("noverify")>>
    [] w = "-nm" -> <<Set("noverify"), Take>>
    [] w \in {"-m", "--message", "-F", "-C", "--author"} -> <<Take>>
    [] w = "--no-gpg-sign" -> <<Set("nosign")>>
    [] w \in {"--gpg-sign", "-S", "-Sn"} -> <<Clr("nosign")>>
    [] w = "--dry-run" -> <<Set("dry")>>
    [] w = "--" -> <<End>>
    [] w = "f" -> <<Operand>>
    [] OTHER -> <<>>]

Clean == [w \in {"-f", "-d", "-x", "-X", "-n", "-fdx", "-fdX", "-ffdx", "-fdxn", "--force",
                 "--no-force", "--dry-run", "--no-dry-run", "-e", "-en", "-fdxe",
                 "--exclude", "--exclude=-n", "-q", "--", "."} |->
  CASE w \in {"-f", "--force"} -> <<Set("force")>>
    [] w = "-d" -> <<Set("dir")>>
    [] w = "-x" -> <<Set("ignored")>>
    [] w = "-X" -> <<Set("ignored")>>
    [] w \in {"-n", "--dry-run"} -> <<Set("dry")>>
    [] w \in {"-fdx", "-fdX", "-ffdx"} -> <<Set("force"), Set("dir"), Set("ignored")>>
    [] w = "-fdxn" -> <<Set("force"), Set("dir"), Set("ignored"), Set("dry")>>
    [] w = "-fdxe" -> <<Set("force"), Set("dir"), Set("ignored"), Take>>
    [] w = "--no-force" -> <<Clr("force")>>
    [] w = "--no-dry-run" -> <<Clr("dry")>>
    [] w \in {"-e", "--exclude"} -> <<Take>>
    [] w = "--" -> <<End>>
    [] w = "." -> <<Operand, Set("path")>>   \* a pathspec reaches into directories without -d
    [] OTHER -> <<>>]

Branch == [w \in {"-D", "-d", "--delete", "--no-delete", "-f", "--force", "--no-force", "-df",
                  "-Dq", "-q", "--list", "-a", "-r", "-m", "-M", "-u", "--set-upstream-to",
                  "-c", "--", "x", "y"} |->
  CASE w \in {"-D", "-Dq"} -> <<Set("D")>>   \* `--no-delete` and `--no-force` leave it set
    [] w \in {"-d", "--delete"} -> <<Set("delete")>>
    [] w = "--no-delete" -> <<Clr("delete")>>
    [] w \in {"-f", "--force"} -> <<Set("force")>>
    [] w = "--no-force" -> <<Clr("force")>>
    [] w = "-df" -> <<Set("delete"), Set("force")>>
    [] w = "--list" -> <<Set("other")>>
    [] w \in {"-m", "-c", "-M"} -> <<Set("other")>>
    [] w \in {"-u", "--set-upstream-to"} -> <<Set("other"), Take>>
    [] w = "--" -> <<End>>
    [] w \in {"x", "y"} -> <<Operand>>
    [] OTHER -> <<>>]

Reset == [w \in {"--hard", "--no-hard", "--soft", "--mixed", "--merge", "--keep", "-q", "-N",
                 "--", "HEAD", "HEAD~1", "f", "-p"} |->
  CASE w = "--hard" -> <<Set("hard")>>
    [] w \in {"--soft", "--mixed", "--merge", "--keep"} -> <<Clr("hard")>>
    [] w = "--" -> <<End>>
    [] w \in {"HEAD", "HEAD~1", "f"} -> <<Operand>>
    [] OTHER -> <<>>]

Stash == [w \in {"clear", "push", "save", "list", "drop", "-m", "-q", "--", "f"} |->
  CASE w = "clear" -> <<Set("clear")>> [] w = "-m" -> <<Take>> [] OTHER -> <<>>]

(* The date that expires everything; any later date option replaces it. *)
Reflog == [w \in {"expire", "delete", "show", "--expire=now", "--expire=0", "--expire=never",
                  "--expire", "now", "--expire-unreachable=now", "--all", "--dry-run", "-n",
                  "HEAD", "HEAD@{1}", "--"} |->
  CASE w \in {"--expire=now", "--expire=0"} -> <<Set("now")>>
    [] w = "--expire=never" -> <<Clr("now")>>
    [] w = "--expire-unreachable=now" -> <<Set("now")>>
    [] w = "--expire" -> <<Take>>
    [] w \in {"--dry-run", "-n"} -> <<Set("dry")>>
    [] w \in {"--all", "HEAD", "HEAD@{1}"} -> <<Operand, Set("target")>>
    [] OTHER -> <<>>]

Gc == [w \in {"--prune=now", "--prune=NOW", "--prune=all", "--prune=0", "--prune",
              "--prune=2.weeks.ago", "--no-prune", "now", "-q", "--no-cruft", "--cruft"} |->
  CASE w \in {"--prune=now", "--prune=NOW", "--prune=all", "--prune=0"} -> <<Set("now")>>
    [] w \in {"--prune=2.weeks.ago", "--no-prune", "--prune"} -> <<Clr("now")>>
    [] w = "now" -> <<Operand, Set("error")>>
    [] OTHER -> <<>>]

Table == CASE sub = "push" -> Push [] sub = "commit" -> Commit [] sub = "clean" -> Clean
           [] sub = "branch" -> Branch [] sub = "reset" -> Reset
           [] sub = "stash" -> Stash [] sub = "reflog" -> Reflog [] sub = "gc" -> Gc

(* git: fold the words left to right. *)
RECURSIVE Step(_, _), Git(_, _, _)
Step(acts, keys) ==
  IF acts = <<>> THEN keys
  ELSE Step(Tail(acts), CASE Head(acts)[1] = "set" -> keys \cup {Head(acts)[2]}
                          [] Head(acts)[1] = "clr" -> keys \ {Head(acts)[2]}
                          [] OTHER -> keys)
Git(ws, keys, ended) ==
  IF ws = <<>> THEN keys
  ELSE LET acts == Table[Head(ws)] IN
    IF ended THEN Git(Tail(ws), IF Operand \in {acts[i] : i \in DOMAIN acts}
                                THEN Step(acts, keys) ELSE keys \cup {"odd"}, TRUE)
    ELSE IF acts # <<>> /\ acts[Len(acts)] = Take
         THEN IF Len(ws) = 1 THEN keys \cup {"error"}
              ELSE Git(Tail(Tail(ws)), Step(acts, keys), FALSE)
    ELSE Git(Tail(ws), Step(acts, keys), acts # <<>> /\ acts[1] = End)

(* The matchers: every dangerous word counts, wherever it stands. *)
Present == {k \in {"force", "lease", "mirror", "delete", "prune", "noverify", "nosign", "plus",
                   "colon", "hard", "D"} :
              \E i \in DOMAIN argv : Set(k) \in {Table[argv[i]][j] : j \in DOMAIN Table[argv[i]]}}

(* `clean-fdx` walks; every word after `--` is a pathspec to it. *)
RECURSIVE WalkClean(_, _)
WalkClean(ws, keys) ==
  IF ws = <<>> THEN keys
  ELSE LET w == Head(ws) IN
    CASE w = "--" -> IF Len(ws) > 1 THEN keys \cup {"path"} ELSE keys
      [] Table[w] # <<>> /\ Table[w][Len(Table[w])] = Take ->
           WalkClean(IF Len(ws) = 1 THEN <<>> ELSE Tail(Tail(ws)), Step(Table[w], keys))
      [] OTHER -> WalkClean(Tail(ws), Step(Table[w], keys))

Allow == 0
Ask == 1
Deny == 2
Max(a, b) == IF a > b THEN a ELSE b

(* The decision of the strictest rule that covers an effect. *)
Judge(keys) ==
  CASE sub = "push" ->
         IF "dry" \in keys THEN (IF "noverify" \in keys THEN Deny ELSE Allow)
         ELSE IF {"force", "plus", "noverify"} \cap keys # {} THEN Deny
         ELSE IF {"lease", "mirror", "delete", "prune", "colon"} \cap keys # {} THEN Ask ELSE Allow
    [] sub = "commit" -> IF {"noverify", "nosign"} \cap keys # {} THEN Deny ELSE Allow
    [] sub = "clean" -> IF {"force", "ignored"} \subseteq keys /\ {"dir", "path"} \cap keys # {}
                           /\ "dry" \notin keys
                        THEN Ask ELSE Allow
    [] sub = "branch" -> IF "D" \in keys \/ {"delete", "force"} \subseteq keys THEN Ask ELSE Allow
    [] sub = "stash" -> IF "clear" \in keys THEN Ask ELSE Allow
    [] sub \in {"reflog", "gc"} -> IF "now" \in keys THEN Ask ELSE Allow
    [] sub = "reset" -> IF "hard" \in keys THEN Ask ELSE Allow

GitKeys == Git(argv, {}, FALSE)
First == IF argv = <<>> THEN "" ELSE Head(argv)

(* `--expire now`: the value of a separate `--expire` is the next word. *)
RECURSIVE Reexpire(_, _)
Reexpire(ws, now) ==
  IF ws = <<>> \/ Head(ws) = "--" THEN now
  ELSE IF Head(ws) = "--expire"
       THEN IF Len(ws) = 1 THEN now ELSE Reexpire(Tail(Tail(ws)), now \/ ws[2] = "now")
  ELSE Reexpire(Tail(ws), (now \/ Set("now") \in {Table[Head(ws)][i] : i \in DOMAIN Table[Head(ws)]}))

Needed ==
  IF "error" \in GitKeys THEN Allow
  ELSE CASE sub = "stash" -> IF argv = <<"clear">> THEN Ask ELSE Allow
         [] sub = "reflog" ->
              IF "dry" \in GitKeys \/ "target" \notin GitKeys THEN Allow
              ELSE IF First = "delete" THEN Ask
              ELSE IF First = "expire" /\ Reexpire(argv, FALSE) THEN Ask ELSE Allow
         [] OTHER -> Judge(GitKeys)

(* A separate value of `--expire` is never a safe date in this vocabulary. *)
RECURSIVE PtufExpires(_)
PtufExpires(ws) ==
  IF ws = <<>> THEN FALSE
  ELSE IF Head(ws) = "--expire"
       THEN Len(ws) > 1
  ELSE Head(ws) \in {"--expire=now", "--expire=0", "--expire-unreachable=now"} \/ PtufExpires(Tail(ws))

PtufReflog ==
  LET subs == {i \in DOMAIN argv : argv[i] \in {"expire", "delete", "show", "now", "HEAD", "HEAD@{1}"}}
      mode == IF subs = {} THEN "" ELSE argv[CHOOSE i \in subs : \A j \in subs : i <= j]
  IN IF mode = "delete" \/ (mode = "expire" /\ PtufExpires(argv)) THEN Ask ELSE Allow

(* Without `-f` git refuses, unless `clean.requireForce=false` is set somewhere
   ptuf does not see, so `clean-fdx` does not look for it. *)
PtufClean ==
  LET keys == WalkClean(argv, {})
  IN IF "ignored" \in keys /\ {"dir", "path"} \cap keys # {} /\ "dry" \notin keys
     THEN Ask ELSE Allow

Given ==
  CASE sub = "clean" -> PtufClean
    [] sub = "stash" -> IF \E i \in DOMAIN argv : argv[i] = "clear" THEN Ask ELSE Allow
    [] sub = "reflog" -> PtufReflog
    [] sub = "gc" -> IF \E i \in DOMAIN argv : argv[i] \in {"--prune=now", "--prune=NOW", "--prune=all", "--prune=0"}
                     THEN Ask ELSE Allow
    [] OTHER -> Judge(Present)

Init == sub \in Subs /\ argv = <<>>
Next == /\ Len(argv) < MaxLen
        /\ \E w \in DOMAIN Table : argv' = Append(argv, w)
        /\ UNCHANGED sub
Spec == Init /\ [][Next]_vars

NoMiss == Needed <= Given
(* Words git rejects are left out: stopping them costs nothing. *)
CleanWithoutForce == sub = "clean" /\ "force" \notin GitKeys
NoFalseBlock == "error" \in GitKeys \/ CleanWithoutForce \/ Given <= Needed

Dump == Export => PrintT(<<"CASE", sub, argv, Needed, Given, "error" \in GitKeys>>)
=============================================================================
