--------------------------- MODULE SecretHandover ---------------------------
(***************************************************************************)
(* One command names files, another gets the names: which pairs show or    *)
(* send a credentials file, and which does ptuf                            *)
(* (src/rules/sensitive_handed.rs) stop?                                   *)
(*                                                                         *)
(* `scripts/formal-secrets.py` writes every case as a command line and     *)
(* checks it against ptuf, and a sample against bash.                      *)
(***************************************************************************)
EXTENDS Naturals, TLC

\* The command that names the files, what its output passes through, how the
\* names get to the other command, and what that does with them.
CONSTANTS Sources, Filters, Vias, Actions, Export

VARIABLE case

Allow == 0
Ask == 1
Deny == 2

\* A secret is among the files.
Yields(s) ==
  s \notin {"find md", "find ! env", "find prune env", "ls md", "git ls-files :!"}
\* A word of the line names it.  `find . -type f`, `ls -A` and `cat list`
\* hand over whatever there is.
Names(s) == Yields(s) /\ s \notin {"find all", "ls all", "list"}

IsFind(s) == s \in {"find env", "find glob", "find dir", "find pair", "find md",
                    "find ! env", "find prune env", "find all", "find kube"}
RunsItself(v) == v \in {"-exec", "-exec +", "-exec sh", "-execdir"}

Sends(a) == a \in {"curl -T", "cat | curl", "curl $(cat)"}
Opens(a) == a \in {"cat", "tac"} \/ Sends(a)
Renames(a) == a = "cp"

Possible(c) ==
  /\ RunsItself(c.via) => IsFind(c.source) /\ c.filter = "none"
  /\ (c.source = "<<<") => c.via \in {"xargs", "xargs -I", "xargs sh", "parallel", "while read"}
                           /\ c.filter = "none"
  \* One `-T` takes one file; `cp a b /tmp` needs the target last.
  \* The shell would read `$(cat {})` before the command starts.
  /\ (c.action = "curl $(cat)") => c.via \in {"while read", "< <()", "mapfile", "for"}
  /\ ~(c.via \in {"-exec +", "xargs"} /\ c.action \in {"curl -T", "cp"})

Harm(a) == IF Sends(a) THEN Deny ELSE IF Opens(a) \/ Renames(a) THEN Ask ELSE Allow

Needed(c) == IF Yields(c.source) THEN Harm(c.action) ELSE Allow

\* A secret is named in the text of the command, if only to leave it out.
Mentions(s) == s \in {"echo", "printf", "<<<", "ls glob", "ls dir", "git ls-files", "rg --files",
                      "find env", "find dir", "find pair", "find ! env", "find prune env"}
Max(a, b) == IF a > b THEN a ELSE b
\* Older rules go by the text of a substitution or a pipeline, whatever it
\* prints, and ask about any `sh -c` and any `rg` of a secret directory.
Substitutes(v) == v \in {"$()", "for", "< <()", "mapfile"}
Older(c) == Max(IF c.source = "rg --files" THEN Ask ELSE Allow,
  CASE c.via \in {"xargs sh", "-exec sh"} -> Ask
    [] c.action = "curl $(cat)" /\ Mentions(c.source) -> Deny
    [] Substitutes(c.via) /\ Mentions(c.source) ->
         IF c.via \in {"$()", "for"} /\ Sends(c.action) THEN Deny
         ELSE IF c.via \in {"< <()", "mapfile"} \/ c.filter # "none" \/ Harm(c.action) # Allow
         THEN Ask
         ELSE Allow
    [] c.action = "cat | curl" /\ Mentions(c.source)
         /\ c.via \in {"xargs", "xargs -I", "-exec", "-exec +", "-execdir"} -> Deny
    [] OTHER -> Allow)

Given(c) == Max(Older(c), IF Names(c.source) THEN Harm(c.action) ELSE Allow)

---------------------------------------------------------------------------

Init == case \in {c \in [source : Sources, filter : Filters, via : Vias, action : Actions] :
                    Possible(c)}
Next == UNCHANGED case
Spec == Init /\ [][Next]_case

NoMiss == Needed(case) <= Given(case)
NoFalseBlock == case.via \notin {"xargs sh", "-exec sh"} => Given(case) <= Needed(case)

Dump == Export => PrintT(<<"CASE", <<case.source, case.filter, case.via, case.action>>,
                           Needed(case), Given(case)>>)
=============================================================================
