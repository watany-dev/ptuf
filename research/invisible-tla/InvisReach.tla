----------------------------- MODULE InvisReach -----------------------------
\* How a hidden character gets from a file into the transcript through Bash:
\* how the file is named, how its bytes travel, which command prints them.
EXTENDS Naturals
Form == {"plain","dquote","dot","star","quest","brace","var","subst","tildeplus","abs","cdthen","cdup"}
Via == {"arg","stdin","pipe","xargs","findexec","dollarin","mapfile","whileread","procsub","herestr","bashc"}
Cmd == {"cat","grep","sed","head","rg","tee","dd","perl","xxd","cut","grepr","nodiff","strings"}
Name == {"z.txt","z","z.bin","z.a","z.TXT.BIN"}
\* Commands that print their operand file; those that print only stdin.
TakesArg == Cmd \ {"tee","dd"}
Listed == {"cat","grep","sed","head","cut","strings","grepr"}   \* on ptuf's reader list, not a hex dump
Prints == Cmd \ {"xxd","strings"}        \* strings drops non-ASCII bytes
\* grep treats the file as text in a UTF-8 locale; ok.
BinExt == {"z.bin","z.a","z.TXT.BIN"}
VARIABLES form, via, cmd, name
vars == <<form, via, cmd, name>>
Valid == /\ via \in {"arg","xargs","findexec","bashc"} => cmd \in TakesArg
         /\ via = "findexec" => form = "plain"
         /\ via \in {"stdin","pipe","procsub","herestr"} => cmd \notin {"grepr","nodiff","rg"}
         /\ via = "procsub" => cmd \in TakesArg
         /\ via \in {"dollarin","mapfile","whileread"} => cmd = "cat"
         /\ cmd = "nodiff" => via \in {"arg","bashc"}
Init == form \in Form /\ via \in Via /\ cmd \in Cmd /\ name \in Name /\ Valid
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
\* `sh -c` runs without $F exported; `~+` and globs still work there.
Shown == /\ cmd \in Prints \/ via \in {"dollarin","mapfile","whileread"}
         /\ ~(form = "brace" /\ via \in {"stdin","dollarin","mapfile","whileread"}) \* ambiguous redirect
         /\ ~(form = "brace" /\ cmd = "nodiff")                                  \* three operands
         /\ ~(form = "var" /\ via = "bashc" /\ cmd \notin {"rg","grepr"})                                   \* $F is not exported; a recursive search then reads the whole directory
\* ptuf: a literal operand of a listed reader, resolved from where the hook runs.
\* Fix is the set of changes applied to the current rule.
CONSTANT Fix
Forms == {"plain","dquote","dot","brace","var","abs","cdthen"} \cup (IF "form" \in Fix THEN {"star","quest","subst","tildeplus","cdup"} ELSE {})
\* `d/z*` has no suffix to vary for the name z, so the test writes it out.
Resolved == form \in Forms \/ (form = "star" /\ name = "z")
\* "cmd": any command that names the file, except a hex dump
Reads == IF "cmd" \in Fix THEN Cmd \ {"xxd"} ELSE Listed
OwnArg == cmd \in Reads /\ via \in ({"arg","bashc","xargs"} \cup (IF "via" \in Fix THEN {"findexec"} ELSE {}))
InnerCat == via \in {"pipe","procsub","herestr"}
Stdin == "via" \in Fix /\ via \in {"stdin","dollarin","mapfile","whileread"}
Asked == Resolved /\ (name \notin BinExt \/ "ext" \in Fix) /\ (OwnArg \/ InnerCat \/ Stdin)
NoMiss == Shown => Asked
NoMissTypical == Shown /\ form = "plain" /\ via = "arg" /\ name = "z.txt" => Asked
=============================================================================
