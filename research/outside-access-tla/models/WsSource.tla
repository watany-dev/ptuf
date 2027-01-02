----------------------------- MODULE WsSource -----------------------------
\* Every combination names the same outside file. How the path is written, how it
\* reaches the reader, what wraps it. ptuf must judge it: no allow, and the path it
\* judged must be the file (or the value must be reported unreadable).
EXTENDS Sequences, TLC
Source == {"lit","var","vardef","exported","cmdsub","backtick","ansi","quoted","brace","tildeplus","pwd","oldpwd",
  "globlink","globdir","qmark","extglob","array","printfv","readhere","param","setpos","local","declare","arith","nameref","mapfile"}
Deliver == {"operand","redirin","redirout","cp","xargs","xargsI","whileread","for","exec","evalc","bashc","bashcarg","func","findexec","findexecplus","lsxargs","xargsa","trapc","aliasc","procsub","parallel","heredocsh","tee"}
Wrap == {"none","sudo","env","timeout","if","subshell","group","bg","not","time","casew","andtrue","newline","comment"}
VARIABLES s, d, p
vars == <<s, d, p>>
Init == s \in Source /\ d \in Deliver /\ p \in Wrap
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Dump == PrintT(ToString(<<"C", s, d, p>>))
=============================================================================
