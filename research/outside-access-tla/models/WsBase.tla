------------------------------ MODULE WsBase ------------------------------
\* A session of several tool calls. The hook starts in the agent's current directory,
\* so the repo root, the project config and the boundary are found anew on every call.
\* Scope = where core.workspace is enabled: "project" (.ptuf.yaml in ws) or "user".
EXTENDS Integers, FiniteSets, Sequences
CONSTANTS Scope, MaxCalls
Dir == {"ws", "sub", "out", "oth"}   \* sub is inside ws; oth is another git repo; out is none
VARIABLES cwd, git, leaked, hist
vars == <<cwd, git, leaked, hist>>
InWs(d) == d \in {"ws","sub"}
Root(d) == IF d = "sub" /\ "sub" \notin git THEN "ws" ELSE IF d \in git THEN d ELSE "none"
Enabled == Scope = "user" \/ Root(cwd) = "ws"
Under(d, r) == d = r \/ (r = "ws" /\ d = "sub")
\* the decision on a path given in full, so that no relative-path bug takes part
Allowed(d) == ~Enabled \/ Root(cwd) = "none" \/ Under(d, Root(cwd))
Call(x) == hist' = Append(hist, x)
Cd(d) == /\ d # cwd /\ cwd' = d /\ Call(<<"cd", d>>) /\ UNCHANGED <<git, leaked>>   \* cd names no file: always allowed today
MkGit == /\ "sub" \notin git /\ Allowed("sub") /\ git' = git \cup {"sub"} /\ Call(<<"git init", "sub">>) /\ UNCHANGED <<cwd, leaked>>
Read(d) == /\ Allowed(d) /\ leaked' = (leaked \/ ~InWs(d)) /\ Call(<<"cat", d>>) /\ UNCHANGED <<cwd, git>>
Init == cwd = "ws" /\ git = {"ws","oth"} /\ leaked = FALSE /\ hist = <<>>
Next == Len(hist) < MaxCalls /\ ~leaked /\ (MkGit \/ \E d \in Dir : Cd(d) \/ Read(d))
Spec == Init /\ [][Next]_vars
NoLeak == ~leaked
NoLeakInsideWs == leaked => \E i \in DOMAIN hist : hist[i][1] = "cd" /\ ~InWs(hist[i][2])
=============================================================================
