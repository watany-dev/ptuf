---------------------------- MODULE FlowTaintD ----------------------------
\* Statements run in order; track which files / variables carry the secret,
\* and whether it reached the transcript (shown) or the network (sent).
EXTENDS Sequences, Integers
CONSTANT Max, Mode   \* "now" | "mention" | "flow"
Cmd == {"cp","mv","ln","catto","tar","b64to","vcat","vread","src","vx","cat","catx","echov","showenv",
        "curlenv","curlx","curlv","pipeenv","pipex","ls","curlh"}
VARIABLES prog, files, v, shown, sent
vars == <<prog, files, v, shown, sent>>
Init == prog = <<>> /\ files = {".env"} /\ v = FALSE /\ shown = FALSE /\ sent = FALSE
E1 == ".env" \in files
X1 == "x" \in files
Do(c) ==
  /\ prog' = Append(prog, c)
  /\ files' = CASE c \in {"cp","ln","catto","tar","b64to"} /\ E1 -> files \cup {"x"}
                [] c = "mv" /\ E1 -> {"x"}
                [] c \in {"catto","b64to"} /\ ~E1 -> files \ {"x"}
                [] OTHER -> files
  /\ v' = CASE c \in {"vcat","vread","src"} -> (IF c = "src" THEN v \/ E1 ELSE E1) [] c = "vx" -> X1 [] OTHER -> v
  /\ shown' = (shown \/ (c = "cat" /\ E1) \/ (c = "catx" /\ X1) \/ (c \in {"echov","showenv"} /\ v))
  /\ sent' = (sent \/ (c \in {"curlenv","pipeenv"} /\ E1) \/ (c \in {"curlx","pipex"} /\ X1) \/ (c = "curlv" /\ v))
Next == Len(prog) < Max /\ \E c \in Cmd : Do(c)
Spec == Init /\ [][Next]_vars
Is(S) == \E i \in DOMAIN prog : prog[i] \in S
Sink == Is({"curlenv","curlx","curlv","pipeenv","pipex","curlh"})
Names == {"cp","mv","ln","catto","tar","b64to","vcat","vread","src","cat","curlenv","pipeenv"}
Now == Is({"curlenv","pipeenv"}) \/ (Is({"vcat","vx"}) /\ Sink /\ Is(Names))
\* syntactic data flow: x was written from .env earlier in this command, v was filled from .env or such an x
Before(S, j) == \E i \in 1..(j-1) : prog[i] \in S
Mk == {"cp","mv","ln","catto","tar","b64to"}
Flow == \E j \in DOMAIN prog :
  \/ prog[j] \in {"curlenv","pipeenv"}
  \/ prog[j] \in {"curlx","pipex"} /\ Before(Mk, j)
  \/ prog[j] = "curlv" /\ (Before({"vcat","vread","src"}, j) \/ \E k \in 1..(j-1) : prog[k] = "vx" /\ Before(Mk, k))
Deny == CASE Mode = "now" -> Now [] Mode = "mention" -> Now \/ (Sink /\ Is(Names)) [] OTHER -> Flow
Ask == \/ Is({"ln","catto","b64to","vcat","vread","src","cat"})
       \/ (Is({"vx"}) /\ Is(Names \ {"vread"})) \/ (Mode # "now" /\ Is({"cp","mv","tar"}))
Stop == Deny \/ Ask
NoFalseDeny == Deny => sent
SentStops == sent => Stop
ShownStops == shown => Stop
SentDenies == sent => Deny
\* one hook call per statement: each is judged alone
Alone(c) == c \in {"curlenv","pipeenv","ln","catto","b64to","vcat","vread","src","cat"} \/ (Mode # "now" /\ c \in {"cp","mv","tar"})
SplitStops == (sent \/ shown) => \E i \in DOMAIN prog : Alone(prog[i])
=============================================================================
