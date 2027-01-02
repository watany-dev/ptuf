---------------------------- MODULE SecretFlowRule ----------------------------
\* Statements run in order; track which files / variables carry the secret,
\* and whether it reached the transcript (shown) or the network (sent).
EXTENDS Sequences, Integers
CONSTANT Max, CopyAsks, Taint
Cmd == {"cp","mv","ln","catto","tar","b64to","vcat","vread","src","vx","cat","catx","echov","showenv",
        "curlenv","curlx","curlv","pipeenv","pipex","ls"}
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
Sink == Is({"curlenv","curlx","curlv","pipeenv","pipex"})
Names == {"cp","mv","ln","catto","tar","b64to","vcat","vread","src","cat","curlenv","pipeenv"}
Deny == \/ Is({"curlenv","pipeenv"}) \/ (Is({"vcat","vx"}) /\ Sink /\ Is(Names)) \/ (Taint /\ Sink /\ Is(Names))
Ask == \/ Is({"ln","catto","b64to","vcat","vread","src","cat"})
       \/ (Is({"vx"}) /\ Is(Names \ {"vread"})) \/ (CopyAsks /\ Is({"cp","mv","tar"}))
Stop == Deny \/ Ask
SentStops == sent => Stop
ShownStops == shown => Stop
SentDenies == sent => Deny
\* one hook call per statement: each is judged alone
Alone(c) == c \in {"curlenv","pipeenv","ln","catto","b64to","vcat","vread","src","cat"} \/ (CopyAsks /\ c \in {"cp","mv","tar"})
SplitStops == (sent \/ shown) => \E i \in DOMAIN prog : Alone(prog[i])
=============================================================================
