------------------------------ MODULE InvisTool ------------------------------
\* File tools of each agent: which call brings a hidden character into context.
EXTENDS Naturals
Agent == {"claude-code","copilot","kiro-v2","kiro-v3","cline","cursor","pi","opencode-v2"}
Op == {"read","edit","grep","mcp"}
Target == {"file","dir","omitted","fileuri","pcturi","binext","glob"}
CONSTANT Fix
VARIABLES agent, op, target
vars == <<agent, op, target>>
Init == /\ agent \in Agent /\ op \in Op /\ target \in Target
        /\ (target \in {"dir","omitted","glob"} => op \in {"grep","mcp"})
        /\ (op = "mcp" => target # "omitted" /\ target # "glob")
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
\* A search prints the matching line, hidden characters included. An edit tool
\* returns a snippet; an MCP read_file takes a path or a file URI.
Shown == ~(op \in {"read","edit","grep"} /\ target \in {"fileuri","pcturi"})
Judged == "adapter" \in Fix \/ (~(op = "grep" /\ agent \in {"copilot","kiro-v2"}) /\ ~(op = "edit" /\ agent = "kiro-v2"))
Asked == Judged /\ \/ target = "file"
                   \/ "walk" \in Fix /\ target \in {"dir","omitted","glob"}
                   \/ "uri" \in Fix /\ target \in {"fileuri","pcturi"}
                   \/ "ext" \in Fix /\ target = "binext"
NoMiss == Shown => Asked
NoMissFile == Shown /\ target = "file" => Asked
=============================================================================
