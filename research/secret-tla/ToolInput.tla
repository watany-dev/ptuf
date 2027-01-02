----------------------------- MODULE ToolInput -----------------------------
\* The client reads the path from `native`; the payload may also carry an
\* unrelated `decoy` key that the adapter prefers.
Adapter == {"claude-code","codex","copilot","kiro-v2","kiro-v3","cline","cursor","pi","opencode-v2"}
Op == {"read","write","edit","grep","grepglob"}
Decoy == {"none","file_path","filePath","path"}
Form == {"plain","fileuri","pct","dotdot"}
VARIABLES adapter, op, decoy, form
Init == adapter \in Adapter /\ op \in Op /\ decoy \in Decoy /\ form \in Form
Next == UNCHANGED <<adapter, op, decoy, form>>
Spec == Init /\ [][Next]_<<adapter, op, decoy, form>>
TypeOK == op \in Op
=============================================================================
