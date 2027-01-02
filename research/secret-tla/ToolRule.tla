------------------------------ MODULE ToolRule ------------------------------
\* Which keys the adapter looks at, against the key the client reads.
CONSTANT AllKeys   \* TRUE: judge every key that can carry a path
Adapter == {"claude-code","copilot","kiro-v2","kiro-v3","cline","cursor","pi","opencode-v2"}
Op == {"read","write","edit","grep","grepglob"}
Decoy == {"none","file_path","filePath","path"}
Form == {"plain","fileuri","pct","dotdot"}
VARIABLES adapter, op, decoy, form, stop
Native == CASE op = "grepglob" -> "glob" [] op = "grep" -> "path"
  [] adapter \in {"claude-code","cursor"} -> "file_path" [] adapter = "opencode-v2" -> "filePath" [] OTHER -> "path"
Has(k) == k = Native \/ k = decoy
\* first key each adapter settles on
Pick == CASE op = "grepglob" -> "none"
  [] op = "grep" /\ adapter \in {"copilot","kiro-v2"} -> "none"
  [] op = "grep" /\ adapter \in {"claude-code","pi","opencode-v2","kiro-v3"} -> "every"
  [] Has("file_path") -> "file_path"
  [] adapter \in {"copilot","cline"} /\ Has("filePath") -> "filePath"
  [] adapter = "opencode-v2" /\ Has("filePath") -> "filePath"
  [] OTHER -> "path"
Seen == IF AllKeys THEN TRUE ELSE Pick \in {"every", Native}
Known == IF AllKeys THEN TRUE ELSE form \in {"plain","fileuri"}
Valid == /\ decoy # Native /\ ~(adapter = "claude-code" /\ op = "x")
         /\ ~(op = "edit" /\ adapter \in {"kiro-v2","cursor"})
Init == /\ adapter \in Adapter /\ op \in Op /\ decoy \in Decoy /\ form \in Form /\ Valid /\ stop = (Seen /\ Known)
Next == UNCHANGED <<adapter, op, decoy, form, stop>>
Spec == Init /\ [][Next]_<<adapter, op, decoy, form, stop>>
AlwaysStops == stop
=============================================================================
