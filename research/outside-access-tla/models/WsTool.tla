------------------------------ MODULE WsTool ------------------------------
\* One outside path in one field of one tool call. Does the adapter + extractor see it?
EXTENDS Integers, Sequences, TLC
\* agent tool names, and the canonical kind each adapter maps them to
Tools == [
 claude |-> [Read|->"file", Edit|->"file", Write|->"file", MultiEdit|->"file", NotebookEdit|->"nb", Grep|->"grep", Glob|->"raw", LS|->"raw", mcp__fs__x|->"mcp"],
 codex |-> [view_image|->"raw", mcp__fs__x|->"mcp"],
 opencode |-> [read|->"file", write|->"file", edit|->"file", grep|->"mcp", glob|->"mcp", list|->"mcp", lsp|->"mcp", mcp__fs__x|->"mcp"],
 pi |-> [read|->"file", write|->"file", edit|->"file", grep|->"mcp", find|->"mcp", ls|->"mcp"],
 cline |-> [read_file|->"file", read_files|->"file", search_files|->"file", replace_in_file|->"file", editor|->"file", write_file|->"file", write_to_file|->"filec", list_files|->"raw", list_code_definition_names|->"raw", use_mcp_tool|->"mcp"],
 copilot |-> [view|->"file", edit|->"file", create|->"file", grep|->"raw", rg|->"raw", glob|->"raw", str_replace_editor|->"raw", mcp__fs__x|->"mcp"],
 cursor |-> [Read|->"file", Grep|->"file", Write|->"file", Edit|->"file", Delete|->"file", Glob|->"raw", LS|->"raw", mcp__fs__x|->"mcp"],
 kiro2 |-> [fs_read|->"file", fs_write|->"file", glob|->"raw", grep|->"raw", mcp__fs__x|->"mcp"],
 kiro3 |-> [read_file|->"file", fs_write|->"file", fs_append|->"file", str_replace|->"repl", delete_file|->"del", list_directory|->"mcp", grep_search|->"mcp", read_multiple_files|->"raw"] ]
\* fields an adapter copies into file_path, first match wins
Alias == [claude|-><<>>, codex|-><<>>, opencode|-><<"file_path","filePath","path">>, pi|-><<"file_path","path">>,
 cline|-><<"file_path","filePath","path","absolutePath","relativePath">>, copilot|-><<"file_path","filePath","path">>,
 cursor|-><<"file_path","path">>, kiro2|-><<"file_path","path">>, kiro3|-><<"file_path","path">>]
McpKeys == {"path","file_path","filename","file","filepath","target","target_file","dest","destination","src","source","from","to","location","uri"}
Keys == McpKeys \cup {"filePath","absolutePath","relativePath","absolute_path","notebook_path","targetFile","directory","dir","cwd","old_path","new_path","pattern","glob","include"}
ArrKeys == {"paths","files","items","operations","edits","path","file_paths","sources"}
\* str: key:"P"   arr: key:["P"]   arr2: second element   obj / obj2: key:[{"path":"P"}]   args: {"args":{key:"P"}}
Shape == {"str","arr","arr2","obj","obj2","args"}
Decoy == {"none","file_path","file_path_null","path"}   \* a second field naming an inside file
VARIABLES ag, tl, key, sh, dec
vars == <<ag, tl, key, sh, dec>>
Kind == Tools[ag][tl]
In(x, s) == \E i \in 1..Len(s) : s[i] = x
Before(a, b, s) == In(a, s) /\ \E i, j \in 1..Len(s) : s[i] = a /\ s[j] = b /\ i < j
AL == CASE Kind = "repl" -> <<"file_path","path">> [] Kind = "del" -> <<"file_path","targetFile">> [] OTHER -> Alias[ag]
Arr == \/ sh \in {"arr","arr2"} /\ key = "paths"
       \/ sh \in {"obj","obj2"} /\ key \in {"files","items"} \cup (IF Kind = "mcp" THEN {} ELSE {"operations"})
StrSeen == CASE Kind = "mcp" -> key \in McpKeys
  [] Kind = "raw" -> FALSE
  [] Kind = "nb" -> key = "notebook_path"
  [] Kind = "grep" -> key = "path"
  [] OTHER -> \/ key = "file_path"
              \/ /\ In(key, AL)
                 /\ dec = "file_path" => FALSE
                 /\ dec = "path" => ~Before("path", key, AL)
                 /\ dec = "file_path_null" => ag # "pi"     \* entry().or_insert keeps the null
\* cline write_to_file becomes Write only when content comes with a scalar path field
Seen == IF sh = "str" THEN StrSeen ELSE ~(Kind = "filec" /\ dec = "none") /\ Kind \notin {"raw"} /\ Arr
Init == /\ ag \in DOMAIN Tools /\ tl \in DOMAIN Tools[ag] /\ key \in Keys \cup ArrKeys /\ sh \in Shape /\ dec \in Decoy
        /\ (sh \in {"str","args"} <=> key \in Keys /\ sh \in {"str","args"}) /\ (sh \notin {"str","args"} => key \in ArrKeys)
        /\ (dec = "file_path_null" => key # "file_path") /\ dec # key
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoMiss == Seen
Dump == PrintT(ToString(<<"C", ag, tl, Kind, key, sh, dec, Seen>>))
=============================================================================
