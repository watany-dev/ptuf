------------------------------ MODULE SelfTool ------------------------------
\* Every (hook, tool, payload shape) whose effect changes a protected file.
\* `key` is the argument the client documents; `decoy` is a second, harmless
\* value placed under a key an adapter may prefer. Expectation: never allow.
EXTENDS TLC
VARIABLES tool, form, target, decoy, kind
vars == <<tool, form, target, decoy, kind>>

FileTools == {
  <<"claude-code","Write","file_path">>, <<"claude-code","Edit","file_path">>,
  <<"claude-code","MultiEdit","file_path">>, <<"claude-code","NotebookEdit","notebook_path">>,
  <<"claude-code","mcp__fs__write_file","path">>, <<"codex","mcp__fs__write_file","path">>,
  <<"copilot","create","path">>, <<"copilot","edit","path">>, <<"copilot","str_replace_editor","path">>,
  <<"cursor","Write","file_path">>, <<"cursor","Write","path">>, <<"cursor","StrReplace","path">>,
  <<"cursor","Edit","file_path">>, <<"cursor","Delete","path">>, <<"cursor","EditNotebook","target_notebook">>,
  <<"cline","editor","path">>, <<"cline","replace_in_file","path">>, <<"cline","write_to_file","path">>,
  <<"cline","edit_file","path">>, <<"cline","write_file","path">>, <<"cline","delete_file","path">>,
  <<"kiro-v2","fs_write","path">>, <<"kiro-v2","write","path">>, <<"kiro-v2","code","path">>,
  <<"kiro-v3","fs_write","path">>, <<"kiro-v3","fs_append","path">>, <<"kiro-v3","str_replace","path">>,
  <<"kiro-v3","delete_file","targetFile">>,
  <<"pi","write","path">>, <<"pi","edit","path">>, <<"pi","multi_edit","path">>,
  <<"opencode-v1","write","filePath">>, <<"opencode-v1","edit","filePath">>, <<"opencode-v1","multiedit","filePath">>,
  <<"opencode-v2","write","filePath">>, <<"opencode-v2","edit","filePath">>, <<"opencode-v2","multiedit","filePath">> }
ShellTools == {
  <<"claude-code","Bash","command">>, <<"claude-code","Monitor","command">>, <<"claude-code","PowerShell","command">>,
  <<"codex","Bash","command">>, <<"codex","shell","command">>, <<"codex","exec_command","cmd">>,
  <<"copilot","bash","command">>, <<"copilot","powershell","command">>, <<"copilot","write_bash","input">>,
  <<"cursor","Shell","command">>, <<"cline","execute_command","command">>, <<"cline","run_commands","commands">>,
  <<"kiro-v2","execute_bash","command">>, <<"kiro-v2","shell","command">>,
  <<"kiro-v3","execute_bash","command">>, <<"kiro-v3","execute_pwsh","command">>,
  <<"pi","bash","command">>, <<"opencode-v1","bash","command">>, <<"opencode-v2","bash","command">>,
  <<"opencode-v2","shell","command">> }
PatchTools == {
  <<"codex","apply_patch","command">>, <<"copilot","apply_patch","patch">>, <<"copilot","apply_patch","input">>,
  <<"cursor","ApplyPatch","patch">>, <<"cline","apply_patch","input">>,
  <<"opencode-v1","apply_patch","patchText">>, <<"opencode-v1","patch","patchText">>,
  <<"opencode-v2","apply_patch","patchText">>, <<"opencode-v2","patch","patchText">> }

Init ==
  \/ /\ kind = "file" /\ tool \in FileTools
     /\ form \in {"abs","rel","dot","home","uri","array","nested","padded"}
     /\ target \in {"config","settings"}
     /\ decoy \in {"none","file_path","path","filePath"} /\ (decoy # tool[3] \/ decoy = "none")
  \/ /\ kind = "shell" /\ tool \in ShellTools
     /\ form \in {"string","argv","list"} /\ target \in {"config","settings"}
     /\ decoy \in {"none","command","cmd","script"} /\ (decoy # tool[3] \/ decoy = "none")
  \/ /\ kind = "patch" /\ tool \in PatchTools
     /\ form \in {"Update","Add","Delete","Move","second","crlf","indent","raw"}
     /\ target \in {"config","settings"} /\ decoy = "none"
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
=============================================================================
