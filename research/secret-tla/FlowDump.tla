---- MODULE FlowDump ----
EXTENDS SecretFlowRule
VARIABLE dec
DInit == Init /\ dec = "Allow"
DNext == Next /\ dec' = (IF Deny' THEN "Deny" ELSE IF Ask' THEN "Ask" ELSE "Allow")
DSpec == DInit /\ [][DNext]_<<vars, dec>>
====
