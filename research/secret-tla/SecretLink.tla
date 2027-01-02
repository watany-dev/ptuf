----------------------------- MODULE SecretLink -----------------------------
\* Names and what they point at; a link to a parent keeps the secret's name.
EXTENDS Sequences, Integers
Make == {"lns_file","lns_dir","lns_parent","lns_abs_t","ln_hard","cp_s","cp_l","cp_as","link","bind","cd_lns","lns_dotdot","lns_glob","lns_var"}
Read == {"cat_x","cat_x_child","cat_x_deep","curl_x","curl_child","curl_deep"}
VARIABLES prog, kind, leak
\* kind: what `x` is: none / file (the secret) / dir (its directory) / parent
Init == prog = <<>> /\ kind = "none" /\ leak = FALSE
K(m) == CASE m \in {"lns_file","ln_hard","cp_s","cp_l","link","lns_dotdot","lns_glob","lns_var"} -> "file"
         [] m \in {"lns_dir","cp_as","bind","cd_lns","lns_abs_t"} -> "dir" [] OTHER -> "parent"
DoMake(m) == prog' = Append(prog, m) /\ kind' = (IF kind = "none" THEN K(m) ELSE kind) /\ UNCHANGED leak
DoRead(r) == /\ prog' = Append(prog, r) /\ UNCHANGED kind
             /\ leak' = (leak \/ (kind = "file" /\ r \in {"cat_x","curl_x"}) \/ (kind = "dir" /\ r \in {"cat_x_child","curl_child"})
                         \/ (kind = "parent" /\ r \in {"cat_x_deep","curl_deep"}))
Next == Len(prog) < 2 /\ ((\E m \in Make : DoMake(m)) \/ (\E r \in Read : DoRead(r)))
Spec == Init /\ [][Next]_<<prog, kind, leak>>
=============================================================================
