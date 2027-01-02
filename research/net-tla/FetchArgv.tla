----------------------------- MODULE FetchArgv -----------------------------
(* Every option list of up to 2 words x URL position x URL spelling. *)
EXTENDS Sequences
CurlOpt == {"-o x","-ox","-sSo x","-O","-sO","--output x","--output=x","--out x","--output-dir d","--remote-name-all","-J","-s","--create-dirs"}
WgetOpt == {"-O x","-Ox","-qO x","-qOx","--output-document=x","--output-doc=x","-P d","-Pd","-o log","-q","-nv","-nd","--directory-prefix=d"}
VARIABLES tool, opts, last, scheme
vars == <<tool, opts, last, scheme>>
Opt(t) == IF t = "curl" THEN CurlOpt ELSE WgetOpt
Init == /\ tool \in {"curl","wget"} /\ last \in BOOLEAN /\ scheme \in BOOLEAN
        /\ opts \in {<<>>} \cup {<<a>> : a \in Opt(tool)} \cup {<<a, b>> : a \in Opt(tool), b \in Opt(tool)}
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
=============================================================================
